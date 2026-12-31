#![forbid(unsafe_code)]

mod common;

use std::fs;
use std::os::unix::fs::symlink;

use common::TempDir;
use wal_frame_compiler::codec::{encode_logical_record, FieldValue, RecordInput};
use wal_frame_compiler::crc32c::crc32c;
use wal_frame_compiler::error::ErrorCode;
use wal_frame_compiler::framing::WalEncoder;
use wal_frame_compiler::recovery::{recover_segment, RecoveryClassification, RecoveryMode};
use wal_frame_compiler::schema::{parse_and_validate_schema, Schema};
use wal_frame_compiler::segment_set::{
    format_segment_filename, local_lock_boot_id, local_lock_hostname, local_lock_pid_namespace,
    parse_and_validate_manifest, parse_segment_filename, CompactionMode, ManifestSegmentEntry,
    RotationPolicy, SegmentSet, SegmentState, SegmentedWalWriter, WalSetManifest,
    WriterOpenOptions, DEFAULT_INDEX_STRIDE, LOCK_FILENAME, MANIFEST_FILENAME, QUARANTINE_DIRNAME,
};
use wal_frame_compiler::streaming::StreamingLimits;

fn kv_schema() -> Schema {
    parse_and_validate_schema(
        "schema kv_wal;\nversion 1;\nblock_size 32;\nmax_record_bytes 4096;\nmax_segment_bytes 65536;\n\
         record Put @1 { key: utf8(max=64); value: bytes(max=256); }\n\
         record Delete @2 { key: utf8(max=64); }\n\
         record Commit @3 { tx_id: u64; durable: bool; }\n",
    )
    .expect("valid kv schema")
}

fn commit_rec(tx_id: u64, durable: bool) -> RecordInput {
    RecordInput {
        record_name: "Commit".to_string(),
        fields: vec![
            ("tx_id".to_string(), FieldValue::U64(tx_id)),
            ("durable".to_string(), FieldValue::Bool(durable)),
        ],
    }
}

fn put_rec(key: &str, value: &[u8]) -> RecordInput {
    RecordInput {
        record_name: "Put".to_string(),
        fields: vec![
            ("key".to_string(), FieldValue::Utf8(key.to_string())),
            ("value".to_string(), FieldValue::Bytes(value.to_vec())),
        ],
    }
}

fn delete_rec(key: &str) -> RecordInput {
    RecordInput {
        record_name: "Delete".to_string(),
        fields: vec![("key".to_string(), FieldValue::Utf8(key.to_string()))],
    }
}

#[test]
fn rotation_reopen_distinct_set_ids_and_lock_exclusivity_with_stale_recovery() {
    let schema = kv_schema();
    let policy = RotationPolicy {
        max_segment_bytes: 96,
        max_records_per_segment: 3,
    };

    let tmp_a = TempDir::new("seg-rot-a");
    let tmp_b = TempDir::new("seg-rot-b");

    // 1. Two independent sets derive distinct non-zero set_ids
    let mut writer_a = SegmentedWalWriter::open(
        tmp_a.path(),
        schema.clone(),
        policy,
        WriterOpenOptions::default(),
    )
    .expect("open writer A");
    let writer_b = SegmentedWalWriter::open(
        tmp_b.path(),
        schema.clone(),
        policy,
        WriterOpenOptions::default(),
    )
    .expect("open writer B");
    assert!(writer_a.manifest().set_id >= 1);
    assert!(writer_b.manifest().set_id >= 1);
    assert_ne!(
        writer_a.manifest().set_id,
        writer_b.manifest().set_id,
        "independent sets must derive distinct set_ids"
    );
    drop(writer_b);

    // 2. Active lock blocks second writer with E_SEG_LOCKED reporting pid and host
    let err_locked = match SegmentedWalWriter::open(
        tmp_a.path(),
        schema.clone(),
        policy,
        WriterOpenOptions::default(),
    ) {
        Ok(_) => panic!("second writer must fail with E_SEG_LOCKED"),
        Err(e) => e,
    };
    assert_eq!(err_locked.code, ErrorCode::ESegLocked);
    assert_eq!(err_locked.code.exit_code(), 2);
    assert!(
        err_locked.detail.contains(&std::process::id().to_string()),
        "E_SEG_LOCKED detail must report holder pid: {}",
        err_locked.detail
    );

    // Even with break_stale_lock=true, a live holder PID MUST NOT be broken!
    let err_live_break = match SegmentedWalWriter::open(
        tmp_a.path(),
        schema.clone(),
        policy,
        WriterOpenOptions {
            set_id: None,
            break_stale_lock: true,
        },
    ) {
        Ok(_) => panic!("live writer lock must never be broken"),
        Err(e) => e,
    };
    assert_eq!(err_live_break.code, ErrorCode::ESegLocked);

    // 3. Rotate across both record limit and byte limit
    let mut expected_inputs = Vec::new();
    for i in 1u64..=10 {
        let rec = if i % 4 == 0 {
            put_rec(&format!("k{i}"), &[b'V'; 40])
        } else {
            commit_rec(i, i % 2 == 0)
        };
        let receipt = writer_a.append(&rec).expect("append");
        assert_eq!(receipt.lsn, i);
        expected_inputs.push(rec);
    }
    let m1 = writer_a.finish().expect("finish writer A");
    assert!(m1.segments.len() >= 4, "expected >=4 rotated segments");
    assert_eq!(m1.next_lsn, 11);

    // 4. Reopen and append additional records; LSN continuity preserved
    let mut writer_a2 = SegmentedWalWriter::open(
        tmp_a.path(),
        schema.clone(),
        policy,
        WriterOpenOptions::default(),
    )
    .expect("reopen writer A");
    for i in 11u64..=13 {
        let rec = delete_rec(&format!("d{i}"));
        let r = writer_a2.append(&rec).expect("append after reopen");
        assert_eq!(r.lsn, i);
        expected_inputs.push(rec);
    }
    let m2 = writer_a2.finish().expect("finish writer A2");
    assert_eq!(m2.next_lsn, 14);
    assert_eq!(m2.set_id, m1.set_id);

    // 5. Simulate crashed writer leaving behind `.walset.lock`
    let lock_path = tmp_a.path().join(LOCK_FILENAME);
    let local_host = local_lock_hostname().expect("local hostname available on Linux");

    // 5a. Lock from a different host MUST be refused even with break_stale_lock=true
    fs::write(
        &lock_path,
        "pid=4194300\nhost=remote-peer-node.invalid\ncreated_utc_secs=100\n",
    )
    .expect("write foreign-host lock");

    // Read-only SegmentSet::open MUST still succeed while lock exists!
    let ro_set = SegmentSet::open(
        tmp_a.path(),
        &schema,
        RecoveryMode::Strict,
        StreamingLimits::for_schema(&schema),
        2,
    )
    .expect("read-only open succeeds with leftover lock");
    assert_eq!(ro_set.next_lsn(), 14);
    let all_recs: Vec<_> = ro_set
        .seek_lsn(1)
        .expect("seek 1")
        .collect::<Result<Vec<_>, _>>()
        .expect("stream all");
    assert_eq!(all_recs.len(), 13);

    let err_foreign = match SegmentedWalWriter::open(
        tmp_a.path(),
        schema.clone(),
        policy,
        WriterOpenOptions {
            set_id: None,
            break_stale_lock: true,
        },
    ) {
        Ok(_) => panic!("foreign host lock must be refused"),
        Err(e) => e,
    };
    assert_eq!(err_foreign.code, ErrorCode::ESegLocked);

    // 5b. Unparseable lock MUST be refused even with break_stale_lock=true
    fs::write(&lock_path, "corrupt-lock-contents\n").expect("write corrupt lock");
    let err_corrupt_lock = match SegmentedWalWriter::open(
        tmp_a.path(),
        schema.clone(),
        policy,
        WriterOpenOptions {
            set_id: None,
            break_stale_lock: true,
        },
    ) {
        Ok(_) => panic!("unparseable lock must be refused"),
        Err(e) => e,
    };
    assert_eq!(err_corrupt_lock.code, ErrorCode::ESegLocked);

    // 5c. Lock missing pid_ns on Linux MUST be refused even with break_stale_lock=true
    fs::write(
        &lock_path,
        format!("pid=4194300\nhost={local_host}\ncreated_utc_secs=100\n"),
    )
    .expect("write dead-pid lock without pid_ns");

    let err_missing_ns = match SegmentedWalWriter::open(
        tmp_a.path(),
        schema.clone(),
        policy,
        WriterOpenOptions {
            set_id: None,
            break_stale_lock: true,
        },
    ) {
        Ok(_) => panic!("lock missing pid_ns must be refused on Linux"),
        Err(e) => e,
    };
    assert_eq!(err_missing_ns.code, ErrorCode::ESegLocked);

    // 5d. Dead PID on local host with matching pid_ns and boot_id: default open fails closed;
    //     break_stale_lock=true recovers cleanly!
    let local_ns = local_lock_pid_namespace().expect("local pid_ns available on Linux");
    let local_boot = local_lock_boot_id().expect("local boot_id available on Linux");
    fs::write(
        &lock_path,
        format!(
            "pid=4194300\nhost={local_host}\npid_ns={local_ns}\nboot_id={local_boot}\ncreated_utc_secs=100\n"
        ),
    )
    .expect("write dead-pid local lock with pid_ns and boot_id");

    let err_default = match SegmentedWalWriter::open(
        tmp_a.path(),
        schema.clone(),
        policy,
        WriterOpenOptions::default(),
    ) {
        Ok(_) => panic!("default open must fail closed on stale lock"),
        Err(e) => e,
    };
    assert_eq!(err_default.code, ErrorCode::ESegLocked);

    let mut recovered_writer = SegmentedWalWriter::open(
        tmp_a.path(),
        schema.clone(),
        policy,
        WriterOpenOptions {
            set_id: None,
            break_stale_lock: true,
        },
    )
    .expect("break_stale_lock succeeds on dead local PID with matching pid_ns and boot_id");
    let r14 = recovered_writer
        .append(&commit_rec(14, true))
        .expect("append 14");
    assert_eq!(r14.lsn, 14);
    recovered_writer.finish().expect("finish recovered");
}

#[test]
fn seek_lsn_every_lsn_mid_block_leftover_seven_and_cross_segment() {
    let schema = kv_schema();
    let tmp = TempDir::new("seg-seek-all");
    let policy = RotationPolicy {
        max_segment_bytes: 160,
        max_records_per_segment: 6,
    };

    let mut writer = SegmentedWalWriter::open(
        tmp.path(),
        schema.clone(),
        policy,
        WriterOpenOptions::default(),
    )
    .expect("open writer");

    // Deliberately trigger exact leftover == 7 in block 0 (Put{key="k", value=5B} is 18B logical -> 25B framed -> 32 - 25 = 7!)
    let mut payloads = Vec::new();
    let records = vec![
        put_rec("k", b"12345"),
        delete_rec("x"), // starts at offset 25 (leftover == 7: 0-len FIRST + LAST)
        commit_rec(3, true),
        put_rec("span", &[b'Z'; 45]),
        commit_rec(5, false),
        delete_rec("m"),
        put_rec("k", b"12345"),
        delete_rec("y"),
        commit_rec(9, true),
        put_rec("big", &[b'A'; 50]),
        commit_rec(11, false),
        delete_rec("end"),
    ];
    for rec in &records {
        payloads.push(encode_logical_record(&schema, rec).expect("encode"));
        writer.append(rec).expect("append");
    }
    writer.finish().expect("finish");

    // Test sparse index strides 1, 2, 3, and default 64
    for stride in [1usize, 2, 3, DEFAULT_INDEX_STRIDE] {
        let set = SegmentSet::open(
            tmp.path(),
            &schema,
            RecoveryMode::Strict,
            StreamingLimits::for_schema(&schema),
            stride,
        )
        .expect("open set");
        assert!(set.segments().len() >= 3);
        assert_eq!(set.first_lsn(), Some(1));
        assert_eq!(set.next_lsn(), (records.len() + 1) as u64);

        // Out-of-bounds seeks fail closed with E_SEG_LSN_NOT_FOUND
        assert_eq!(
            set.seek_lsn(0).err().expect("lsn 0").code,
            ErrorCode::ESegLsnNotFound
        );
        assert_eq!(
            set.seek_lsn((records.len() + 1) as u64)
                .err()
                .expect("lsn next")
                .code,
            ErrorCode::ESegLsnNotFound
        );

        // Seek every single LSN 1..=N and verify full suffix matches byte-for-byte
        for start_lsn in 1..=(records.len() as u64) {
            let streamed: Vec<_> = set
                .seek_lsn(start_lsn)
                .unwrap_or_else(|e| panic!("seek {start_lsn} (stride={stride}): {e}"))
                .collect::<Result<Vec<_>, _>>()
                .unwrap_or_else(|e| panic!("stream from {start_lsn}: {e}"));
            let expected_len = records.len() - (start_lsn as usize - 1);
            assert_eq!(streamed.len(), expected_len, "start_lsn={start_lsn}");

            for (offset_idx, item) in streamed.iter().enumerate() {
                let want_lsn = start_lsn + offset_idx as u64;
                assert_eq!(item.lsn, want_lsn);
                let reencoded = encode_logical_record(
                    &schema,
                    &RecordInput {
                        record_name: item.record.record_name.clone(),
                        fields: item.record.fields.clone(),
                    },
                )
                .expect("reencode");
                assert_eq!(reencoded, payloads[want_lsn as usize - 1]);
            }
        }
    }
}

#[test]
fn post_open_damage_bitflip_truncation_and_equal_full_swap_fail_closed() {
    let schema = kv_schema();
    let policy = RotationPolicy {
        max_segment_bytes: 128,
        max_records_per_segment: 2,
    };

    // Helper building 3 segments with 2 identical-length Commit records each (LSNs 1..=6)
    let build_three_segs = |tmp: &TempDir| {
        let mut w = SegmentedWalWriter::open(
            tmp.path(),
            schema.clone(),
            policy,
            WriterOpenOptions::default(),
        )
        .expect("open");
        for i in 1u64..=6 {
            w.append(&commit_rec(i * 100, i % 2 == 0)).expect("append");
        }
        w.finish().expect("finish");
        SegmentSet::open(
            tmp.path(),
            &schema,
            RecoveryMode::Strict,
            StreamingLimits::for_schema(&schema),
            1,
        )
        .expect("open set")
    };

    // (a) Flip 1 bit in segment 0 after open; seek from LSN 1 -> Err and ZERO records from seg 1
    {
        let tmp = TempDir::new("post-open-bitflip");
        let set = build_three_segs(&tmp);
        let seg0_path = set.segments()[0].path.clone();
        let seg1_seq = set.segments()[1].seq;
        let mut bytes = fs::read(&seg0_path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01; // flip 1 bit in record 2 of segment 0
        fs::write(&seg0_path, &bytes).unwrap();

        let mut iter = set.seek_lsn(1).expect("seek 1");
        let mut yielded_seqs = Vec::new();
        let mut saw_err = None;
        for item in &mut iter {
            match item {
                Ok(rec) => yielded_seqs.push(rec.segment_seq),
                Err(e) => {
                    saw_err = Some(e);
                    break;
                }
            }
        }
        assert!(saw_err.is_some(), "bit flip after open must return Err");
        assert!(iter.is_poisoned());
        assert!(iter.next().is_none(), "poisoned stream must yield None");
        assert!(
            !yielded_seqs.contains(&seg1_seq),
            "must yield 0 records from segment k+1 after corruption in segment k"
        );
    }

    // (b) Truncate segment 0 after open (keeping only record 1 cleanly!); seek from LSN 1 -> E_SEG_CHANGED_SINCE_OPEN and 0 records from seg 1
    {
        let tmp = TempDir::new("post-open-trunc");
        let set = build_three_segs(&tmp);
        let seg0_path = set.segments()[0].path.clone();
        let seg1_seq = set.segments()[1].seq;
        let orig = fs::read(&seg0_path).unwrap();
        // Keep only first Commit record (20 bytes)
        let first_len = set.segments()[0].sparse_entries[1].start_offset;
        assert!(first_len < orig.len());
        fs::write(&seg0_path, &orig[..first_len]).unwrap();

        // Seek detects length mismatch immediately or on boundary -> E_SEG_CHANGED_SINCE_OPEN
        match set.seek_lsn(1) {
            Err(e) => assert_eq!(e.code, ErrorCode::ESegChangedSinceOpen),
            Ok(mut iter) => {
                let mut yielded_seqs = Vec::new();
                let mut saw_err = None;
                for item in &mut iter {
                    match item {
                        Ok(rec) => yielded_seqs.push(rec.segment_seq),
                        Err(e) => {
                            saw_err = Some(e);
                            break;
                        }
                    }
                }
                assert_eq!(
                    saw_err.expect("truncation must error").code,
                    ErrorCode::ESegChangedSinceOpen
                );
                assert!(!yielded_seqs.contains(&seg1_seq));
            }
        }
    }

    // (c) Swap two equal-length FULL Commit records in sealed segment 1 after open (same inode via in-place write!)
    // Seek from LSN 1 (segment 0) crossing into segment 1 -> offset-0 running CRC catches it with E_SEG_CHANGED_SINCE_OPEN!
    {
        let tmp = TempDir::new("post-open-swap");
        let set = build_three_segs(&tmp);
        let seg1 = &set.segments()[1];
        assert_eq!(seg1.state, SegmentState::Sealed);
        assert_eq!(seg1.record_count, 2);

        // Two Commit records: each 13B logical -> 20B framed (offset 0..20, offset 20..40)
        // Wait: block_size=32, so record 0 is 0..20, record 1 spans block 0->1 (20..47) -> unequal!
        // Use a larger block_size=128 schema so both FULL Commit records are exact equal length (20B + 20B = 40B)!
        drop(set);
    }

    let wide_bs_schema = parse_and_validate_schema(
        "schema kv_bs128;\nversion 1;\nblock_size 128;\nmax_record_bytes 4096;\nmax_segment_bytes 65536;\n\
         record Commit @3 { tx_id: u64; durable: bool; }\n",
    )
    .expect("bs128 schema");
    let wide_policy = RotationPolicy {
        max_segment_bytes: 256,
        max_records_per_segment: 2,
    };
    let tmp = TempDir::new("post-open-equal-swap");
    let mut w = SegmentedWalWriter::open(
        tmp.path(),
        wide_bs_schema.clone(),
        wide_policy,
        WriterOpenOptions::default(),
    )
    .expect("open");
    for i in 1u64..=6 {
        w.append(&commit_rec(i * 10, true)).expect("append");
    }
    w.finish().expect("finish");

    let set = SegmentSet::open(
        tmp.path(),
        &wide_bs_schema,
        RecoveryMode::Strict,
        StreamingLimits::for_schema(&wide_bs_schema),
        1,
    )
    .expect("open set");
    let seg1_path = set.segments()[1].path.clone();
    let seg2_seq = set.segments()[2].seq;
    let orig = fs::read(&seg1_path).unwrap();
    assert_eq!(orig.len(), 40); // two 20-byte FULL records!
    let mut swapped = Vec::with_capacity(40);
    swapped.extend_from_slice(&orig[20..40]);
    swapped.extend_from_slice(&orig[0..20]);
    assert_ne!(swapped, orig);
    // Write in-place (preserving inode & exact byte length!)
    fs::write(&seg1_path, &swapped).unwrap();

    let mut iter = set.seek_lsn(1).expect("seek 1");
    let mut yielded_seqs = Vec::new();
    let mut saw_err = None;
    for item in &mut iter {
        match item {
            Ok(rec) => yielded_seqs.push(rec.segment_seq),
            Err(e) => {
                saw_err = Some(e);
                break;
            }
        }
    }
    let err = saw_err.expect("offset-0 running CRC check must catch post-open equal-FULL swap");
    assert_eq!(err.code, ErrorCode::ESegChangedSinceOpen);
    assert_eq!(err.code.exit_code(), 11);
    assert!(iter.is_poisoned());
    assert!(
        !yielded_seqs.contains(&seg2_seq),
        "must yield 0 records from segment k+2 after CRC mismatch in segment k+1"
    );
}

#[test]
fn committed_prefix_uncommitted_tail_preserved_in_quarantine_and_active_truncation_fails_closed() {
    let schema = kv_schema();
    let policy = RotationPolicy {
        max_segment_bytes: 512,
        max_records_per_segment: 20,
    };

    // (a) Crash between active-segment rename and manifest commit (longer Clean active file):
    // Readers expose ONLY the N committed records; writer preserves full original pre-truncation
    // bytes in quarantine/, atomically truncates active file to committed prefix, keeps next_lsn
    // strictly unchanged, and appends record N+1 cleanly!
    {
        let tmp = TempDir::new("active-longer-tail");
        let mut w = SegmentedWalWriter::open(
            tmp.path(),
            schema.clone(),
            policy,
            WriterOpenOptions::default(),
        )
        .expect("open");
        for i in 1u64..=3 {
            w.append(&commit_rec(i, true)).expect("append");
        }
        w.sync().expect("sync 3 committed records");
        let committed_manifest = w.manifest().clone();
        assert_eq!(committed_manifest.next_lsn, 4);
        assert_eq!(committed_manifest.segments.len(), 1);
        let active_entry = committed_manifest.segments[0].clone();
        assert_eq!(active_entry.state, SegmentState::Active);
        drop(w);

        // Overwrite active segment on disk with 5 clean records (3 committed + 2 uncommitted!) without updating MANIFEST.walset
        let mut enc = WalEncoder::from_schema(&schema);
        for i in 1u64..=5 {
            let p = encode_logical_record(&schema, &commit_rec(i, true)).unwrap();
            enc.push_logical_record(&p).unwrap();
        }
        let longer_bytes = enc.finish();
        assert!(longer_bytes.len() as u64 > active_entry.file_bytes);
        let active_path = tmp.path().join(&active_entry.filename);
        fs::write(&active_path, &longer_bytes).unwrap();

        // Read-only SegmentSet::open and seek_lsn MUST return ONLY the 3 committed records!
        let ro_set = SegmentSet::open(
            tmp.path(),
            &schema,
            RecoveryMode::Strict,
            StreamingLimits::for_schema(&schema),
            1,
        )
        .expect("read-only open ignores uncommitted tail");
        assert_eq!(ro_set.next_lsn(), 4);
        let ro_recs: Vec<_> = ro_set
            .seek_lsn(1)
            .expect("seek 1")
            .collect::<Result<Vec<_>, _>>()
            .expect("stream committed");
        assert_eq!(ro_recs.len(), 3);
        assert_eq!(ro_recs[2].lsn, 3);

        // inspect_dir reports exact uncommitted_tail_bytes without mutating disk
        let insp = SegmentSet::inspect_dir(
            tmp.path(),
            &schema,
            RecoveryMode::Strict,
            StreamingLimits::for_schema(&schema),
        )
        .expect("inspect_dir");
        assert_eq!(
            insp.segments[0].uncommitted_tail_bytes,
            longer_bytes.len() as u64 - active_entry.file_bytes
        );

        // Reopen writer: preserves original full pre-truncation file inside quarantine/,
        // truncates live active segment to committed prefix, keeps next_lsn == 4 unchanged!
        let mut w2 = SegmentedWalWriter::open(
            tmp.path(),
            schema.clone(),
            policy,
            WriterOpenOptions::default(),
        )
        .expect("writer open drops tail safely");
        assert_eq!(w2.next_lsn(), 4, "next_lsn must remain strictly unchanged");
        assert_eq!(
            w2.recovery_summary().dropped_uncommitted_tail_bytes,
            longer_bytes.len() as u64 - active_entry.file_bytes
        );
        assert_eq!(
            w2.recovery_summary().quarantined_files.len(),
            1,
            "original pre-truncation file must be preserved in quarantine/"
        );
        let q_path = tmp.path().join(&w2.recovery_summary().quarantined_files[0]);
        assert_eq!(
            fs::read(&q_path).expect("read quarantined pre-truncation file"),
            longer_bytes,
            "quarantined file must preserve full original bytes including dropped tail"
        );
        assert_eq!(
            fs::metadata(&active_path).unwrap().len(),
            active_entry.file_bytes,
            "live active segment must be truncated to committed prefix"
        );

        // Append record 4 cleanly at next_lsn == 4
        let r4 = w2.append(&commit_rec(400, false)).expect("append 4");
        assert_eq!(r4.lsn, 4);
        w2.finish().expect("finish w2");

        let final_set = SegmentSet::open(
            tmp.path(),
            &schema,
            RecoveryMode::Strict,
            StreamingLimits::for_schema(&schema),
            1,
        )
        .expect("final open");
        let final_recs: Vec<_> = final_set
            .seek_lsn(1)
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(final_recs.len(), 4);
        assert_eq!(final_recs[3].lsn, 4);
        assert_eq!(final_recs[3].record.fields[0].1, FieldValue::U64(400));
    }

    // (b) Active segment truncated inside committed data OR modified inside 0..file_bytes:
    // BOTH SegmentSet::open AND SegmentedWalWriter::open fail closed with E_SEG_MANIFEST_MISMATCH (exit 11)!
    for corrupt_kind in ["truncate", "bitflip"] {
        let tmp = TempDir::new(&format!("active-{corrupt_kind}"));
        let mut w = SegmentedWalWriter::open(
            tmp.path(),
            schema.clone(),
            policy,
            WriterOpenOptions::default(),
        )
        .expect("open");
        for i in 1u64..=3 {
            w.append(&commit_rec(i, true)).expect("append");
        }
        let committed = w.finish().expect("finish");
        let active_path = tmp.path().join(&committed.segments[0].filename);
        let orig = fs::read(&active_path).unwrap();
        let manifest_before = fs::read(tmp.path().join(MANIFEST_FILENAME)).unwrap();

        if corrupt_kind == "truncate" {
            fs::write(&active_path, &orig[..orig.len() - 5]).unwrap();
        } else {
            let mut bad = orig.clone();
            bad[10] ^= 0x80;
            fs::write(&active_path, &bad).unwrap();
        }

        let r_err = match SegmentSet::open(
            tmp.path(),
            &schema,
            RecoveryMode::Strict,
            StreamingLimits::for_schema(&schema),
            1,
        ) {
            Ok(_) => panic!("reader must fail closed on {corrupt_kind}"),
            Err(e) => e,
        };
        assert_eq!(r_err.code, ErrorCode::ESegManifestMismatch);
        assert_eq!(r_err.code.exit_code(), 11);

        let w_err = match SegmentedWalWriter::open(
            tmp.path(),
            schema.clone(),
            policy,
            WriterOpenOptions::default(),
        ) {
            Ok(_) => panic!("writer must fail closed on {corrupt_kind}"),
            Err(e) => e,
        };
        assert_eq!(w_err.code, ErrorCode::ESegManifestMismatch);
        assert_eq!(w_err.code.exit_code(), 11);

        // Manifest (and next_lsn) untouched on disk
        assert_eq!(
            fs::read(tmp.path().join(MANIFEST_FILENAME)).unwrap(),
            manifest_before
        );
    }

    // (c) Unreferenced .wal quarantine (>= prune_floor_lsn & non-canonical) vs obsolete (< prune_floor_lsn) unlink
    {
        let tmp = TempDir::new("orphan-quarantine");
        let small_policy = RotationPolicy {
            max_segment_bytes: 128,
            max_records_per_segment: 2,
        };
        let mut w = SegmentedWalWriter::open(
            tmp.path(),
            schema.clone(),
            small_policy,
            WriterOpenOptions::default(),
        )
        .expect("open");
        for i in 1u64..=6 {
            w.append(&commit_rec(i, true)).expect("append");
        }
        w.finish().expect("finish");

        // Compact away LSNs 1..3 so first_lsn == 3 (prune_floor_lsn == 3)
        let set = SegmentSet::open(
            tmp.path(),
            &schema,
            RecoveryMode::Strict,
            StreamingLimits::for_schema(&schema),
            1,
        )
        .expect("open");
        let (set_after, _) = set
            .compact_through_lsn(3, CompactionMode::FullSegmentsOnly, false)
            .expect("compact");
        assert_eq!(set_after.first_lsn(), Some(3));
        drop(set_after);

        // Place: (1) obsolete compaction leftover base_lsn=1 (< 3), (2) newer backup-era segment base_lsn=7 (>= 3), (3) non-canonical .wal
        let obs_name = format_segment_filename(1, 1).unwrap();
        let newer_name = format_segment_filename(99, 7).unwrap();
        let non_canon = "manual_backup.wal";
        fs::write(tmp.path().join(&obs_name), b"obsolete-bytes").unwrap();
        fs::write(tmp.path().join(&newer_name), b"precious-newer-records").unwrap();
        fs::write(tmp.path().join(non_canon), b"foreign-wal-bytes").unwrap();

        let w2 = SegmentedWalWriter::open(
            tmp.path(),
            schema.clone(),
            small_policy,
            WriterOpenOptions::default(),
        )
        .expect("reopen cleans obsolete and quarantines newer");
        assert_eq!(
            w2.recovery_summary().removed_obsolete_segments,
            vec![obs_name.clone()]
        );
        assert!(!tmp.path().join(&obs_name).exists());
        assert!(!tmp.path().join(&newer_name).exists());
        assert!(!tmp.path().join(non_canon).exists());

        let qdir = tmp.path().join(QUARANTINE_DIRNAME);
        assert_eq!(
            fs::read(qdir.join(&newer_name)).unwrap(),
            b"precious-newer-records"
        );
        assert_eq!(
            fs::read(qdir.join(non_canon)).unwrap(),
            b"foreign-wal-bytes"
        );
        assert_eq!(w2.recovery_summary().quarantined_files.len(), 2);
        drop(w2);

        // Also test empty-set prune_floor_lsn == next_lsn (7): base_lsn=7 quarantined, base_lsn=5 unlinked
        let set2 = SegmentSet::open(
            tmp.path(),
            &schema,
            RecoveryMode::Strict,
            StreamingLimits::for_schema(&schema),
            1,
        )
        .expect("open 2");
        let (empty_set, _) = set2
            .compact_through_lsn(7, CompactionMode::FullSegmentsOnly, false)
            .expect("compact all");
        assert!(empty_set.segments().is_empty());
        assert_eq!(empty_set.next_lsn(), 7);
        drop(empty_set);

        let below_floor = format_segment_filename(50, 5).unwrap();
        let at_floor = format_segment_filename(51, 7).unwrap();
        fs::write(tmp.path().join(&below_floor), b"below").unwrap();
        fs::write(tmp.path().join(&at_floor), b"at-floor-preserve").unwrap();

        let w3 = SegmentedWalWriter::open(
            tmp.path(),
            schema.clone(),
            small_policy,
            WriterOpenOptions::default(),
        )
        .expect("reopen empty set");
        assert_eq!(
            w3.recovery_summary().removed_obsolete_segments,
            vec![below_floor.clone()]
        );
        assert!(!tmp.path().join(&below_floor).exists());
        assert_eq!(
            fs::read(qdir.join(&at_floor)).unwrap(),
            b"at-floor-preserve"
        );
    }
}

#[test]
fn compaction_all_five_crash_states_and_missing_manifest_fail_closed() {
    let schema = kv_schema();
    let policy = RotationPolicy {
        max_segment_bytes: 128,
        max_records_per_segment: 3,
    };

    let build_set = |tmp: &TempDir| {
        let mut w = SegmentedWalWriter::open(
            tmp.path(),
            schema.clone(),
            policy,
            WriterOpenOptions::default(),
        )
        .expect("open");
        for i in 1u64..=9 {
            w.append(&commit_rec(i, i % 2 == 0)).expect("append");
        }
        w.finish().expect("finish")
    };

    // Crash State 1: leftover .compact-tmp.*, .manifest-tmp.*, and dead-PID .walset.lock
    {
        let tmp = TempDir::new("crash-1-temps");
        build_set(&tmp);
        fs::write(tmp.path().join(".compact-tmp.99999.1"), b"partial").unwrap();
        fs::write(tmp.path().join(".manifest-tmp.99999.2"), b"partial").unwrap();
        let host = local_lock_hostname().expect("local hostname");
        let ns = local_lock_pid_namespace().expect("local pid_ns");
        let boot = local_lock_boot_id().expect("local boot_id");
        fs::write(
            tmp.path().join(LOCK_FILENAME),
            format!("pid=4194300\nhost={host}\npid_ns={ns}\nboot_id={boot}\ncreated_utc_secs=1\n"),
        )
        .unwrap();

        let ro = SegmentSet::open(
            tmp.path(),
            &schema,
            RecoveryMode::Strict,
            StreamingLimits::for_schema(&schema),
            2,
        )
        .expect("read-only open ignores temp files and lock");
        assert_eq!(ro.next_lsn(), 10);

        let w = SegmentedWalWriter::open(
            tmp.path(),
            schema.clone(),
            policy,
            WriterOpenOptions {
                set_id: None,
                break_stale_lock: true,
            },
        )
        .expect("writer cleans temp files after breaking stale lock");
        assert_eq!(w.recovery_summary().removed_temp_files.len(), 2);
        assert!(!tmp.path().join(".compact-tmp.99999.1").exists());
        assert!(!tmp.path().join(".manifest-tmp.99999.2").exists());
    }

    // Crash State 2: uncommitted RewriteBoundary S_new present alongside pre-compaction manifest
    {
        let tmp = TempDir::new("crash-2-uncommitted-snew");
        let m = build_set(&tmp);
        let s_new_name = format_segment_filename(m.next_seq, 5).unwrap();
        fs::write(tmp.path().join(&s_new_name), b"uncommitted-snew").unwrap();

        let ro = SegmentSet::open(
            tmp.path(),
            &schema,
            RecoveryMode::Strict,
            StreamingLimits::for_schema(&schema),
            2,
        )
        .expect("readers ignore uncommitted S_new");
        let recs: Vec<_> = ro
            .seek_lsn(1)
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(recs.len(), 9);

        let w = SegmentedWalWriter::open(
            tmp.path(),
            schema.clone(),
            policy,
            WriterOpenOptions::default(),
        )
        .expect("writer quarantines uncommitted S_new");
        assert_eq!(w.recovery_summary().quarantined_files.len(), 1);
        assert_eq!(
            fs::read(tmp.path().join(QUARANTINE_DIRNAME).join(&s_new_name)).unwrap(),
            b"uncommitted-snew"
        );
    }

    // Crash State 3 & 4: post-compaction manifest committed while obsolete prefix + S_old remain (full & partial unlink)
    {
        let tmp = TempDir::new("crash-3-4-post-commit-leftovers");
        let m_before = build_set(&tmp);
        let old_seg0 = m_before.segments[0].filename.clone();
        let old_seg0_bytes = fs::read(tmp.path().join(&old_seg0)).unwrap();
        let old_seg1 = m_before.segments[1].filename.clone();
        let old_seg1_bytes = fs::read(tmp.path().join(&old_seg1)).unwrap();

        let set = SegmentSet::open(
            tmp.path(),
            &schema,
            RecoveryMode::Strict,
            StreamingLimits::for_schema(&schema),
            2,
        )
        .expect("open");
        let (compacted, report) = set
            .compact_through_lsn(5, CompactionMode::RewriteBoundary, false)
            .expect("rewrite-boundary compact before LSN 5");
        assert!(report.applied);
        assert_eq!(compacted.first_lsn(), Some(5));
        assert_eq!(compacted.next_lsn(), 10);
        assert!(report.created_boundary_file.is_some());
        drop(compacted);

        // Recreate both obsolete seg0 and replaced boundary seg1 to simulate crash right after manifest rename (State 3)
        fs::write(tmp.path().join(&old_seg0), &old_seg0_bytes).unwrap();
        fs::write(tmp.path().join(&old_seg1), &old_seg1_bytes).unwrap();

        let ro = SegmentSet::open(
            tmp.path(),
            &schema,
            RecoveryMode::Strict,
            StreamingLimits::for_schema(&schema),
            2,
        )
        .expect("read-only open ignores post-compaction leftovers");
        let recs: Vec<_> = ro
            .seek_lsn(5)
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(recs.len(), 5);
        assert_eq!(recs[0].lsn, 5);
        assert_eq!(recs[4].lsn, 9);

        // Simulate partial unlink (State 4: old_seg0 gone, old_seg1 still present)
        fs::remove_file(tmp.path().join(&old_seg0)).unwrap();
        let w = SegmentedWalWriter::open(
            tmp.path(),
            schema.clone(),
            policy,
            WriterOpenOptions::default(),
        )
        .expect("writer finishes cleaning obsolete boundary segment");
        assert_eq!(
            w.recovery_summary().removed_obsolete_segments,
            vec![old_seg1.clone()]
        );
        assert!(!tmp.path().join(&old_seg1).exists());
    }

    // Crash State 5: 1-bit flipped MANIFEST.walset -> E_SEG_MANIFEST_CORRUPT (exit 11)
    {
        let tmp = TempDir::new("crash-5-manifest-flip");
        build_set(&tmp);
        let mp = tmp.path().join(MANIFEST_FILENAME);
        let mut raw = fs::read(&mp).unwrap();
        raw[5] ^= 0x01;
        fs::write(&mp, &raw).unwrap();

        let r_err = match SegmentSet::open(
            tmp.path(),
            &schema,
            RecoveryMode::Strict,
            StreamingLimits::for_schema(&schema),
            2,
        ) {
            Ok(_) => panic!("corrupt manifest must fail reader"),
            Err(e) => e,
        };
        assert_eq!(r_err.code, ErrorCode::ESegManifestCorrupt);
        assert_eq!(r_err.code.exit_code(), 11);

        let w_err = match SegmentedWalWriter::open(
            tmp.path(),
            schema.clone(),
            policy,
            WriterOpenOptions::default(),
        ) {
            Ok(_) => panic!("corrupt manifest must fail writer"),
            Err(e) => e,
        };
        assert_eq!(w_err.code, ErrorCode::ESegManifestCorrupt);
    }

    // Missing-manifest rule: .wal files present with NO MANIFEST.walset -> fails closed (never auto-initializes!)
    {
        let tmp = TempDir::new("missing-manifest-with-wal");
        build_set(&tmp);
        fs::remove_file(tmp.path().join(MANIFEST_FILENAME)).unwrap();

        let r_err = match SegmentSet::open(
            tmp.path(),
            &schema,
            RecoveryMode::Strict,
            StreamingLimits::for_schema(&schema),
            2,
        ) {
            Ok(_) => panic!("missing manifest with .wal files must fail reader"),
            Err(e) => e,
        };
        assert_eq!(r_err.code, ErrorCode::ESegManifestCorrupt);

        let w_err = match SegmentedWalWriter::open(
            tmp.path(),
            schema.clone(),
            policy,
            WriterOpenOptions::default(),
        ) {
            Ok(_) => panic!("missing manifest with .wal files must fail writer"),
            Err(e) => e,
        };
        assert_eq!(w_err.code, ErrorCode::ESegManifestCorrupt);
        assert!(
            !tmp.path().join(MANIFEST_FILENAME).exists(),
            "writer must NOT auto-initialize MANIFEST.walset over existing .wal files"
        );
    }
}

#[test]
fn monotonic_lsn_after_full_compaction_checked_overflow_and_panic_free_utf8_filenames() {
    let schema = kv_schema();
    let policy = RotationPolicy {
        max_segment_bytes: 128,
        max_records_per_segment: 3,
    };

    // 1. Compact ALL records (empty set); reopen writer; new record continues at previous next_lsn (never 1!)
    let tmp = TempDir::new("empty-compact-monotonic");
    let mut w = SegmentedWalWriter::open(
        tmp.path(),
        schema.clone(),
        policy,
        WriterOpenOptions::default(),
    )
    .expect("open");
    for i in 1u64..=6 {
        w.append(&commit_rec(i, true)).expect("append");
    }
    w.finish().expect("finish");

    let set = SegmentSet::open(
        tmp.path(),
        &schema,
        RecoveryMode::Strict,
        StreamingLimits::for_schema(&schema),
        2,
    )
    .expect("open");
    let (empty_set, report) = set
        .compact_through_lsn(7, CompactionMode::FullSegmentsOnly, false)
        .expect("compact all");
    assert!(report.applied);
    assert!(empty_set.segments().is_empty());
    assert_eq!(empty_set.first_lsn(), None);
    assert_eq!(empty_set.next_lsn(), 7);
    drop(empty_set);

    let mut w2 = SegmentedWalWriter::open(
        tmp.path(),
        schema.clone(),
        policy,
        WriterOpenOptions::default(),
    )
    .expect("reopen after full compaction");
    let r = w2
        .append(&commit_rec(777, false))
        .expect("append after empty");
    assert_eq!(
        r.lsn, 7,
        "LSN must continue monotonically from 7, never reset to 1"
    );
    w2.finish().expect("finish w2");

    // 2. Hostile manifest with base_lsn = u64::MAX and record_count = 2 -> E_SEG_LSN_OVERFLOW in debug AND release
    let overflow_manifest = WalSetManifest {
        schema_name: schema.name.clone(),
        schema_version: schema.version,
        schema_crc32c: schema.schema_crc32c,
        block_size: schema.block_size,
        set_id: 99,
        epoch: 1,
        next_lsn: 1,
        next_seq: 2,
        segments: vec![ManifestSegmentEntry {
            seq: 1,
            base_lsn: u64::MAX,
            record_count: 2,
            file_bytes: 40,
            crc32c: 0x1234_5678,
            state: SegmentState::Sealed,
            filename: format_segment_filename(1, u64::MAX).unwrap(),
        }],
    };
    let overflow_err =
        parse_and_validate_manifest(overflow_manifest.serialize().as_bytes(), &schema)
            .expect_err("u64::MAX + 2 must fail with E_SEG_LSN_OVERFLOW");
    assert_eq!(overflow_err.code, ErrorCode::ESegLsnOverflow);
    assert_eq!(overflow_err.code.exit_code(), 11);

    // 3. Panic-free filename parser: accepts valid & max, rejects +, multibyte 39-byte UTF-8, zeros, overflow
    assert_eq!(
        parse_segment_filename("seg-000001-lsn-00000000000000000001.wal").unwrap(),
        (1, 1)
    );
    assert_eq!(
        parse_segment_filename("seg-999999-lsn-18446744073709551615.wal").unwrap(),
        (999_999, u64::MAX)
    );
    let invalid_names = [
        // 39-byte multibyte UTF-8 with 'é' spanning bytes 9..=10
        "seg-00000\u{00e9}lsn-00000000000000000001.wal",
        // Leading '+' sign in LSN or seq
        "seg-000001-lsn-+0000000000000000001.wal",
        "seg-+00001-lsn-00000000000000000001.wal",
        // Zero seq or zero LSN
        "seg-000000-lsn-00000000000000000001.wal",
        "seg-000001-lsn-00000000000000000000.wal",
        // u64::MAX + 1 overflow
        "seg-000001-lsn-18446744073709551616.wal",
        // Uppercase extension / wrong length
        "seg-000001-lsn-00000000000000000001.WAL",
        "seg-000001-lsn-0000000000000000001.wal",
    ];
    for bad in invalid_names {
        let err = parse_segment_filename(bad).expect_err("invalid filename must be rejected");
        assert_eq!(
            err.code,
            ErrorCode::ESegInvalidName,
            "filename '{bad}' must be rejected with E_SEG_INVALID_NAME"
        );
    }
}

#[test]
fn manifested_sealed_segment_catches_all_five_tamper_classes_and_symlinks() {
    // Use block_size=32 schema with Put/Commit records so we can test all 5 manipulations deterministically
    let schema = parse_and_validate_schema(
        "schema integrity_wal;\nversion 1;\nblock_size 32;\nmax_record_bytes 4096;\nmax_segment_bytes 65536;\n\
         record Small @1 { v: u64; }\n\
         record Big @2 { data: bytes(max=256); }\n",
    )
    .expect("valid schema");

    let small_rec = |v: u64| RecordInput {
        record_name: "Small".to_string(),
        fields: vec![("v".to_string(), FieldValue::U64(v))],
    };
    let big_rec = |fill_a: u8, fill_b: u8| {
        // 4 B env + 4 B len + 80 B bytes = 88 B logical -> spans 4 blocks at block_size=32 (25 + 25 + 25 + 13):
        // FIRST(25B), MIDDLE_1(25B), MIDDLE_2(25B), LAST(13B) -> two equal-length MIDDLE fragments!
        let mut data = Vec::with_capacity(80);
        data.extend_from_slice(&[0x11u8; 17]); // finishes FIRST (8 + 17 = 25)
        data.extend_from_slice(&[fill_a; 25]); // exact MIDDLE #1
        data.extend_from_slice(&[fill_b; 25]); // exact MIDDLE #2
        data.extend_from_slice(&[0x99u8; 13]); // exact LAST
        RecordInput {
            record_name: "Big".to_string(),
            fields: vec![("data".to_string(), FieldValue::Bytes(data))],
        }
    };

    // Helper producing a WAL set with a sealed segment 0 and active segment 1
    let make_sealed = |tmp: &TempDir, seg0_recs: &[RecordInput]| {
        let policy = RotationPolicy {
            max_segment_bytes: 512,
            max_records_per_segment: seg0_recs.len(),
        };
        let mut w = SegmentedWalWriter::open(
            tmp.path(),
            schema.clone(),
            policy,
            WriterOpenOptions::default(),
        )
        .expect("open");
        for r in seg0_recs {
            w.append(r).expect("append seg0");
        }
        // Trigger rotation so seg0 becomes Sealed
        w.append(&small_rec(999)).expect("append seg1");
        w.finish().expect("finish")
    };

    // (a) Swap two equal-length FULL records in a sealed segment (use block_size=64 so both fit in block 0)
    {
        let bs64_schema = parse_and_validate_schema(
            "schema s64;\nversion 1;\nblock_size 64;\nmax_record_bytes 4096;\nmax_segment_bytes 65536;\n\
             record Small @1 { v: u64; }\n",
        )
        .unwrap();
        let tmp = TempDir::new("tamper-a-full-swap");
        let policy = RotationPolicy {
            max_segment_bytes: 256,
            max_records_per_segment: 2,
        };
        let mut w = SegmentedWalWriter::open(
            tmp.path(),
            bs64_schema.clone(),
            policy,
            WriterOpenOptions::default(),
        )
        .unwrap();
        w.append(&small_rec(1)).unwrap();
        w.append(&small_rec(2)).unwrap();
        w.append(&small_rec(3)).unwrap(); // seals seg0
        let m = w.finish().unwrap();
        let p = tmp.path().join(&m.segments[0].filename);
        let raw = fs::read(&p).unwrap();
        assert_eq!(raw.len(), 38); // two 19-byte FULL records
        let mut swapped = Vec::with_capacity(38);
        swapped.extend_from_slice(&raw[19..38]);
        swapped.extend_from_slice(&raw[0..19]);
        fs::write(&p, &swapped).unwrap();

        let err = SegmentSet::open(
            tmp.path(),
            &bs64_schema,
            RecoveryMode::Strict,
            StreamingLimits::for_schema(&bs64_schema),
            1,
        )
        .err()
        .expect("full swap must fail");
        assert_eq!(err.code, ErrorCode::ESegManifestMismatch);
        assert_eq!(err.code.exit_code(), 11);
    }

    // (b) Swap two equal-length MIDDLE fragments inside a sealed multi-block record
    {
        let tmp = TempDir::new("tamper-b-middle-swap");
        let m = make_sealed(&tmp, &[big_rec(0xAA, 0xBB)]);
        let p = tmp.path().join(&m.segments[0].filename);
        let raw = fs::read(&p).unwrap();
        assert_eq!(raw.len(), 32 * 3 + 20); // blk0=FIRST(32B), blk1=MIDDLE1(32B), blk2=MIDDLE2(32B), blk3=LAST(20B)
        let mut swapped = raw.clone();
        swapped[32..64].copy_from_slice(&raw[64..96]);
        swapped[64..96].copy_from_slice(&raw[32..64]);
        assert_ne!(swapped, raw);
        fs::write(&p, &swapped).unwrap();

        let err = SegmentSet::open(
            tmp.path(),
            &schema,
            RecoveryMode::Strict,
            StreamingLimits::for_schema(&schema),
            1,
        )
        .err()
        .expect("middle swap must fail");
        assert_eq!(err.code, ErrorCode::ESegManifestMismatch);
        assert_eq!(err.code.exit_code(), 11);
    }

    // (c) Delete a 32-byte whole-record block & (d) Duplicate block 0 in sealed segment
    {
        let tmp = TempDir::new("tamper-cd-block-del-dup");
        // Small record = 19B framed -> block0 gets rec0 (0..19) + pad? Wait: 32-19=13 >= 7!
        // Use a 25-byte logical Big record (17B bytes -> 4+4+17=25B logical -> 32B framed = EXACT 1 block!)
        let exact_block_rec = |fill: u8| RecordInput {
            record_name: "Big".to_string(),
            fields: vec![("data".to_string(), FieldValue::Bytes(vec![fill; 17]))],
        };
        let m = make_sealed(&tmp, &[exact_block_rec(0x11), exact_block_rec(0x22)]);
        let p = tmp.path().join(&m.segments[0].filename);
        let orig = fs::read(&p).unwrap();
        assert_eq!(orig.len(), 64); // two exact 32-byte whole-record blocks!

        // (c) Delete block 1
        fs::write(&p, &orig[..32]).unwrap();
        let err_del = SegmentSet::open(
            tmp.path(),
            &schema,
            RecoveryMode::Strict,
            StreamingLimits::for_schema(&schema),
            1,
        )
        .err()
        .expect("block deletion must fail");
        assert_eq!(err_del.code, ErrorCode::ESegManifestMismatch);

        // (d) Duplicate block 0 over block 1 (exact same length & record count!)
        let mut dup = Vec::with_capacity(64);
        dup.extend_from_slice(&orig[..32]);
        dup.extend_from_slice(&orig[..32]);
        fs::write(&p, &dup).unwrap();
        let err_dup = SegmentSet::open(
            tmp.path(),
            &schema,
            RecoveryMode::Strict,
            StreamingLimits::for_schema(&schema),
            1,
        )
        .err()
        .expect("block duplication must fail");
        assert_eq!(err_dup.code, ErrorCode::ESegManifestMismatch);
    }

    // (e) Transplant an equal-record-count segment from a different WAL with the same schema
    {
        let tmp1 = TempDir::new("tamper-e-wal1");
        let tmp2 = TempDir::new("tamper-e-wal2");
        let m1 = make_sealed(&tmp1, &[small_rec(10), small_rec(20)]);
        let m2 = make_sealed(&tmp2, &[small_rec(90), small_rec(80)]);
        let seg_from_wal2 = fs::read(tmp2.path().join(&m2.segments[0].filename)).unwrap();
        fs::write(tmp1.path().join(&m1.segments[0].filename), &seg_from_wal2).unwrap();

        let err = SegmentSet::open(
            tmp1.path(),
            &schema,
            RecoveryMode::Strict,
            StreamingLimits::for_schema(&schema),
            1,
        )
        .err()
        .expect("cross-WAL transplant must fail");
        assert_eq!(err.code, ErrorCode::ESegManifestMismatch);
        assert_eq!(err.code.exit_code(), 11);
    }

    // Symlinked segment & symlinked manifest -> E_IO_UNSAFE_INPUT_PATH (exit 2)
    {
        let tmp = TempDir::new("symlink-seg-manifest");
        let m = make_sealed(&tmp, &[small_rec(1)]);
        let seg_path = tmp.path().join(&m.segments[0].filename);
        let moved = tmp.path().join("real_target.bin");
        fs::rename(&seg_path, &moved).unwrap();
        symlink(&moved, &seg_path).unwrap();

        let err_seg = SegmentSet::open(
            tmp.path(),
            &schema,
            RecoveryMode::Strict,
            StreamingLimits::for_schema(&schema),
            1,
        )
        .err()
        .expect("symlinked segment must fail");
        assert_eq!(err_seg.code, ErrorCode::EIoUnsafeInputPath);
        assert_eq!(err_seg.code.exit_code(), 2);

        // Restore segment, symlink manifest
        fs::remove_file(&seg_path).unwrap();
        fs::rename(&moved, &seg_path).unwrap();
        let mp = tmp.path().join(MANIFEST_FILENAME);
        let moved_m = tmp.path().join("real_manifest.bin");
        fs::rename(&mp, &moved_m).unwrap();
        symlink(&moved_m, &mp).unwrap();

        let err_m = SegmentSet::open(
            tmp.path(),
            &schema,
            RecoveryMode::Strict,
            StreamingLimits::for_schema(&schema),
            1,
        )
        .err()
        .expect("symlinked manifest must fail");
        assert_eq!(err_m.code, ErrorCode::EIoUnsafeInputPath);
        assert_eq!(err_m.code.exit_code(), 2);
    }

    // Verify crc32c helper imported cleanly
    assert_eq!(crc32c(b""), 0);
}

#[test]
fn concurrent_stale_lock_breakers_are_mutually_exclusive_and_lose_zero_records() {
    use std::sync::{Arc, Barrier};
    use std::thread;

    let schema = kv_schema();
    let policy = RotationPolicy {
        max_segment_bytes: 512,
        max_records_per_segment: 64,
    };
    let tmp = TempDir::new("concurrent-stale-breakers");
    let host = local_lock_hostname().expect("local host");
    let ns = local_lock_pid_namespace().expect("local pid_ns");
    let boot = local_lock_boot_id().expect("local boot_id");
    let stale_payload =
        format!("pid=4194300\nhost={host}\npid_ns={ns}\nboot_id={boot}\ncreated_utc_secs=1\n");

    // Seed initial committed record at LSN 1
    let mut seed_w = SegmentedWalWriter::open(
        tmp.path(),
        schema.clone(),
        policy,
        WriterOpenOptions::default(),
    )
    .expect("seed open");
    seed_w.append(&commit_rec(1, true)).expect("seed append");
    seed_w.finish().expect("seed finish");

    let mut acknowledged: Vec<(u64, u64)> = vec![(1, 1)];
    const THREADS: usize = 4;
    const ROUNDS: usize = 12;

    for round in 0..ROUNDS {
        fs::write(tmp.path().join(LOCK_FILENAME), &stale_payload).expect("plant stale lock");

        let barrier = Arc::new(Barrier::new(THREADS));
        let mut handles = Vec::with_capacity(THREADS);
        for tid in 0..THREADS {
            let dir = tmp.path().to_path_buf();
            let sch = schema.clone();
            let b = Arc::clone(&barrier);
            let tx_id = ((round as u64 + 1) * 1000) + tid as u64;
            handles.push(thread::spawn(move || {
                b.wait();
                match SegmentedWalWriter::open(
                    &dir,
                    sch,
                    policy,
                    WriterOpenOptions {
                        set_id: None,
                        break_stale_lock: true,
                    },
                ) {
                    Ok(mut w) => {
                        let receipt = w.append(&commit_rec(tx_id, true)).expect("append");
                        w.sync().expect("sync");
                        let _ = w.finish().expect("finish");
                        Ok((receipt.lsn, tx_id))
                    }
                    Err(e) => Err(e),
                }
            }));
        }

        let mut winners = Vec::new();
        for h in handles {
            match h.join().expect("join breaker thread") {
                Ok(pair) => winners.push(pair),
                Err(e) => assert_eq!(
                    e.code,
                    ErrorCode::ESegLocked,
                    "losing breaker must fail closed with E_SEG_LOCKED, got {e}"
                ),
            }
        }
        assert_eq!(
            winners.len(),
            1,
            "round {round}: exactly one concurrent stale-lock breaker may succeed, got {winners:?}"
        );
        acknowledged.push(winners[0]);
        assert!(
            !tmp.path().join(LOCK_FILENAME).exists(),
            "round {round}: no lock file may remain after winner finishes"
        );
    }

    let set = SegmentSet::open(
        tmp.path(),
        &schema,
        RecoveryMode::Strict,
        StreamingLimits::for_schema(&schema),
        4,
    )
    .expect("final SegmentSet::open");
    let recs: Vec<_> = set
        .seek_lsn(1)
        .expect("seek 1")
        .collect::<Result<Vec<_>, _>>()
        .expect("stream all");
    assert_eq!(recs.len(), acknowledged.len());
    for (rec, &(want_lsn, want_tx)) in recs.iter().zip(acknowledged.iter()) {
        assert_eq!(rec.lsn, want_lsn);
        assert_eq!(rec.record.fields[0].1, FieldValue::U64(want_tx));
    }
}

#[test]
fn live_compaction_preserves_overlong_active_segment_in_quarantine_both_modes() {
    let schema = kv_schema();
    let policy = RotationPolicy {
        max_segment_bytes: 512,
        max_records_per_segment: 20,
    };

    for (label, compact_before, mode) in [
        ("full-segments", 4u64, CompactionMode::FullSegmentsOnly),
        ("rewrite-boundary", 2u64, CompactionMode::RewriteBoundary),
    ] {
        let tmp = TempDir::new(&format!("compact-quarantine-{label}"));
        let manifest_path = tmp.path().join(MANIFEST_FILENAME);

        // 1. Append 3 records, sync(), and save a backup copy of MANIFEST.walset
        let mut w = SegmentedWalWriter::open(
            tmp.path(),
            schema.clone(),
            policy,
            WriterOpenOptions::default(),
        )
        .expect("open writer");
        for i in 1u64..=3 {
            w.append(&commit_rec(i * 10, true)).expect("append 1..=3");
        }
        w.sync().expect("sync 3 records");
        let backup_manifest = fs::read(&manifest_path).expect("copy backup manifest");
        let active_filename = w.manifest().segments[0].filename.clone();

        // 2. Append 2 more records (LSNs 4 and 5) and sync(), committing all 5 records
        for i in 4u64..=5 {
            w.append(&commit_rec(i * 10, false)).expect("append 4..=5");
        }
        w.sync().expect("sync 5 records");
        let full_five_rec_bytes =
            fs::read(tmp.path().join(&active_filename)).expect("read 5-record active file");
        drop(w);

        // 3. Restore the older 3-record backup manifest
        fs::write(&manifest_path, &backup_manifest).expect("restore backup manifest");

        // 4. Open SegmentSet and run live compaction
        let set = SegmentSet::open(
            tmp.path(),
            &schema,
            RecoveryMode::Strict,
            StreamingLimits::for_schema(&schema),
            2,
        )
        .expect("open set against restored backup manifest");
        assert_eq!(set.next_lsn(), 4);

        let (after, report) = set
            .compact_through_lsn(compact_before, mode, false)
            .unwrap_or_else(|e| panic!("{label}: live compaction failed: {e}"));
        assert!(report.applied, "{label}: compaction must apply");
        assert_eq!(
            report.quarantined_files.len(),
            1,
            "{label}: over-long active segment must be preserved in quarantine/"
        );

        let qpath = tmp.path().join(&report.quarantined_files[0]);
        let preserved = fs::read(&qpath).unwrap_or_else(|e| {
            panic!("{label}: missing quarantined file {}: {e}", qpath.display())
        });
        assert_eq!(
            preserved, full_five_rec_bytes,
            "{label}: quarantined file must preserve full 5-record bytes including records 4 and 5"
        );

        // Confirm all 5 records (including LSNs 4 and 5 from the lost manifest) recover cleanly
        let recovered = recover_segment(&schema, &preserved, RecoveryMode::Strict)
            .expect("recover preserved quarantine file");
        assert_eq!(recovered.classification, RecoveryClassification::Clean);
        assert_eq!(recovered.records.len(), 5);
        assert_eq!(recovered.records[3].fields[0].1, FieldValue::U64(40));
        assert_eq!(recovered.records[4].fields[0].1, FieldValue::U64(50));

        // Verify post-compaction live set invariants
        assert_eq!(after.next_lsn(), 4);
        match mode {
            CompactionMode::FullSegmentsOnly => {
                assert!(after.segments().is_empty());
            }
            CompactionMode::RewriteBoundary => {
                assert_eq!(after.first_lsn(), Some(2));
                let live_recs: Vec<_> = after
                    .seek_lsn(2)
                    .unwrap()
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap();
                assert_eq!(live_recs.len(), 2);
                assert_eq!(live_recs[0].lsn, 2);
                assert_eq!(live_recs[1].lsn, 3);
            }
        }
    }
}
