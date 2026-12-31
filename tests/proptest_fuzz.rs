#![forbid(unsafe_code)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Cursor, Read};
use std::process::Command;

use common::TempDir;
use wal_frame_compiler::codec::{
    decode_logical_record, encode_logical_record, FieldValue, RecordInput,
};
use wal_frame_compiler::codegen::emit_rust_codec;
use wal_frame_compiler::diagnostics::{analyze_repair_dry_run, diff_segments, RepairAction};
use wal_frame_compiler::error::ErrorCode;
use wal_frame_compiler::fault_inject::{
    inject_faults, oracle_crc32c_bitwise, oracle_evaluate_segment, oracle_mask_crc,
    verify_three_way_equivalence, DeterministicRng, FaultOp, FaultPlan,
};
use wal_frame_compiler::framing::{inspect_segment, WalEncoder};
use wal_frame_compiler::json_io::parse_ndjson_record_line;
use wal_frame_compiler::recovery::{recover_segment, RecoveryClassification, RecoveryMode};
use wal_frame_compiler::schema::{
    canonical_schema_text, parse_and_validate_schema, parse_and_validate_schema_bytes, FieldType,
    Schema,
};
use wal_frame_compiler::segment_set::{
    CompactionMode, RotationPolicy, SegmentSet, SegmentedWalWriter, WriterOpenOptions,
};
use wal_frame_compiler::streaming::{
    decode_logical_borrowed, FrameStreamReader, StreamingLimits, WalRecordStream,
};

const DEFAULT_FUZZ_SEED: u64 = 0x5741_4C56_3032_465A;

fn resolve_fuzz_seed() -> u64 {
    match std::env::var("WAL_FUZZ_SEED") {
        Ok(raw) => {
            let trimmed = raw.trim();
            if let Some(hex) = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"))
            {
                u64::from_str_radix(hex, 16).unwrap_or(DEFAULT_FUZZ_SEED)
            } else {
                trimmed.parse::<u64>().unwrap_or(DEFAULT_FUZZ_SEED)
            }
        }
        Err(_) => DEFAULT_FUZZ_SEED,
    }
}

/// Deterministic delta-debugging (`ddmin`) + single-byte/suffix shrinker.
fn shrink_bytes<F>(input: &[u8], mut fails: F) -> Vec<u8>
where
    F: FnMut(&[u8]) -> bool,
{
    let mut best = input.to_vec();
    if !fails(&best) {
        return best;
    }

    // 1. Delta-debugging chunk removal (ddmin)
    let mut n = 2usize;
    while best.len() >= 2 {
        let chunk_len = best.len().div_ceil(n);
        let mut reduced = false;
        let mut i = 0usize;
        while i < n && i * chunk_len < best.len() {
            let start = i * chunk_len;
            let end = (start + chunk_len).min(best.len());
            let mut candidate = Vec::with_capacity(best.len() - (end - start));
            candidate.extend_from_slice(&best[..start]);
            candidate.extend_from_slice(&best[end..]);
            if fails(&candidate) {
                best = candidate;
                n = n.saturating_sub(1).max(2);
                reduced = true;
                break;
            }
            i += 1;
        }
        if !reduced {
            if n >= best.len() {
                break;
            }
            n = (n * 2).min(best.len());
        }
    }

    // 2. Single-byte suffix/deletion & value simplification pass
    loop {
        let mut changed = false;
        if best.len() > 1 {
            for idx in (0..best.len()).rev() {
                let mut cand = best.clone();
                cand.remove(idx);
                if fails(&cand) {
                    best = cand;
                    changed = true;
                    break;
                }
            }
        }
        if !changed {
            for idx in 0..best.len() {
                if best[idx] != 0 {
                    let mut cand = best.clone();
                    cand[idx] = 0;
                    if fails(&cand) {
                        best = cand;
                        changed = true;
                        break;
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }

    best
}

struct ChunkedReader<'a> {
    data: &'a [u8],
    pos: usize,
    chunk: usize,
}

impl<'a> ChunkedReader<'a> {
    fn new(data: &'a [u8], chunk: usize) -> Self {
        Self {
            data,
            pos: 0,
            chunk: chunk.max(1),
        }
    }
}

impl Read for ChunkedReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.data.len() || buf.is_empty() {
            return Ok(0);
        }
        let take = self.chunk.min(buf.len()).min(self.data.len() - self.pos);
        buf[..take].copy_from_slice(&self.data[self.pos..self.pos + take]);
        self.pos += take;
        Ok(take)
    }
}

fn generate_random_schema_text(rng: &mut DeterministicRng, idx: usize) -> String {
    use std::fmt::Write as _;

    const BLOCK_SIZES: [usize; 6] = [32, 64, 256, 512, 4096, 32768];
    let bs = BLOCK_SIZES[rng.next_usize(BLOCK_SIZES.len())];
    let version = (rng.next_u64() % 65_534 + 1) as u16;
    let num_recs = rng.gen_range(1, 9);

    let mut s = String::new();
    let _ = writeln!(s, "schema prop_s_{idx};");
    let _ = writeln!(s, "version {version};");
    let _ = writeln!(s, "block_size {bs};");
    let _ = writeln!(s, "max_record_bytes 4096;");
    let _ = writeln!(s, "max_segment_bytes 65536;");

    for r in 0..num_recs {
        let tag = (r + 1) as u8;
        let num_fields = rng.gen_range(0, 17);
        let _ = writeln!(s, "record Rec_{r} @{tag} {{");
        for f in 0..num_fields {
            let ty_idx = if idx < 8 && f < 8 {
                f
            } else {
                rng.next_usize(8)
            };
            let ty_str = match ty_idx {
                0 => "bool".to_string(),
                1 => "u8".to_string(),
                2 => "u16".to_string(),
                3 => "u32".to_string(),
                4 => "u64".to_string(),
                5 => "i64".to_string(),
                6 => format!("bytes(max={})", rng.gen_range(1, 65)),
                _ => format!("utf8(max={})", rng.gen_range(1, 65)),
            };
            let _ = writeln!(s, "  fld_{f}: {ty_str};");
        }
        s.push_str("}\n");
    }
    s
}

fn generate_random_record(rng: &mut DeterministicRng, schema: &Schema) -> RecordInput {
    let rdef = &schema.records[rng.next_usize(schema.records.len())];
    let mut fields = Vec::with_capacity(rdef.fields.len());
    for fdef in &rdef.fields {
        let val = match fdef.ty {
            FieldType::Bool => FieldValue::Bool((rng.next_u8() & 1) == 1),
            FieldType::U8 => FieldValue::U8(rng.next_u8()),
            FieldType::U16 => FieldValue::U16(rng.next_u64() as u16),
            FieldType::U32 => FieldValue::U32(rng.next_u64() as u32),
            FieldType::U64 => FieldValue::U64(rng.next_u64()),
            FieldType::I64 => FieldValue::I64(rng.next_u64() as i64),
            FieldType::Bytes { max } => {
                let len = if max == 0 {
                    0
                } else {
                    rng.next_usize(max.min(48) + 1)
                };
                let mut v = Vec::with_capacity(len);
                for _ in 0..len {
                    v.push(rng.next_u8());
                }
                FieldValue::Bytes(v)
            }
            FieldType::Utf8 { max } => {
                let len = if max == 0 {
                    0
                } else {
                    rng.next_usize(max.min(48) + 1)
                };
                let mut st = String::with_capacity(len);
                for _ in 0..len {
                    let ch = (b'a' + (rng.next_u8() % 26)) as char;
                    st.push(ch);
                }
                FieldValue::Utf8(st)
            }
        };
        fields.push((fdef.name.clone(), val));
    }
    RecordInput {
        record_name: rdef.name.clone(),
        fields,
    }
}

fn make_raw_fragment(raw_type: u8, payload: &[u8]) -> Vec<u8> {
    let mut crc_in = Vec::with_capacity(1 + payload.len());
    crc_in.push(raw_type);
    crc_in.extend_from_slice(payload);
    let masked = oracle_mask_crc(oracle_crc32c_bitwise(&crc_in));
    let mut out = Vec::with_capacity(7 + payload.len());
    out.extend_from_slice(&masked.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    out.push(raw_type);
    out.extend_from_slice(payload);
    out
}

#[test]
fn delta_debugging_shrinker_minimizes_witness() {
    let mut synthetic = vec![0x41u8; 256];
    synthetic[73] = b'B';
    synthetic[120] = b'U';
    synthetic[199] = b'G';
    synthetic[240] = b'!';

    // Failure predicate: input contains bytes 'B', 'U', 'G', '!' in order
    let minimized = shrink_bytes(&synthetic, |buf| {
        let mut state = 0usize;
        for &b in buf {
            match (state, b) {
                (0, b'B') => state = 1,
                (1, b'U') => state = 2,
                (2, b'G') => state = 3,
                (3, b'!') => return true,
                _ => {}
            }
        }
        false
    });
    assert!(
        minimized.len() <= 4,
        "expected shrinker to minimize 256B witness to <=4 bytes, got {} ({:?})",
        minimized.len(),
        minimized
    );
    assert_eq!(minimized, b"BUG!");
}

#[test]
fn property_roundtrip_streaming_borrowed_and_oracle() {
    let seed = resolve_fuzz_seed();
    let mut rng = DeterministicRng::new(seed ^ 0x0001_0001);
    let tmp = TempDir::new("prop-roundtrip");

    for idx in 0..200usize {
        let text = generate_random_schema_text(&mut rng, idx);
        let schema = parse_and_validate_schema(&text).unwrap_or_else(|e| {
            panic!("seed=0x{seed:016x} idx={idx}: invalid generated schema: {e}\n{text}")
        });

        // Canonicalization idempotence
        let canon1 = canonical_schema_text(&schema);
        let schema2 = parse_and_validate_schema(&canon1).expect("reparse canonical");
        assert_eq!(schema.schema_crc32c, schema2.schema_crc32c);
        assert_eq!(canon1, canonical_schema_text(&schema2));

        // Compile deterministic sample of 5 randomized schemas via offline rustc -D warnings
        if idx % 40 == 0 {
            let code = emit_rust_codec(&schema);
            let cname = format!("prop_codec_{idx}");
            let src = tmp.write_file(&format!("{cname}.rs"), code.as_bytes());
            let rlib = tmp.path().join(format!("lib{cname}.rlib"));
            let out = Command::new("rustc")
                .args([
                    "--crate-type",
                    "lib",
                    "--edition",
                    "2021",
                    "-D",
                    "warnings",
                    "--crate-name",
                    &cname,
                    "-o",
                ])
                .arg(&rlib)
                .arg(&src)
                .output()
                .expect("spawn rustc");
            assert!(
                out.status.success(),
                "seed=0x{seed:016x} idx={idx}: rustc failed:\n{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }

        // Encode randomized records & verify round-trip across recover, streaming (1B & 17B chunks),
        // borrowed decode, oracle, and diff_segments
        let num_recs = rng.gen_range(0, 12);
        let mut enc = WalEncoder::from_schema(&schema);
        let mut inputs = Vec::with_capacity(num_recs);
        let mut logical_wires = Vec::with_capacity(num_recs);
        for _ in 0..num_recs {
            let rec = generate_random_record(&mut rng, &schema);
            let wire = encode_logical_record(&schema, &rec).expect("encode logical");
            let owned = decode_logical_record(&schema, &wire).expect("owned decode");
            let borrowed = decode_logical_borrowed(&schema, &wire).expect("borrowed decode");
            assert_eq!(borrowed.into_owned(), owned);
            if enc.push_logical_record(&wire).is_ok() {
                inputs.push(rec);
                logical_wires.push(wire);
            }
        }
        let wal = enc.finish();

        let verdict = verify_three_way_equivalence(&schema, &wal, RecoveryMode::Strict)
            .unwrap_or_else(|e| panic!("seed=0x{seed:016x} idx={idx}: {e}"));
        assert_eq!(verdict.classification, RecoveryClassification::Clean);
        assert_eq!(verdict.records_recovered, inputs.len());
        assert_eq!(verdict.canonical_record_payloads, logical_wires);

        // 1-byte and 17-byte chunked streaming parity
        let limits = StreamingLimits::for_schema(&schema);
        let expected_recs = recover_segment(&schema, &wal, RecoveryMode::Strict)
            .unwrap()
            .records;
        for chunk in [1usize, 17] {
            let stream = WalRecordStream::new(
                ChunkedReader::new(&wal, chunk),
                &schema,
                RecoveryMode::Strict,
                limits,
            )
            .expect("chunked stream");
            let got: Vec<_> = stream
                .into_owned_iter()
                .collect::<Result<Vec<_>, _>>()
                .expect("chunked collect");
            assert_eq!(got, expected_recs);
        }

        // Self-diff is always equal
        let diff = diff_segments(
            &schema,
            Cursor::new(&wal),
            Cursor::new(&wal),
            RecoveryMode::Strict,
            false,
        )
        .expect("self diff");
        assert!(diff.equal);
    }
}

#[test]
fn property_segmented_rotation_seek_and_compaction() {
    let seed = resolve_fuzz_seed();
    let mut rng = DeterministicRng::new(seed ^ 0x0002_0002);
    let schema = parse_and_validate_schema(
        "schema seg_prop;\nversion 2;\nblock_size 64;\nmax_record_bytes 1024;\nmax_segment_bytes 16384;\n\
         record Event @1 { id: u64; flag: bool; tag_name: utf8(max=32); body: bytes(max=48); }\n\
         record Ping @2 { seq: u32; }\n",
    )
    .expect("valid seg_prop schema");

    const STRIDES: [usize; 4] = [1, 3, 7, 16];

    for case_idx in 0..60usize {
        let tmp = TempDir::new(&format!("prop-seg-{case_idx}"));
        let max_seg_bytes = rng.gen_range(128, 512);
        let max_recs_per_seg = rng.gen_range(1, 7);
        let stride = STRIDES[case_idx % STRIDES.len()];

        let policy = RotationPolicy {
            max_segment_bytes: max_seg_bytes,
            max_records_per_segment: max_recs_per_seg,
        };
        let mut writer = SegmentedWalWriter::open(
            tmp.path(),
            schema.clone(),
            policy,
            WriterOpenOptions::default(),
        )
        .expect("open writer");

        let count = rng.gen_range(1, 25);
        let mut wires = Vec::with_capacity(count);
        for i in 0..count {
            let rec = generate_random_record(&mut rng, &schema);
            let wire = encode_logical_record(&schema, &rec).expect("encode");
            let receipt = writer.append(&rec).expect("append");
            assert_eq!(receipt.lsn, (i + 1) as u64);
            wires.push(wire);
            if rng.next_u8() % 5 == 0 {
                writer.sync().expect("intermediate sync");
            }
        }
        let manifest = writer.finish().expect("finish");
        assert_eq!(manifest.next_lsn, (count + 1) as u64);
        assert!(manifest.epoch >= 1);

        let set = SegmentSet::open(
            tmp.path(),
            &schema,
            RecoveryMode::Strict,
            StreamingLimits::for_schema(&schema),
            stride,
        )
        .expect("open set");
        assert_eq!(set.next_lsn(), (count + 1) as u64);

        // Verify boundary & random LSN seeks
        let probe_lsns = [
            1u64,
            (count as u64).max(1),
            rng.gen_range(1, count + 1) as u64,
        ];
        for target in probe_lsns {
            let streamed: Vec<_> = set
                .seek_lsn(target)
                .expect("seek")
                .collect::<Result<Vec<_>, _>>()
                .expect("stream");
            assert_eq!(streamed.len(), count - (target as usize - 1));
            for (k, item) in streamed.iter().enumerate() {
                let want = target + k as u64;
                assert_eq!(item.lsn, want);
                let got_wire = encode_logical_record(
                    &schema,
                    &RecordInput {
                        record_name: item.record.record_name.clone(),
                        fields: item.record.fields.clone(),
                    },
                )
                .unwrap();
                assert_eq!(got_wire, wires[want as usize - 1]);
            }
        }

        // Compaction: alternate FullSegmentsOnly, RewriteBoundary, and full empty-set compaction
        let (compact_before, cmode) = match case_idx % 3 {
            0 => (
                rng.gen_range(1, count + 2) as u64,
                CompactionMode::FullSegmentsOnly,
            ),
            1 => (
                rng.gen_range(1, count + 1) as u64,
                CompactionMode::RewriteBoundary,
            ),
            _ => ((count + 1) as u64, CompactionMode::FullSegmentsOnly), // full empty-set compaction!
        };

        let plan = set
            .plan_compaction(compact_before, cmode)
            .expect("plan compaction");
        let (after_set, report) = set
            .compact_through_lsn(compact_before, cmode, false)
            .expect("live compact");
        assert_eq!(report.plan, plan);
        assert_eq!(
            after_set.next_lsn(),
            (count + 1) as u64,
            "compaction must preserve next_lsn monotonically"
        );

        // Reopen freshly and verify remaining suffix
        let reopened = SegmentSet::open(
            tmp.path(),
            &schema,
            RecoveryMode::Strict,
            StreamingLimits::for_schema(&schema),
            stride,
        )
        .expect("reopen after compaction");
        assert_eq!(reopened.next_lsn(), (count + 1) as u64);

        if let Some(first) = reopened.first_lsn() {
            if cmode == CompactionMode::RewriteBoundary {
                assert_eq!(first, compact_before);
            }
            let suffix: Vec<_> = reopened
                .seek_lsn(first)
                .expect("seek post-compact")
                .collect::<Result<Vec<_>, _>>()
                .expect("stream post-compact");
            assert_eq!(suffix.len() as u64, reopened.next_lsn() - first);
        } else {
            // Empty set after full compaction: reopen writer and confirm next_lsn continues monotonically!
            let mut w2 = SegmentedWalWriter::open(
                tmp.path(),
                schema.clone(),
                policy,
                WriterOpenOptions::default(),
            )
            .expect("reopen empty writer");
            let r_next = w2
                .append(&generate_random_record(&mut rng, &schema))
                .expect("append after empty");
            assert_eq!(r_next.lsn, (count + 1) as u64);
            w2.finish().expect("finish w2");
        }
    }
}

#[derive(Default)]
struct FuzzCoverage {
    cells: BTreeMap<(&'static str, &'static str), usize>,
    stop_codes: BTreeMap<&'static str, usize>,
    distinct_offsets: BTreeSet<usize>,
    multiblock_interior_faults: usize,
}

#[test]
fn fuzz_2500_adversarial_malformed_frames_panic_free_and_oracle_equiv() {
    let seed = resolve_fuzz_seed();
    let mut rng = DeterministicRng::new(seed ^ 0x0003_0003);

    // Compact multi-type schema exercising all framing & logical codec stop codes
    let schema = parse_and_validate_schema(
        "schema fuzz_wal;\nversion 1;\nblock_size 32;\nmax_record_bytes 96;\nmax_segment_bytes 65536;\n\
         record Put @1 { flag: bool; key: utf8(max=16); data: bytes(max=40); }\n\
         record Empty @2 {}\n",
    )
    .expect("valid fuzz schema");

    // Clean baseline with exact 2-byte trailer in block 0 + multi-block Put + trailing Empty
    let mut enc = WalEncoder::from_schema(&schema);
    let p_put_small = encode_logical_record(
        &schema,
        &RecordInput {
            record_name: "Put".to_string(),
            fields: vec![
                ("flag".to_string(), FieldValue::Bool(true)),
                ("key".to_string(), FieldValue::Utf8("k1".to_string())),
                (
                    "data".to_string(),
                    FieldValue::Bytes(vec![0x11, 0x22, 0x33]),
                ),
            ],
        },
    )
    .unwrap();
    // 4 env + 1 bool + 4+2 utf8 + 4+3 bytes = 18B logical -> 25B framed -> 32 - 25 = 7B leftover (0-len FIRST!)
    let p_empty = encode_logical_record(
        &schema,
        &RecordInput {
            record_name: "Empty".to_string(),
            fields: vec![],
        },
    )
    .unwrap();
    let p_put_big = encode_logical_record(
        &schema,
        &RecordInput {
            record_name: "Put".to_string(),
            fields: vec![
                ("flag".to_string(), FieldValue::Bool(false)),
                ("key".to_string(), FieldValue::Utf8("bigkey".to_string())),
                ("data".to_string(), FieldValue::Bytes(vec![0xAB; 36])),
            ],
        },
    )
    .unwrap();
    for r_i in 0..8usize {
        enc.push_logical_record(&p_put_small).unwrap();
        enc.push_logical_record(&p_empty).unwrap();
        if r_i % 2 == 0 {
            enc.push_logical_record(&p_put_big).unwrap();
        }
    }
    enc.push_logical_record(&p_put_small).unwrap();
    let baseline = enc.finish();

    // Also build a baseline with a concrete 2-byte trailer in block 0:
    // Empty(11B) + Put(key="", data=4B -> 17B logical? No: 4+1+4+0+4+4=17 -> 24B, 11+24=35 -> splits)
    // Put(flag, key="", data=1B -> 4+1+4+0+4+1=14B -> 21B) + wait: 11 + 11 = 22 -> leftover=10;
    // Empty(11B) + Put(flag, key="a", data="" -> 4+1+4+1+4+0=14B -> 21B? No 11+21=32 exact;
    // Put(flag, key="", data="" -> 13B logical -> 20B framed) + wait: 20 + 11 = 31 -> leftover = 1B trailer!!
    let p_put_tiny = encode_logical_record(
        &schema,
        &RecordInput {
            record_name: "Put".to_string(),
            fields: vec![
                ("flag".to_string(), FieldValue::Bool(true)),
                ("key".to_string(), FieldValue::Utf8(String::new())),
                ("data".to_string(), FieldValue::Bytes(Vec::new())),
            ],
        },
    )
    .unwrap();
    let mut enc_tr = WalEncoder::from_schema(&schema);
    enc_tr.push_logical_record(&p_put_tiny).unwrap(); // 20B
    enc_tr.push_logical_record(&p_empty).unwrap(); // 11B -> total 31B -> 1-byte trailer before next record!
    enc_tr.push_logical_record(&p_put_big).unwrap();
    enc_tr.push_logical_record(&p_put_small).unwrap();
    let baseline_with_trailer = enc_tr.finish();

    let mut cov = FuzzCoverage::default();

    for case_idx in 0..2_500usize {
        let wal = build_adversarial_wal(
            &mut rng,
            case_idx,
            &baseline,
            &baseline_with_trailer,
            &p_put_small,
            &p_put_big,
        );

        // Enforce deterministic linear iteration bound on oracle
        let max_iters = wal.len().div_ceil(7) + wal.len().div_ceil(schema.block_size) + 1;

        for mode in [RecoveryMode::Strict, RecoveryMode::TolerateCorruptTail] {
            let verdict = match verify_three_way_equivalence(&schema, &wal, mode) {
                Ok(v) => v,
                Err(msg) => {
                    let witness = shrink_bytes(&wal, |cand| {
                        verify_three_way_equivalence(&schema, cand, mode).is_err()
                    });
                    panic!(
                        "fuzz 3-way divergence at case={case_idx} seed=0x{seed:016x} mode={}: {msg}\nminimized witness ({} B): {:02x?}",
                        mode.as_str(),
                        witness.len(),
                        witness
                    );
                }
            };
            assert!(
                verdict.iterations <= max_iters,
                "oracle exceeded linear iteration bound: {} > {max_iters}",
                verdict.iterations
            );

            // FrameStreamReader parity with inspect_segment
            let expected_frames = inspect_segment(&wal, schema.block_size).expect("inspect");
            let mut fr = FrameStreamReader::new(
                Cursor::new(&wal),
                schema.block_size,
                schema.max_segment_bytes,
            )
            .expect("frame reader");
            let mut got_frames = Vec::new();
            while let Some(f) = fr.next_frame().expect("next_frame") {
                got_frames.push(f.to_inspection());
            }
            assert_eq!(got_frames, expected_frames, "case={case_idx} frame parity");

            // analyze_repair_dry_run decision-table invariant across EVERY case & mode
            let plan = analyze_repair_dry_run(&schema, &wal, mode);
            match verdict.classification {
                RecoveryClassification::Clean => {
                    assert_eq!(plan.action, RepairAction::None);
                    assert_eq!(plan.exit_code, 0);
                    assert!(plan.post_repair_verified);
                }
                RecoveryClassification::TornTail => {
                    assert_eq!(plan.action, RepairAction::Truncate);
                    assert_eq!(plan.exit_code, 4);
                    assert!(plan.post_repair_verified);
                }
                RecoveryClassification::CorruptTail => {
                    assert_eq!(
                        plan.action,
                        RepairAction::Refuse,
                        "CorruptTail MUST refuse repair in BOTH modes (case={case_idx}, mode={})",
                        mode.as_str()
                    );
                    assert_eq!(plan.exit_code, 10);
                    assert!(!plan.post_repair_verified);
                }
                RecoveryClassification::CorruptInterior => {
                    assert_eq!(plan.action, RepairAction::Refuse);
                    assert_eq!(plan.exit_code, 11);
                    assert!(!plan.post_repair_verified);
                }
            }

            // diff_segments against clean baseline never panics
            let _ = diff_segments(
                &schema,
                Cursor::new(&baseline),
                Cursor::new(&wal),
                mode,
                false,
            )
            .expect("diff_segments");

            // Track coverage
            *cov.cells
                .entry((mode.as_str(), verdict.classification.as_str()))
                .or_insert(0) += 1;
            if let Some(code) = verdict.stop_code {
                *cov.stop_codes.entry(code.as_str()).or_insert(0) += 1;
            }
            if let Some(off) = verdict.stop_offset {
                cov.distinct_offsets.insert(off);
                if verdict.classification == RecoveryClassification::CorruptInterior
                    && off / schema.block_size >= 1
                {
                    cov.multiblock_interior_faults += 1;
                }
            }
        }
    }

    // Non-vacuous coverage assertions
    for mode in [RecoveryMode::Strict, RecoveryMode::TolerateCorruptTail] {
        for cls in [
            RecoveryClassification::Clean,
            RecoveryClassification::TornTail,
            RecoveryClassification::CorruptTail,
            RecoveryClassification::CorruptInterior,
        ] {
            let cnt = cov
                .cells
                .get(&(mode.as_str(), cls.as_str()))
                .copied()
                .unwrap_or(0);
            assert!(
                cnt >= 10,
                "seed=0x{seed:016x}: coverage cell ({}, {}) hit {cnt} < 10",
                mode.as_str(),
                cls.as_str()
            );
        }
    }

    let required_stop_codes = [
        // All 13 reachable framing & torn-tail stop codes
        ErrorCode::TornHeaderEof,
        ErrorCode::TornPayloadEof,
        ErrorCode::TornFragmentChainEof,
        ErrorCode::TornZeroTailEof,
        ErrorCode::TornPartialTrailerEof,
        ErrorCode::TornTailCrcMismatch,
        ErrorCode::EFrameCrcMismatch,
        ErrorCode::EFrameNonzeroTrailer,
        ErrorCode::EFrameZeroType,
        ErrorCode::EFrameUnknownType,
        ErrorCode::EFrameLengthExceedsBlock,
        ErrorCode::EFrameBadSequence,
        ErrorCode::EFrameRecordTooLarge,
        // All 8 reachable logical codec stop codes
        ErrorCode::ECodecTruncated,
        ErrorCode::ECodecVersionMismatch,
        ErrorCode::ECodecUnknownTag,
        ErrorCode::ECodecReservedFlags,
        ErrorCode::ECodecInvalidBool,
        ErrorCode::ECodecFieldTooLarge,
        ErrorCode::ECodecInvalidUtf8,
        ErrorCode::ECodecTrailingBytes,
    ];
    for code in required_stop_codes {
        let cnt = cov.stop_codes.get(code.as_str()).copied().unwrap_or(0);
        assert!(
            cnt >= 1,
            "seed=0x{seed:016x}: required stop code {} was never reached in 2,500-case fuzz campaign",
            code.as_str()
        );
    }

    assert!(
        cov.distinct_offsets.len() >= 20,
        "expected >=20 distinct fault offsets, got {}",
        cov.distinct_offsets.len()
    );
    assert!(
        cov.multiblock_interior_faults >= 10,
        "expected >=10 multi-block interior faults (block >= 1), got {}",
        cov.multiblock_interior_faults
    );

    // Silence unused-import warning on oracle_evaluate_segment by spot-checking empty segment
    assert_eq!(
        oracle_evaluate_segment(&schema, &[], RecoveryMode::Strict)
            .unwrap()
            .classification,
        RecoveryClassification::Clean
    );
}

fn build_adversarial_wal(
    rng: &mut DeterministicRng,
    case_idx: usize,
    baseline: &[u8],
    baseline_with_trailer: &[u8],
    p_put_small: &[u8],
    p_put_big: &[u8],
) -> Vec<u8> {
    match case_idx % 25 {
        // 0: Clean baseline or clean record prefix
        0 => baseline.to_vec(),
        // 1: Raw random byte blob (0..=512 B)
        1 => {
            let n = rng.next_usize(513);
            let mut buf = Vec::with_capacity(n);
            for _ in 0..n {
                buf.push(rng.next_u8());
            }
            buf
        }
        // 2: TornWrite at random offset (hits TornHeaderEof, TornPayloadEof, TornFragmentChainEof)
        2 => {
            let cut = rng.gen_range(1, baseline.len());
            baseline[..cut].to_vec()
        }
        // 3: Exact TornPartialTrailerEof (cut inside block 0's 1-byte trailer? Wait: make a 3-byte trailer & cut 2B!)
        3 => {
            // Put a 27B FULL fragment at offset 0 -> rem=5B trailer -> append 2 zero bytes -> partial trailer EOF!
            let mut out = make_raw_fragment(1, &[1, 0, 2, 0]); // 11B
            out.extend_from_slice(&make_raw_fragment(1, &[1, 0, 2, 0])); // 22B
                                                                         // Add a 7B zero-len FULL? No, 11+18=29 -> 3B trailer. Put a 18B fragment (11B payload -> 18B)
            let mut p = vec![1, 0, 1, 0, 1];
            p.extend_from_slice(&0u32.to_le_bytes());
            p.extend_from_slice(&0u32.to_le_bytes()); // 13B logical -> 20B framed; Wait: 20B + 7B = 27B -> 5B trailer!
            let mut w = make_raw_fragment(1, &p); // 20B -> rem=12
                                                  // Actually use baseline_with_trailer prefix of 31B? No, rem=1 -> partial needs avail < rem, so rem >= 2!
                                                  // 11B (Empty) + 18B? Make Empty(11B) + Put(flag=1, key="ab", data="" -> 4+1+4+2+4+0=15B -> 22B -> 33B splits)
                                                  // One record of 28B framed (21B logical): 4+1+4+2+4+6 = 21B logical -> 28B framed -> rem = 4B trailer!
            let mut p21 = vec![1, 0, 1, 0, 1];
            p21.extend_from_slice(&2u32.to_le_bytes());
            p21.extend_from_slice(b"ab");
            p21.extend_from_slice(&6u32.to_le_bytes());
            p21.extend_from_slice(b"123456");
            w.clear();
            w.extend_from_slice(&make_raw_fragment(1, &p21)); // 28B -> rem=4B trailer
            let partial = rng.gen_range(1, 4);
            w.resize(w.len() + partial, 0u8);
            w
        }
        // 4: Exact TornHeaderEof (1..6 bytes after valid block/record)
        4 => {
            let mut w = make_raw_fragment(1, p_put_small);
            // 25B -> rem=7; append 1..6 header bytes!
            let hlen = rng.gen_range(1, 7);
            for _ in 0..hlen {
                w.push(rng.next_u8() | 1);
            }
            w
        }
        // 5: Exact TornFragmentChainEof (FIRST without LAST, optionally followed by zero tail)
        5 => {
            let mut w = make_raw_fragment(2, &p_put_big[..25]); // 32B block 0 = FIRST
            if rng.next_u8() % 2 == 0 {
                w.resize(w.len() + 32, 0u8);
            }
            w
        }
        // 6: PreallocatedZeroTail (TornZeroTailEof)
        6 => {
            inject_faults(
                baseline,
                32,
                &FaultPlan::new(vec![FaultOp::PreallocatedZeroTail {
                    zero_bytes: rng.gen_range(7, 96),
                }]),
            )
            .unwrap()
            .bytes
        }
        // 7: NonZeroTrailer (block 0 of baseline_with_trailer has 1-byte trailer at offset 31)
        7 => {
            inject_faults(
                baseline_with_trailer,
                32,
                &FaultPlan::new(vec![FaultOp::NonZeroTrailer {
                    block: 0,
                    trailer_index: 0,
                    value: rng.next_u8() | 1,
                }]),
            )
            .unwrap()
            .bytes
        }
        // 8: Interior bit flip across multi-block offsets -> CorruptInterior E_FRAME_CRC_MISMATCH
        8 => {
            let off = rng.gen_range(0, baseline.len() - 25);
            inject_faults(
                baseline,
                32,
                &FaultPlan::new(vec![FaultOp::BitFlip {
                    byte_offset: off,
                    bit: rng.next_u8() & 7,
                }]),
            )
            .unwrap()
            .bytes
        }
        // 9: Tail bit flip -> CorruptTail (Strict) / TornTailCrcMismatch (Tolerate)
        9 => {
            let off = rng.gen_range(baseline.len() - 20, baseline.len());
            inject_faults(
                baseline,
                32,
                &FaultPlan::new(vec![FaultOp::BitFlip {
                    byte_offset: off,
                    bit: rng.next_u8() & 7,
                }]),
            )
            .unwrap()
            .bytes
        }
        // 10: ZeroOutBlock on interior block -> E_FRAME_ZERO_TYPE CorruptInterior
        10 => {
            inject_faults(
                baseline,
                32,
                &FaultPlan::new(vec![FaultOp::ZeroOutBlock {
                    block_index: rng.gen_range(0, 3),
                }]),
            )
            .unwrap()
            .bytes
        }
        // 11: Unknown fragment type 0x05..=0xFF -> E_FRAME_UNKNOWN_TYPE (tail or interior)
        11 => {
            let mut w = baseline.to_vec();
            let blk_rem = 32 - (w.len() % 32);
            if blk_rem < 7 {
                w.resize(w.len() + blk_rem, 0u8);
            }
            let raw_ty = 5u8.saturating_add(rng.next_u8() % 200);
            w.extend_from_slice(&[0x12, 0x34, 0x56, 0x78, 0, 0, raw_ty]);
            w
        }
        // 12: Length bomb (0xFFFF or > rem - 7) -> E_FRAME_LENGTH_EXCEEDS_BLOCK
        12 => {
            let mut w = baseline.to_vec();
            let blk_rem = 32 - (w.len() % 32);
            if blk_rem < 7 {
                w.resize(w.len() + blk_rem, 0u8);
            }
            let bomb: u16 = if rng.next_u8() % 2 == 0 { 0xFFFF } else { 30 };
            w.extend_from_slice(&[0, 0, 0, 0]);
            w.extend_from_slice(&bomb.to_le_bytes());
            w.push(1);
            w.extend_from_slice(&[0x41; 4]);
            w
        }
        // 13: Valid-CRC illegal FSM sequence -> E_FRAME_BAD_SEQUENCE
        13 => {
            let bad_ty = if rng.next_u8() % 2 == 0 { 3 } else { 4 };
            inject_faults(
                baseline,
                32,
                &FaultPlan::new(vec![FaultOp::ReorderFragmentType {
                    fragment_index: rng.next_usize(3),
                    new_raw_type: bad_ty,
                    recompute_crc: true,
                }]),
            )
            .unwrap()
            .bytes
        }
        // 14: Oversize reassembled record (> max_record_bytes = 96) -> E_FRAME_RECORD_TOO_LARGE
        14 => {
            // 4 x 25B fragments = 100B > 96B
            let mut w = make_raw_fragment(2, &[0x41; 25]); // 32B block 0
            w.extend_from_slice(&make_raw_fragment(3, &[0x42; 25])); // 32B block 1
            w.extend_from_slice(&make_raw_fragment(3, &[0x43; 25])); // 32B block 2
            w.extend_from_slice(&make_raw_fragment(4, &[0x44; 25])); // 32B block 3 (100B > 96B!)
            w
        }
        // 15: Logical E_CODEC_TRUNCATED (2-byte envelope)
        15 => {
            let mut w = make_raw_fragment(1, &[1, 0]);
            if rng.next_u8() % 2 == 0 {
                w.extend_from_slice(&make_raw_fragment(1, &[1, 0, 2, 0]));
            }
            w
        }
        // 16: Logical E_CODEC_VERSION_MISMATCH
        16 => make_raw_fragment(1, &[99, 0, 2, 0]),
        // 17: Logical E_CODEC_UNKNOWN_TAG
        17 => make_raw_fragment(1, &[1, 0, 99, 0]),
        // 18: Logical E_CODEC_RESERVED_FLAGS
        18 => make_raw_fragment(1, &[1, 0, 2, 0x80]),
        // 19: Logical E_CODEC_INVALID_BOOL (bool = 0x02)
        19 => {
            let mut bad = p_put_small.to_vec();
            bad[4] = 0x02;
            make_raw_fragment(1, &bad)
        }
        // 20: Logical E_CODEC_FIELD_TOO_LARGE (varlen = 0xFFFF_FFFF OOM trap!)
        20 => {
            let mut bad = vec![1, 0, 1, 0, 1];
            bad.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
            bad.extend_from_slice(&[0x41; 4]);
            make_raw_fragment(1, &bad)
        }
        // 21: Logical E_CODEC_INVALID_UTF8
        21 => {
            let mut bad = p_put_small.to_vec();
            // key starts at byte 9 (4 env + 1 bool + 4 len)
            bad[9] = 0xFF;
            bad[10] = 0xFE;
            make_raw_fragment(1, &bad)
        }
        // 22: Logical E_CODEC_TRAILING_BYTES (Empty record + 1 extra byte)
        22 => make_raw_fragment(1, &[1, 0, 2, 0, 0xAA]),
        // 23: Multi-op FaultPlan chain (interior or tail corrupt + zero tail)
        23 => {
            let off = rng.next_usize(baseline.len());
            inject_faults(
                baseline,
                32,
                &FaultPlan::new(vec![
                    FaultOp::ByteCorrupt {
                        byte_offset: off,
                        xor_mask: rng.next_u8() | 1,
                    },
                    FaultOp::PreallocatedZeroTail {
                        zero_bytes: rng.gen_range(16, 64),
                    },
                ]),
            )
            .unwrap()
            .bytes
        }
        // 24: Random multi-byte corruption on baseline_with_trailer
        _ => {
            let mut w = baseline_with_trailer.to_vec();
            let flips = rng.gen_range(1, 5);
            for _ in 0..flips {
                let off = rng.next_usize(w.len());
                w[off] ^= rng.next_u8() | 1;
            }
            w
        }
    }
}

#[test]
fn fuzz_1000_adversarial_schemas_and_ndjson_panic_free() {
    let seed = resolve_fuzz_seed();
    let mut rng = DeterministicRng::new(seed ^ 0x0004_0004);

    // Part A: 500 malformed .walschema inputs -> zero panics, exit_code == 3, >= 8 distinct error codes
    let mut schema_err_codes = BTreeSet::new();
    let templates: [&[u8]; 12] = [
        b"schema a;\0version 1;\n",
        &[0xFF, 0xFE, 0x00, 0x80],
        b"schema unsafe;\nversion 1;\nrecord R @1 {}\n",
        b"schema s;\nversion 0;\nrecord R @1 {}\n",
        b"schema s;\nversion 1;\nblock_size 33;\nrecord R @1 {}\n",
        b"schema s;\nversion 1;\nmax_record_bytes 2;\nrecord R @1 {}\n",
        b"schema s;\nversion 1;\nmax_segment_bytes 16;\nrecord R @1 {}\n",
        b"schema s;\nversion 1;\n",
        b"schema s;\nversion 1;\nrecord R @0 {}\n",
        b"schema s;\nversion 1;\nrecord R @1 {}\nrecord S @1 {}\n",
        b"schema s;\nversion 1;\nrecord R @1 { x: u8; x: u16; }\n",
        b"schema s;\nversion 1;\nrecord R @1 { x: bytes(max=99999999); }\n",
    ];

    for i in 0..500usize {
        let buf: Vec<u8> = if i < templates.len() {
            templates[i].to_vec()
        } else if i % 3 == 0 {
            // Mutate a template randomly
            let mut b = templates[rng.next_usize(templates.len())].to_vec();
            let pos = rng.next_usize(b.len().max(1));
            if pos < b.len() {
                b[pos] ^= rng.next_u8() | 1;
            }
            b
        } else {
            // Pure random ASCII/bytes
            let len = rng.next_usize(200);
            let mut b = Vec::with_capacity(len);
            for _ in 0..len {
                b.push(rng.next_u8());
            }
            b
        };

        if let Err(err) = parse_and_validate_schema_bytes(&buf) {
            assert_eq!(err.code.exit_code(), 3, "schema error must exit 3: {err}");
            schema_err_codes.insert(err.code.as_str());
        }
    }
    assert!(
        schema_err_codes.len() >= 8,
        "expected >=8 distinct schema error codes, got {} ({:?})",
        schema_err_codes.len(),
        schema_err_codes
    );

    // Part B: 500 hostile NDJSON lines -> zero panics, exit_code == 5, all 4 NDJSON/codec error families hit
    let ndjson_schema = parse_and_validate_schema(
        "schema ndjson_fuzz;\nversion 1;\nblock_size 64;\nmax_record_bytes 64;\nmax_segment_bytes 64;\n\
         record Small @1 { a: bytes(max=8); b: utf8(max=8); }\n",
    )
    .expect("valid ndjson fuzz schema");

    let mut ndjson_err_codes = BTreeSet::new();
    let hostile_lines = [
        "{not valid json",
        "{\"record\":\"Small\",\"fields\":{\"a\":\"00\",\"a\":\"01\"}}",
        "{\"record\":\"Unknown\",\"fields\":{}}",
        "{\"record\":\"Small\",\"fields\":{\"a\":123,\"b\":\"ok\"}}",
        "{\"record\":\"Small\",\"fields\":{\"a\":\"00112233445566778899\",\"b\":\"ok\"}}",
        "{\"record\":\"Small\",\"fields\":{\"a\":\"0011223344556677\",\"b\":\"abcdefgh\"}}",
        "{\"record\":\"Small\",\"fields\":{\"a\":\"zz\",\"b\":\"\"}}",
        "{\"record\":\"Small\",\"fields\":{\"a\":\"\",\"b\":\"\\u+041\"}}",
    ];

    let mut seg_enc = WalEncoder::from_schema(&ndjson_schema);
    for i in 0..500usize {
        let line = if i < hostile_lines.len() {
            hostile_lines[i].to_string()
        } else if i == hostile_lines.len() {
            // Second valid 28B record pushes framed size past max_segment_bytes=64 -> E_INPUT_SEGMENT_FULL
            "{\"record\":\"Small\",\"fields\":{\"a\":\"0011223344556677\",\"b\":\"abcdefgh\"}}"
                .to_string()
        } else if i % 4 == 0 {
            let base = hostile_lines[rng.next_usize(hostile_lines.len())];
            let mut s = base.to_string();
            s.push((b'!' + (rng.next_u8() % 60)) as char);
            s
        } else {
            let len = rng.next_usize(128);
            let mut s = String::with_capacity(len);
            for _ in 0..len {
                s.push((0x20 + (rng.next_u8() % 95)) as char);
            }
            s
        };

        let res = parse_ndjson_record_line(&ndjson_schema, &line)
            .and_then(|rec| encode_logical_record(&ndjson_schema, &rec))
            .and_then(|wire| seg_enc.push_logical_record(&wire));
        if let Err(err) = res {
            assert_eq!(
                err.code.exit_code(),
                5,
                "NDJSON/codec error must exit 5: {err}"
            );
            ndjson_err_codes.insert(err.code.as_str());
        }
    }

    for expected_code in [
        ErrorCode::EInputJsonSyntax,
        ErrorCode::EInputSchemaMismatch,
        ErrorCode::ECodecFieldTooLarge,
        ErrorCode::EInputSegmentFull,
    ] {
        assert!(
            ndjson_err_codes.contains(expected_code.as_str()),
            "expected NDJSON/codec error family {} to be hit; hit={:?}",
            expected_code.as_str(),
            ndjson_err_codes
        );
    }
}
