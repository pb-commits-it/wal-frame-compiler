#![forbid(unsafe_code)]

mod common;

use std::fs;
use std::io::{BufWriter, Write};
use std::process::{Command, Stdio};

use common::{
    bin_path, hex_to_bytes, load_fixtures, parse_json, run_cli, run_cli_under_vsz_cap,
    test_crc32c_bitwise, test_mask_crc, TempDir,
};
use wal_frame_compiler::codec::{encode_logical_record, FieldValue, RecordInput};
use wal_frame_compiler::diagnostics::{encode_sarif_artifact_uri, MAX_SARIF_INSPECT_FINDINGS};
use wal_frame_compiler::schema::parse_and_validate_schema;
use wal_frame_compiler::segment_set::{
    local_lock_boot_id, local_lock_hostname, local_lock_pid_namespace, RotationPolicy,
    SegmentedWalWriter, WriterOpenOptions, LOCK_FILENAME,
};

fn fixture_schema(id: &str) -> String {
    load_fixtures()
        .req("schema_vectors")
        .as_arr()
        .iter()
        .find(|s| s.req("id").as_str() == id)
        .unwrap()
        .req("schema_text")
        .as_str()
        .to_string()
}

fn fixture_wal(id: &str) -> Vec<u8> {
    hex_to_bytes(
        load_fixtures()
            .req("wal_vectors")
            .as_arr()
            .iter()
            .find(|v| v.req("id").as_str() == id)
            .unwrap()
            .req("wal_hex")
            .as_str(),
    )
}

fn sorted_dir_entries(dir: &std::path::Path) -> Vec<String> {
    let mut entries: Vec<String> = fs::read_dir(dir)
        .expect("read_dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    entries.sort();
    entries
}

#[test]
fn sarif_golden_snapshot_lex_rules_and_rfc3986_uri_encoding() {
    // 1. Direct RFC 3986 URI encoding checks (including Unix '\' -> %5C and '-' -> "stdin")
    assert_eq!(encode_sarif_artifact_uri("-"), "stdin");
    assert_eq!(
        encode_sarif_artifact_uri("my wal #1 %test\\a.wal"),
        "my%20wal%20%231%20%25test%5Ca.wal"
    );
    assert_eq!(
        encode_sarif_artifact_uri("sub/dir/seg-000001_~ok.wal"),
        "sub/dir/seg-000001_~ok.wal"
    );

    // 2. Byte-exact golden SARIF 2.1.0 snapshot on WAL-C01 via CLI with relative filename
    let tmp = TempDir::new("sarif-golden");
    let sp = tmp.write_file("kv.walschema", fixture_schema("SCH-V01").as_bytes());
    let special_name = "my wal #1 %test\\a.wal";
    tmp.write_file(special_name, &fixture_wal("WAL-C01"));

    // Run CLI with cwd = tmp.path() passing the relative special filename so no host path leaks
    let out = Command::new(bin_path())
        .current_dir(tmp.path())
        .args([
            "recover",
            "--schema",
            sp.to_str().unwrap(),
            "--input",
            special_name,
            "--format",
            "sarif",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn recover --format sarif");
    assert_eq!(out.status.code(), Some(11));

    let got = String::from_utf8(out.stdout).expect("utf8 sarif");
    let version = env!("CARGO_PKG_VERSION");
    let expected_golden = format!(
        "{{\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\",\"version\":\"2.1.0\",\"runs\":[{{\"tool\":{{\"driver\":{{\"name\":\"wal-frame-compiler\",\"version\":\"{version}\",\"rules\":[{{\"id\":\"E_FRAME_CRC_MISMATCH\",\"shortDescription\":{{\"text\":\"Physical fragment Castagnoli CRC-32C mismatch\"}}}}]}}}},\"results\":[{{\"ruleId\":\"E_FRAME_CRC_MISMATCH\",\"level\":\"error\",\"message\":{{\"text\":\"CRC32C mismatch: stored 0x64da3c02 != expected 0x66d3a0d5 (raw 0x5afee228)\"}},\"locations\":[{{\"physicalLocation\":{{\"artifactLocation\":{{\"uri\":\"my%20wal%20%231%20%25test%5Ca.wal\"}},\"region\":{{\"byteOffset\":0,\"byteLength\":7}}}}}}],\"properties\":{{\"block\":0,\"block_offset\":0,\"classification\":\"corrupt_interior\",\"stored_masked_crc\":\"0x64da3c02\",\"expected_masked_crc\":\"0x66d3a0d5\",\"expected_raw_crc\":\"0x5afee228\"}}}}]}}]}}\n"
    );
    assert_eq!(
        got, expected_golden,
        "byte-exact golden SARIF 2.1.0 snapshot mismatch"
    );

    // 3. Stdin input emits exact literal "stdin" artifact URI
    let r_stdin = run_cli(
        &[
            "recover",
            "--schema",
            sp.to_str().unwrap(),
            "--input",
            "-",
            "--format",
            "sarif",
        ],
        Some(&fixture_wal("WAL-C01")),
    );
    assert_eq!(r_stdin.exit_code, Some(11));
    let sj = r_stdin.stdout_json();
    let uri = sj.req("runs").as_arr()[0].req("results").as_arr()[0]
        .req("locations")
        .as_arr()[0]
        .req("physicalLocation")
        .req("artifactLocation")
        .req("uri")
        .as_str();
    assert_eq!(uri, "stdin");

    // 4. Multi-rule SARIF from `inspect --format sarif` sorts rules[] strictly lexicographically
    // Build a 3-block segment with: (1) bad CRC fragment (E_FRAME_CRC_MISMATCH),
    // (2) unknown type 0x05 in block 1 (E_FRAME_UNKNOWN_TYPE), and (3) truncated header at EOF (TORN_HEADER_EOF)
    let mut multi = fixture_wal("WAL-C01"); // has bad CRC at offset 0
                                            // Pad to block boundary then append unknown type 0x05 in a full 32B block, then 3-byte truncated header
    let rem = 32 - (multi.len() % 32);
    if rem < 32 {
        multi.resize(multi.len() + rem, 0u8);
    }
    let mut blk_unk = [0u8; 32];
    blk_unk[6] = 0x05;
    multi.extend_from_slice(&blk_unk);
    multi.extend_from_slice(&[0xAA, 0xBB, 0xCC]); // 3-byte truncated header

    let multi_path = tmp.write_file("multi.wal", &multi);
    let r_insp = run_cli(
        &[
            "inspect",
            "--input",
            multi_path.to_str().unwrap(),
            "--block-size",
            "32",
            "--format",
            "sarif",
        ],
        None,
    );
    assert_eq!(r_insp.exit_code, Some(0), "stderr={}", r_insp.stderr_str());
    let ij = r_insp.stdout_json();
    let rule_ids: Vec<&str> = ij.req("runs").as_arr()[0]
        .req("tool")
        .req("driver")
        .req("rules")
        .as_arr()
        .iter()
        .map(|r| r.req("id").as_str())
        .collect();
    assert!(rule_ids.len() >= 3, "expected >=3 rules, got {rule_ids:?}");
    let mut sorted_ids = rule_ids.clone();
    sorted_ids.sort();
    assert_eq!(
        rule_ids, sorted_ids,
        "SARIF rules[] must be sorted lexicographically"
    );
}

#[test]
fn repair_dry_run_complete_decision_table_and_non_root_safe_readonly_proof() {
    let tmp = TempDir::new("repair-dry-run-table");
    let sp = tmp.write_file("kv.walschema", fixture_schema("SCH-V01").as_bytes());

    // 1. WAL-V02 (Clean) -> action="none", exit 0
    let v02_path = tmp.write_file("v02.wal", &fixture_wal("WAL-V02"));
    let r_v02 = run_cli(
        &[
            "repair-dry-run",
            "--schema",
            sp.to_str().unwrap(),
            "--input",
            v02_path.to_str().unwrap(),
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(r_v02.exit_code, Some(0));
    let j_v02 = r_v02.stdout_json();
    assert_eq!(j_v02.req("action").as_str(), "none");
    assert!(j_v02.req("post_repair_verified").as_bool());
    assert_eq!(j_v02.req("dropped_bytes").as_usize(), 0);

    // 2. WAL-T04 (TornTail) -> action="truncate", post_repair_verified=true, exit 4
    //    AND non-root-safe read-only proof (exact bytes, length, mtime, directory listing unchanged!)
    let t04_bytes = fixture_wal("WAL-T04");
    let t04_path = tmp.write_file("t04.wal", &t04_bytes);
    let mtime_before = fs::metadata(&t04_path).unwrap().modified().unwrap();
    let dir_before = sorted_dir_entries(tmp.path());

    let r_t04 = run_cli(
        &[
            "repair-dry-run",
            "--schema",
            sp.to_str().unwrap(),
            "--input",
            t04_path.to_str().unwrap(),
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(r_t04.exit_code, Some(4));
    let j_t04 = r_t04.stdout_json();
    assert_eq!(j_t04.req("action").as_str(), "truncate");
    assert!(j_t04.req("post_repair_verified").as_bool());
    assert!(j_t04.req("dropped_bytes").as_usize() > 0);
    assert_eq!(
        j_t04.req("repaired_bytes").as_usize(),
        j_t04.req("clean_prefix_bytes").as_usize()
    );

    assert_eq!(
        fs::read(&t04_path).unwrap(),
        t04_bytes,
        "file bytes must not change"
    );
    assert_eq!(
        fs::metadata(&t04_path).unwrap().len() as usize,
        t04_bytes.len()
    );
    assert_eq!(
        fs::metadata(&t04_path).unwrap().modified().unwrap(),
        mtime_before,
        "mtime must not change"
    );
    assert_eq!(
        sorted_dir_entries(tmp.path()),
        dir_before,
        "directory entries must not change"
    );

    // Same proof on stdin (--input -)
    let r_t04_stdin = run_cli(
        &[
            "repair-dry-run",
            "--schema",
            sp.to_str().unwrap(),
            "--input",
            "-",
            "--format",
            "sarif",
        ],
        Some(&t04_bytes),
    );
    assert_eq!(r_t04_stdin.exit_code, Some(4));
    assert_eq!(sorted_dir_entries(tmp.path()), dir_before);
    let sj_stdin = r_t04_stdin.stdout_json();
    assert_eq!(sj_stdin.req("version").as_str(), "2.1.0");

    // 3. WAL-C02A strict -> action="refuse", exit 10
    let c02a_path = tmp.write_file("c02a.wal", &fixture_wal("WAL-C02A"));
    let r_c02a = run_cli(
        &[
            "repair-dry-run",
            "--schema",
            sp.to_str().unwrap(),
            "--input",
            c02a_path.to_str().unwrap(),
            "--mode",
            "strict",
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(r_c02a.exit_code, Some(10));
    assert_eq!(r_c02a.stdout_json().req("action").as_str(), "refuse");
    assert!(r_c02a.stdout_json().req("repaired_bytes").is_null());

    // 4. WAL-C01B tolerate -> action="refuse", exit 11
    let c01b_path = tmp.write_file("c01b.wal", &fixture_wal("WAL-C01B"));
    let r_c01b = run_cli(
        &[
            "repair-dry-run",
            "--schema",
            sp.to_str().unwrap(),
            "--input",
            c01b_path.to_str().unwrap(),
            "--mode",
            "tolerate-corrupt-tail",
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(r_c01b.exit_code, Some(11));
    assert_eq!(r_c01b.stdout_json().req("action").as_str(), "refuse");
    assert_eq!(
        r_c01b.stdout_json().req("classification").as_str(),
        "corrupt_interior"
    );

    // 5a. Synthetic tolerate-mode corrupt_tail: unknown fragment type 0x05 -> action="refuse", exit 10
    let mut syn_unk = fixture_wal("WAL-V02");
    let pad = 32 - (syn_unk.len() % 32);
    if pad < 7 {
        syn_unk.resize(syn_unk.len() + pad, 0u8);
    }
    syn_unk.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x00, 0x05]);
    let syn_unk_path = tmp.write_file("syn_unk05.wal", &syn_unk);
    let r_unk = run_cli(
        &[
            "repair-dry-run",
            "--schema",
            sp.to_str().unwrap(),
            "--input",
            syn_unk_path.to_str().unwrap(),
            "--mode",
            "tolerate-corrupt-tail",
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(r_unk.exit_code, Some(10));
    let j_unk = r_unk.stdout_json();
    assert_eq!(j_unk.req("action").as_str(), "refuse");
    assert_eq!(j_unk.req("classification").as_str(), "corrupt_tail");
    assert_eq!(j_unk.req("error_code").as_str(), "E_FRAME_UNKNOWN_TYPE");

    // 5b. Synthetic tolerate-mode corrupt_tail: block-exceeding length 30 > 25 -> action="refuse", exit 10
    let mut syn_len = Vec::new();
    // Start at block 0 offset 0 (rem=32, max payload=25); declare length=30, type=FULL(1)
    syn_len.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    syn_len.extend_from_slice(&30u16.to_le_bytes());
    syn_len.push(1u8);
    syn_len.extend_from_slice(&[0x41; 10]);
    let syn_len_path = tmp.write_file("syn_len30.wal", &syn_len);
    let r_len = run_cli(
        &[
            "repair-dry-run",
            "--schema",
            sp.to_str().unwrap(),
            "--input",
            syn_len_path.to_str().unwrap(),
            "--mode",
            "tolerate-corrupt-tail",
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(r_len.exit_code, Some(10));
    let j_len = r_len.stdout_json();
    assert_eq!(j_len.req("action").as_str(), "refuse");
    assert_eq!(j_len.req("classification").as_str(), "corrupt_tail");
    assert_eq!(
        j_len.req("error_code").as_str(),
        "E_FRAME_LENGTH_EXCEEDS_BLOCK"
    );

    // 5c. Oversized segment (> 65,536 B SCH-V01 max_segment_bytes) -> E_IO_SEGMENT_TOO_LARGE, exit 2
    let huge_path = tmp.write_file("oversized.wal", &vec![0u8; 65_537]);
    let r_huge = run_cli(
        &[
            "repair-dry-run",
            "--schema",
            sp.to_str().unwrap(),
            "--input",
            huge_path.to_str().unwrap(),
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(r_huge.exit_code, Some(2));
    let j_huge = r_huge.stdout_json();
    assert_eq!(j_huge.req("action").as_str(), "refuse");
    assert_eq!(j_huge.req("error_code").as_str(), "E_IO_SEGMENT_TOO_LARGE");
}

#[test]
fn diff_subcommand_clean_corrupt_logical_only_sarif_and_duplicate_stdin() {
    let tmp = TempDir::new("cli-diff");
    let sp_text = fixture_schema("SCH-V01");
    let schema = parse_and_validate_schema(&sp_text).unwrap();
    let sp = tmp.write_file("kv.walschema", sp_text.as_bytes());

    let v02_path = tmp.write_file("v02.wal", &fixture_wal("WAL-V02"));
    let c01_path = tmp.write_file("c01.wal", &fixture_wal("WAL-C01"));
    let c02a_path = tmp.write_file("c02a.wal", &fixture_wal("WAL-C02A"));

    // 1. Identical clean segments -> exit 0
    let r_eq_clean = run_cli(
        &[
            "diff",
            "--schema",
            sp.to_str().unwrap(),
            "--left",
            v02_path.to_str().unwrap(),
            "--right",
            v02_path.to_str().unwrap(),
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(r_eq_clean.exit_code, Some(0));
    assert!(r_eq_clean.stdout_json().req("equal").as_bool());

    // 2. Identical corrupt segments -> exit 0!
    let r_eq_corrupt = run_cli(
        &[
            "diff",
            "--schema",
            sp.to_str().unwrap(),
            "--left",
            c01_path.to_str().unwrap(),
            "--right",
            c01_path.to_str().unwrap(),
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(r_eq_corrupt.exit_code, Some(0));
    assert!(r_eq_corrupt.stdout_json().req("equal").as_bool());

    // 3. Clean vs corrupt -> exit 1 with ClassificationMismatch + StopReasonMismatch
    let r_cvc = run_cli(
        &[
            "diff",
            "--schema",
            sp.to_str().unwrap(),
            "--left",
            v02_path.to_str().unwrap(),
            "--right",
            c01_path.to_str().unwrap(),
            "--format",
            "sarif",
        ],
        None,
    );
    assert_eq!(r_cvc.exit_code, Some(1));
    let sj = r_cvc.stdout_json();
    assert_eq!(sj.req("version").as_str(), "2.1.0");
    let rules = sj.req("runs").as_arr()[0]
        .req("tool")
        .req("driver")
        .req("rules")
        .as_arr();
    let rule_ids: Vec<&str> = rules.iter().map(|r| r.req("id").as_str()).collect();
    let mut sorted = rule_ids.clone();
    sorted.sort();
    assert_eq!(rule_ids, sorted, "diff SARIF rules[] must be sorted");
    assert!(rule_ids.contains(&"DIFF_CLASSIFICATION_MISMATCH"));

    // 4. Two distinct corruptions (WAL-C01 vs WAL-C02A) -> exit 1
    let r_two_corrupt = run_cli(
        &[
            "diff",
            "--schema",
            sp.to_str().unwrap(),
            "--left",
            c01_path.to_str().unwrap(),
            "--right",
            c02a_path.to_str().unwrap(),
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(r_two_corrupt.exit_code, Some(1));
    assert!(!r_two_corrupt.stdout_json().req("equal").as_bool());

    // 5. Same logical record framed differently (FULL vs empty FIRST + LAST)
    let rec_payload = encode_logical_record(
        &schema,
        &RecordInput {
            record_name: "Delete".to_string(),
            fields: vec![("key".to_string(), FieldValue::Utf8("abc".to_string()))],
        },
    )
    .unwrap();
    let make_frag = |ty: u8, payload: &[u8]| {
        let mut crc_in = Vec::with_capacity(1 + payload.len());
        crc_in.push(ty);
        crc_in.extend_from_slice(payload);
        let mc = test_mask_crc(test_crc32c_bitwise(&crc_in));
        let mut out = Vec::with_capacity(7 + payload.len());
        out.extend_from_slice(&mc.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        out.push(ty);
        out.extend_from_slice(payload);
        out
    };
    let wal_full = make_frag(1, &rec_payload);
    let mut wal_split = make_frag(2, &[]);
    wal_split.extend_from_slice(&make_frag(4, &rec_payload));

    let f_left = tmp.write_file("full.wal", &wal_full);
    let f_right = tmp.write_file("split.wal", &wal_split);

    // Default diff flags DIFF_FRAMING_ONLY (exit 1)
    let r_strict_diff = run_cli(
        &[
            "diff",
            "--schema",
            sp.to_str().unwrap(),
            "--left",
            f_left.to_str().unwrap(),
            "--right",
            f_right.to_str().unwrap(),
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(r_strict_diff.exit_code, Some(1));
    assert_eq!(
        r_strict_diff.stdout_json().req("differences").as_arr()[0]
            .req("kind")
            .as_str(),
        "DIFF_FRAMING_ONLY"
    );

    // --logical-only ignores framing difference (exit 0)
    let r_log_diff = run_cli(
        &[
            "diff",
            "--schema",
            sp.to_str().unwrap(),
            "--left",
            f_left.to_str().unwrap(),
            "--right",
            f_right.to_str().unwrap(),
            "--logical-only",
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(r_log_diff.exit_code, Some(0));
    assert!(r_log_diff.stdout_json().req("equal").as_bool());

    // 6. Duplicate stdin rejected with E_CLI_DUPLICATE_STDIN (exit 2)
    let r_dup = run_cli(
        &[
            "diff",
            "--schema",
            sp.to_str().unwrap(),
            "--left",
            "-",
            "--right",
            "-",
        ],
        Some(b""),
    );
    assert_eq!(r_dup.exit_code, Some(2));
    assert!(r_dup.stderr_str().contains("E_CLI_DUPLICATE_STDIN"));
}

#[test]
fn segments_inspect_seek_atomic_and_compact_dry_run_default() {
    let tmp = TempDir::new("cli-segments");
    let sp_text = fixture_schema("SCH-V01");
    let schema = parse_and_validate_schema(&sp_text).unwrap();
    let sp = tmp.write_file("kv.walschema", sp_text.as_bytes());
    let wal_dir = tmp.path().join("walset");
    fs::create_dir(&wal_dir).unwrap();

    // Populate 3 rotated segments (9 Commit records, LSNs 1..=9)
    let mut writer = SegmentedWalWriter::open(
        &wal_dir,
        schema,
        RotationPolicy {
            max_segment_bytes: 128,
            max_records_per_segment: 3,
        },
        WriterOpenOptions::default(),
    )
    .expect("open writer");
    for i in 1u64..=9 {
        writer
            .append(&RecordInput {
                record_name: "Commit".to_string(),
                fields: vec![
                    ("tx_id".to_string(), FieldValue::U64(i * 10)),
                    ("durable".to_string(), FieldValue::Bool(i % 2 == 0)),
                ],
            })
            .expect("append");
    }
    let manifest = writer.finish().expect("finish");
    assert_eq!(manifest.segments.len(), 3);

    // 1. segments inspect (JSON) -> exit 0, 3 segments, 0 findings
    let r_insp = run_cli(
        &[
            "segments",
            "inspect",
            "--schema",
            sp.to_str().unwrap(),
            "--dir",
            wal_dir.to_str().unwrap(),
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(r_insp.exit_code, Some(0), "stderr={}", r_insp.stderr_str());
    let j_insp = r_insp.stdout_json();
    assert!(j_insp.req("manifest_valid").as_bool());
    assert_eq!(j_insp.req("segments").as_arr().len(), 3);
    assert!(j_insp.req("findings").as_arr().is_empty());

    // 2. segments seek --lsn 4 --limit 4 --format ndjson -> exact 4 records (LSNs 4..=7)
    let r_seek = run_cli(
        &[
            "segments",
            "seek",
            "--schema",
            sp.to_str().unwrap(),
            "--dir",
            wal_dir.to_str().unwrap(),
            "--lsn",
            "4",
            "--limit",
            "4",
            "--format",
            "ndjson",
        ],
        None,
    );
    assert_eq!(r_seek.exit_code, Some(0), "stderr={}", r_seek.stderr_str());
    let seek_stdout = r_seek.stdout_str();
    let lines: Vec<&str> = seek_stdout.lines().collect();
    assert_eq!(lines.len(), 4);
    assert_eq!(parse_json(lines[0]).unwrap().req("lsn").as_u64(), 4);
    assert_eq!(parse_json(lines[3]).unwrap().req("lsn").as_u64(), 7);

    // 3. segments compact defaults to DRY-RUN (leaves disk 100% untouched!)
    let files_before = sorted_dir_entries(&wal_dir);
    let r_dry = run_cli(
        &[
            "segments",
            "compact",
            "--schema",
            sp.to_str().unwrap(),
            "--dir",
            wal_dir.to_str().unwrap(),
            "--before-lsn",
            "5",
            "--mode",
            "rewrite-boundary",
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(r_dry.exit_code, Some(0), "stderr={}", r_dry.stderr_str());
    let j_dry = r_dry.stdout_json();
    assert!(j_dry.req("dry_run").as_bool());
    assert!(!j_dry.req("applied").as_bool());
    assert_eq!(sorted_dir_entries(&wal_dir), files_before);

    // Conflicting --dry-run --apply rejected with E_CLI_INVALID_ARG (exit 2)
    let r_conflict = run_cli(
        &[
            "segments",
            "compact",
            "--schema",
            sp.to_str().unwrap(),
            "--dir",
            wal_dir.to_str().unwrap(),
            "--before-lsn",
            "5",
            "--dry-run",
            "--apply",
        ],
        None,
    );
    assert_eq!(r_conflict.exit_code, Some(2));
    assert!(r_conflict.stderr_str().contains("E_CLI_INVALID_ARG"));

    // 4. segments compact --apply with stale dead-PID lock + --break-stale-lock
    let host = local_lock_hostname().expect("local host");
    let ns = local_lock_pid_namespace().expect("local pid_ns");
    let boot = local_lock_boot_id().expect("local boot_id");
    fs::write(
        wal_dir.join(LOCK_FILENAME),
        format!("pid=4194300\nhost={host}\npid_ns={ns}\nboot_id={boot}\ncreated_utc_secs=1\n"),
    )
    .unwrap();
    let r_apply = run_cli(
        &[
            "segments",
            "compact",
            "--schema",
            sp.to_str().unwrap(),
            "--dir",
            wal_dir.to_str().unwrap(),
            "--before-lsn",
            "5",
            "--mode",
            "rewrite-boundary",
            "--apply",
            "--break-stale-lock",
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(
        r_apply.exit_code,
        Some(0),
        "stderr={}",
        r_apply.stderr_str()
    );
    let j_apply = r_apply.stdout_json();
    assert!(!j_apply.req("dry_run").as_bool());
    assert!(j_apply.req("applied").as_bool());
    assert_eq!(j_apply.req("new_first_lsn").as_u64(), 5);
    assert_eq!(j_apply.req("next_lsn").as_u64(), 10);

    // 5. Damage a segment and verify:
    //    (a) segments inspect --format sarif reports segment_seq on findings and exits 11
    //    (b) segments seek --format ndjson emits ZERO stdout bytes and exits 11!
    let target_seg = wal_dir.join(&manifest.segments[2].filename);
    let mut seg_bytes = fs::read(&target_seg).unwrap();
    seg_bytes[10] ^= 0xFF;
    fs::write(&target_seg, &seg_bytes).unwrap();

    let r_bad_insp = run_cli(
        &[
            "segments",
            "inspect",
            "--schema",
            sp.to_str().unwrap(),
            "--dir",
            wal_dir.to_str().unwrap(),
            "--format",
            "sarif",
        ],
        None,
    );
    assert_eq!(r_bad_insp.exit_code, Some(11));
    let sj_bad = r_bad_insp.stdout_json();
    let first_res = &sj_bad.req("runs").as_arr()[0].req("results").as_arr()[0];
    assert_eq!(
        first_res.req("properties").req("segment_seq").as_u64(),
        manifest.segments[2].seq
    );

    let r_bad_seek = run_cli(
        &[
            "segments",
            "seek",
            "--schema",
            sp.to_str().unwrap(),
            "--dir",
            wal_dir.to_str().unwrap(),
            "--lsn",
            "5",
            "--format",
            "ndjson",
        ],
        None,
    );
    assert_eq!(r_bad_seek.exit_code, Some(11));
    assert!(
        r_bad_seek.stdout.is_empty(),
        "segments seek must emit 0 stdout bytes on damaged segment, got: {}",
        r_bad_seek.stdout_str()
    );
}

#[test]
fn inspect_sarif_crafted_64mib_bounded_memory_under_1gib_vsz_cap() {
    // Hostile 64 MiB input at block_size = 32:
    // Every 32-byte block holds four 7-byte zero-length FULL headers with CRC 0
    // (E_FRAME_CRC_MISMATCH) plus a 4-byte non-zero trailer 0xFF..0xFF
    // (E_FRAME_NONZERO_TRAILER) = 5 findings per block * 2,097,152 blocks = 10,485,760 findings.
    let tmp = TempDir::new("sarif-64mib-vsz");
    let wal_path = tmp.path().join("hostile_64mib.wal");

    let mut block = [0u8; 32];
    for slot in 0..4usize {
        block[slot * 7 + 6] = 1; // FULL, length=0, stored_crc=0 (invalid masked CRC)
    }
    block[28..32].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]);

    let mut chunk = Vec::with_capacity(65_536);
    for _ in 0..(65_536 / 32) {
        chunk.extend_from_slice(&block);
    }
    {
        let file = fs::File::create(&wal_path).expect("create 64 MiB hostile file");
        let mut w = BufWriter::with_capacity(262_144, file);
        for _ in 0..1_024 {
            w.write_all(&chunk).expect("write 64 KiB chunk");
        }
        w.flush().expect("flush hostile 64 MiB file");
    }
    assert_eq!(fs::metadata(&wal_path).unwrap().len(), 67_108_864);

    // Must complete cleanly under a 1 GiB virtual-memory cap (ulimit -v 1048576)
    let r = run_cli_under_vsz_cap(
        1_048_576,
        &[
            "inspect",
            "--input",
            wal_path.to_str().unwrap(),
            "--block-size",
            "32",
            "--format",
            "sarif",
        ],
        None,
        &[],
    );
    assert_eq!(
        r.exit_code,
        Some(0),
        "inspect --format sarif must stay well within 1 GiB VSZ cap on 64 MiB hostile input; stderr={}",
        r.stderr_str()
    );

    let sarif = r.stdout_json();
    assert_eq!(sarif.req("version").as_str(), "2.1.0");
    let run = &sarif.req("runs").as_arr()[0];
    let results = run.req("results").as_arr();
    assert_eq!(results.len(), MAX_SARIF_INSPECT_FINDINGS);

    let rule_ids: Vec<&str> = run
        .req("tool")
        .req("driver")
        .req("rules")
        .as_arr()
        .iter()
        .map(|r| r.req("id").as_str())
        .collect();
    assert_eq!(
        rule_ids,
        vec!["E_FRAME_CRC_MISMATCH", "E_FRAME_NONZERO_TRAILER"]
    );

    let props = run.req("properties");
    assert!(props.req("truncated").as_bool());
    assert_eq!(
        props.req("max_findings").as_usize(),
        MAX_SARIF_INSPECT_FINDINGS
    );
    let expected_total: usize = (67_108_864 / 32) * 5;
    assert_eq!(props.req("total_findings").as_usize(), expected_total);
    assert_eq!(
        props.req("omitted_findings").as_usize(),
        expected_total - MAX_SARIF_INSPECT_FINDINGS
    );

    let notif = &run.req("invocations").as_arr()[0]
        .req("toolExecutionNotifications")
        .as_arr()[0];
    assert_eq!(
        notif.req("descriptor").req("id").as_str(),
        "SARIF_FINDINGS_TRUNCATED"
    );
}
