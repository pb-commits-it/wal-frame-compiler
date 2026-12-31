#![forbid(unsafe_code)]

mod common;

use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use common::{
    bin_path, build_untrusted_4gib_len_payload_and_wal, load_fixtures, manifest_dir, run_cli,
    run_cli_under_vsz_cap, test_crc32c_bitwise, test_mask_crc, wide_schema_text,
    write_wide_64mib_segment, TempDir,
};

fn kv_wal_text() -> String {
    load_fixtures()
        .req("schema_vectors")
        .as_arr()
        .iter()
        .find(|s| s.req("id").as_str() == "SCH-V01")
        .unwrap()
        .req("schema_text")
        .as_str()
        .to_string()
}

#[test]
fn schema_size_lines_utf8_nul_caps() {
    let tmp = TempDir::new("schema-caps");

    // 262,145 bytes (> 256 KiB cap)
    let big_schema = vec![b'#'; 262_145];
    let p_big = tmp.write_file("big.walschema", &big_schema);
    let r_file = run_cli(
        &[
            "validate-schema",
            "--schema",
            p_big.to_str().unwrap(),
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(r_file.exit_code, Some(3));
    assert_eq!(
        r_file.stdout_json().req("error_code").as_str(),
        "E_SCHEMA_TOO_LARGE"
    );

    let r_stdin = run_cli(
        &["validate-schema", "--schema", "-", "--format", "json"],
        Some(&big_schema),
    );
    assert_eq!(r_stdin.exit_code, Some(3));
    assert_eq!(
        r_stdin.stdout_json().req("error_code").as_str(),
        "E_SCHEMA_TOO_LARGE"
    );

    // 4,097 lines (> 4,096 line cap)
    let many_lines = "#\n".repeat(4_097);
    let r_lines = run_cli(
        &["validate-schema", "--schema", "-", "--format", "json"],
        Some(many_lines.as_bytes()),
    );
    assert_eq!(r_lines.exit_code, Some(3));
    assert_eq!(
        r_lines.stdout_json().req("error_code").as_str(),
        "E_SCHEMA_TOO_MANY_LINES"
    );

    // Invalid UTF-8
    let r_utf8 = run_cli(
        &["validate-schema", "--schema", "-", "--format", "json"],
        Some(&[0xFF, 0xFE]),
    );
    assert_eq!(r_utf8.exit_code, Some(3));
    assert_eq!(
        r_utf8.stdout_json().req("error_code").as_str(),
        "E_SCHEMA_INVALID_UTF8"
    );

    // NUL byte
    let r_nul = run_cli(
        &["validate-schema", "--schema", "-", "--format", "json"],
        Some(b"schema a;\0version 1;\n"),
    );
    assert_eq!(r_nul.exit_code, Some(3));
    assert_eq!(
        r_nul.stdout_json().req("error_code").as_str(),
        "E_SCHEMA_NUL_BYTE"
    );
}

#[test]
fn segment_too_large_rejected_immediately() {
    let tmp = TempDir::new("segment-too-large");
    let sp = tmp.write_file("kv.walschema", kv_wal_text().as_bytes());
    let wp = tmp.write_file("over.wal", &vec![0u8; 65_537]);
    let trunc = tmp.path().join("trunc.wal");

    let r = run_cli(
        &[
            "recover",
            "--schema",
            sp.to_str().unwrap(),
            "--input",
            wp.to_str().unwrap(),
            "--truncate-out",
            trunc.to_str().unwrap(),
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(r.exit_code, Some(2));
    assert_eq!(
        r.stdout_json().req("error_code").as_str(),
        "E_IO_SEGMENT_TOO_LARGE"
    );
    assert!(!trunc.exists());
}

#[test]
fn duplicate_stdin_rejected() {
    let r = run_cli(
        &[
            "recover", "--schema", "-", "--input", "-", "--format", "json",
        ],
        Some(b""),
    );
    assert_eq!(r.exit_code, Some(2));
    assert!(
        r.stderr_str().contains("E_CLI_DUPLICATE_STDIN")
            || r.stdout_str().contains("E_CLI_DUPLICATE_STDIN"),
        "stdout={} stderr={}",
        r.stdout_str(),
        r.stderr_str()
    );

    let r_enc = run_cli(
        &["encode", "--schema", "-", "--input", "-", "--out", "-"],
        Some(b""),
    );
    assert_eq!(r_enc.exit_code, Some(2));
    assert!(r_enc.stderr_str().contains("E_CLI_DUPLICATE_STDIN"));
}

#[test]
fn symlink_output_refused() {
    let tmp = TempDir::new("symlink-output");
    let sp = tmp.write_file("kv.walschema", kv_wal_text().as_bytes());
    let wal = tmp.write_file("empty.wal", &[]);
    let victim = tmp.write_file("victim.txt", b"DO_NOT_TOUCH");
    let link = tmp.path().join("link_out");
    symlink(&victim, &link).expect("create symlink");

    // --truncate-out pointing to symlink
    let r_rec = run_cli(
        &[
            "recover",
            "--schema",
            sp.to_str().unwrap(),
            "--input",
            wal.to_str().unwrap(),
            "--truncate-out",
            link.to_str().unwrap(),
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(r_rec.exit_code, Some(2));
    assert_eq!(
        r_rec.stdout_json().req("error_code").as_str(),
        "E_IO_UNSAFE_OUTPUT_PATH"
    );
    assert_eq!(fs::read(&victim).unwrap(), b"DO_NOT_TOUCH");

    // emit-rust --out pointing to symlink
    let r_emit = run_cli(
        &[
            "emit-rust",
            "--schema",
            sp.to_str().unwrap(),
            "--out",
            link.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(r_emit.exit_code, Some(2));
    assert!(r_emit.stderr_str().contains("E_IO_UNSAFE_OUTPUT_PATH"));
    assert_eq!(fs::read(&victim).unwrap(), b"DO_NOT_TOUCH");

    // encode --out pointing to symlink
    let r_enc = run_cli(
        &[
            "encode",
            "--schema",
            sp.to_str().unwrap(),
            "--input",
            "-",
            "--out",
            link.to_str().unwrap(),
        ],
        Some(b""),
    );
    assert_eq!(r_enc.exit_code, Some(2));
    assert!(r_enc.stderr_str().contains("E_IO_UNSAFE_OUTPUT_PATH"));
    assert_eq!(fs::read(&victim).unwrap(), b"DO_NOT_TOUCH");
}

#[test]
fn untrusted_4gib_len_under_1gib_vsz_cap() {
    let tmp = TempDir::new("untrusted-4gib-len");
    let sp = tmp.write_file("kv.walschema", kv_wal_text().as_bytes());
    let (_, wal) = build_untrusted_4gib_len_payload_and_wal();
    let wp = tmp.write_file("untrusted_len.wal", &wal);

    let r = run_cli_under_vsz_cap(
        1_048_576,
        &[
            "recover",
            "--schema",
            sp.to_str().unwrap(),
            "--input",
            wp.to_str().unwrap(),
            "--format",
            "json",
        ],
        None,
        &[],
    );
    assert_eq!(
        r.exit_code,
        Some(10),
        "untrusted 4 GiB length exit mismatch; stdout={} stderr={}",
        r.stdout_str(),
        r.stderr_str()
    );
    let j = r.stdout_json();
    assert_eq!(j.req("classification").as_str(), "corrupt_tail");
    assert_eq!(
        j.req("stop_reason").req("code").as_str(),
        "E_CODEC_FIELD_TOO_LARGE"
    );
}

fn check_repo_root_files(root: &Path) -> Result<(), String> {
    if fs::symlink_metadata(root.join(".github")).is_ok() {
        return Err("forbidden .github directory present".to_string());
    }
    if fs::symlink_metadata(root.join("build.rs")).is_ok() {
        return Err("forbidden build.rs present".to_string());
    }
    let license_path = root.join("LICENSE");
    let meta = fs::symlink_metadata(&license_path)
        .map_err(|_| "required MIT LICENSE file is missing".to_string())?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("LICENSE must be a regular file (not a symlink or directory)".to_string());
    }
    let text = fs::read_to_string(&license_path)
        .map_err(|e| format!("failed to read LICENSE as UTF-8: {e}"))?;
    if !text.contains("MIT License")
        || !text.contains("Permission is hereby granted, free of charge")
    {
        return Err("LICENSE must contain standard MIT License text".to_string());
    }
    Ok(())
}

#[test]
fn static_supply_chain_and_safety_gate() {
    let root = manifest_dir();

    check_repo_root_files(&root).unwrap_or_else(|e| panic!("{e}"));

    // Cargo.toml checks: publish = false, license = "MIT", zero [dependencies] & [dev-dependencies]
    let manifest = fs::read_to_string(root.join("Cargo.toml")).unwrap();
    assert!(manifest.contains("publish = false"));
    assert!(manifest.contains("edition = \"2021\""));
    assert!(manifest.contains("license = \"MIT\""));
    let mut section = "";
    for raw in manifest.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line;
            continue;
        }
        assert!(
            section != "[dependencies]" && section != "[dev-dependencies]",
            "unexpected dependency entry in {section}: {line}"
        );
    }

    // Single-package Cargo.lock check
    let lock = fs::read_to_string(root.join("Cargo.lock")).unwrap();
    let pkg_count = lock.lines().filter(|l| l.trim() == "[[package]]").count();
    assert_eq!(pkg_count, 1, "Cargo.lock must contain exactly 1 package");

    // #![forbid(unsafe_code)] in src/lib.rs, src/main.rs, and benches/*.rs;
    // zero unsafe blocks/fn/std::net/Command across src/ and benches/ recursively
    let lib_src = fs::read_to_string(root.join("src/lib.rs")).unwrap();
    let main_src = fs::read_to_string(root.join("src/main.rs")).unwrap();
    assert!(lib_src.contains("#![forbid(unsafe_code)]"));
    assert!(main_src.contains("#![forbid(unsafe_code)]"));

    let mut code_files = Vec::new();
    collect_rs_files_recursive(&root.join("src"), &mut code_files);
    if root.join("benches").is_dir() {
        let mut bench_files = Vec::new();
        collect_rs_files_recursive(&root.join("benches"), &mut bench_files);
        for bf in &bench_files {
            let btext = fs::read_to_string(bf).unwrap();
            assert!(
                btext.contains("#![forbid(unsafe_code)]"),
                "benchmark {} must declare #![forbid(unsafe_code)]",
                bf.display()
            );
        }
        code_files.extend(bench_files);
    }

    for path in code_files {
        let text = fs::read_to_string(&path).unwrap();
        assert!(
            !text.contains("std::net"),
            "std::net forbidden in {}",
            path.display()
        );
        assert!(
            !text.contains("std::process::Command"),
            "Command forbidden in {}",
            path.display()
        );
        for (lno, line) in text.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("//")
                || trimmed == "#![forbid(unsafe_code)]"
                || trimmed.contains("\"unsafe\"")
                || trimmed.contains("unsafe_code")
            {
                continue;
            }
            assert!(
                !trimmed.contains("unsafe ") && !trimmed.contains("unsafe{"),
                "unsafe token found at {}:{}",
                path.display(),
                lno + 1
            );
        }
    }
}

#[test]
fn wide_64mib_segment_field_cap_under_1gib_vsz_pins_stop_offset() {
    let tmp = TempDir::new("wide-64mib-cap");
    let sp = tmp.write_file("wide.walschema", wide_schema_text().as_bytes());
    let wp = tmp.path().join("wide_64m.wal");
    let trunc = tmp.path().join("wide.trunc");

    let (total_recs, total_bytes, rec_32768_start) = write_wide_64mib_segment(&wp);
    assert_eq!(
        total_recs, 894_603,
        "exact 64 MiB wide-segment record count"
    );
    assert_eq!(
        total_bytes, 67_108_810,
        "exact 64 MiB wide-segment byte length"
    );

    let r = run_cli_under_vsz_cap(
        1_048_576,
        &[
            "recover",
            "--schema",
            sp.to_str().unwrap(),
            "--input",
            wp.to_str().unwrap(),
            "--truncate-out",
            trunc.to_str().unwrap(),
            "--format",
            "json",
        ],
        None,
        &[],
    );
    assert_eq!(
        r.exit_code,
        Some(2),
        "wide 64 MiB segment exit mismatch; stdout={} stderr={}",
        r.stdout_str(),
        r.stderr_str()
    );
    assert!(
        !trunc.exists(),
        "--truncate-out must not be created on exit 2"
    );
    let j = r.stdout_json();
    assert!(!j.req("ok").as_bool());
    assert_eq!(j.req("error_code").as_str(), "E_IO_TOO_MANY_FIELDS");
    assert_eq!(j.req("exit_code").as_usize(), 2);
    assert_eq!(j.req("records_recovered").as_usize(), 32_768);
    // Pinned stop_offset == rejected record's start_offset
    assert_eq!(j.req("stop_offset").as_usize(), rec_32768_start);
    assert_eq!(j.req("block").as_usize(), rec_32768_start / 32_768);
    assert_eq!(j.req("block_offset").as_usize(), rec_32768_start % 32_768);
    assert_eq!(j.req("clean_prefix_bytes").as_usize(), rec_32768_start);
}

#[test]
fn too_many_records_cap_pins_stop_offset() {
    // 524,289 SyncMarker (4 B logical -> 11 B framed) records under SCH-V03 (~5.8 MiB)
    let tmp = TempDir::new("max-recs-cap");
    let sch_v03 = "schema marker_only;\nversion 1;\nrecord SyncMarker @7 {}\n";
    let sp = tmp.write_file("marker.walschema", sch_v03.as_bytes());
    let wp = tmp.path().join("many_markers.wal");
    let trunc = tmp.path().join("many.trunc");

    let payload = [1u8, 0, 7, 0];
    let mut crc_in = [0u8; 5];
    crc_in[0] = 1; // FULL
    crc_in[1..].copy_from_slice(&payload);
    let mc = test_mask_crc(test_crc32c_bitwise(&crc_in));
    let mut full = [0u8; 11];
    full[0..4].copy_from_slice(&mc.to_le_bytes());
    full[4..6].copy_from_slice(&4u16.to_le_bytes());
    full[6] = 1;
    full[7..11].copy_from_slice(&payload);

    let bs = 32_768usize;
    let file = fs::File::create(&wp).unwrap();
    let mut w = std::io::BufWriter::with_capacity(262_144, file);
    let mut offset = 0usize;
    let mut rec_524288_start = 0usize;
    for i in 0..524_289usize {
        let rem = bs - (offset % bs);
        if rem < 7 {
            w.write_all(&[0u8; 6][..rem]).unwrap();
            offset += rem;
        }
        if i == 524_288 {
            rec_524288_start = offset;
        }
        let rem = bs - (offset % bs);
        if rem >= 11 {
            w.write_all(&full).unwrap();
            offset += 11;
        } else {
            let first_len = rem - 7;
            let last_len = 4 - first_len;
            let mut f_in = vec![2u8];
            f_in.extend_from_slice(&payload[..first_len]);
            let f_mc = test_mask_crc(test_crc32c_bitwise(&f_in));
            w.write_all(&f_mc.to_le_bytes()).unwrap();
            w.write_all(&(first_len as u16).to_le_bytes()).unwrap();
            w.write_all(&[2u8]).unwrap();
            w.write_all(&payload[..first_len]).unwrap();

            let mut l_in = vec![4u8];
            l_in.extend_from_slice(&payload[first_len..]);
            let l_mc = test_mask_crc(test_crc32c_bitwise(&l_in));
            w.write_all(&l_mc.to_le_bytes()).unwrap();
            w.write_all(&(last_len as u16).to_le_bytes()).unwrap();
            w.write_all(&[4u8]).unwrap();
            w.write_all(&payload[first_len..]).unwrap();
            offset += 7 + first_len + 7 + last_len;
        }
    }
    w.flush().unwrap();

    let r = run_cli(
        &[
            "recover",
            "--schema",
            sp.to_str().unwrap(),
            "--input",
            wp.to_str().unwrap(),
            "--truncate-out",
            trunc.to_str().unwrap(),
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(r.exit_code, Some(2), "stderr={}", r.stderr_str());
    assert!(!trunc.exists());
    let j = r.stdout_json();
    assert!(!j.req("ok").as_bool());
    assert_eq!(j.req("error_code").as_str(), "E_IO_TOO_MANY_RECORDS");
    assert_eq!(j.req("exit_code").as_usize(), 2);
    assert_eq!(j.req("records_recovered").as_usize(), 524_288);
    assert_eq!(j.req("stop_offset").as_usize(), rec_524288_start);
    assert_eq!(j.req("block").as_usize(), rec_524288_start / bs);
    assert_eq!(j.req("block_offset").as_usize(), rec_524288_start % bs);
    assert_eq!(j.req("clean_prefix_bytes").as_usize(), rec_524288_start);
}

#[test]
fn output_aliasing_input_refused() {
    let tmp = TempDir::new("output-alias");
    let sp = tmp.write_file("kv.walschema", kv_wal_text().as_bytes());
    let sentinel = b""; // empty clean WAL
    let wp = tmp.write_file("in.wal", sentinel);
    let hard = tmp.path().join("in_hardlink.wal");
    fs::hard_link(&wp, &hard).expect("create hard link");

    // 1. Identical path
    let r1 = run_cli(
        &[
            "recover",
            "--schema",
            sp.to_str().unwrap(),
            "--input",
            wp.to_str().unwrap(),
            "--truncate-out",
            wp.to_str().unwrap(),
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(r1.exit_code, Some(2));
    assert_eq!(
        r1.stdout_json().req("error_code").as_str(),
        "E_IO_UNSAFE_OUTPUT_PATH"
    );

    // 2. Relative `./` alias
    let rel_alias = format!("{}/./in.wal", tmp.path().display());
    let r2 = run_cli(
        &[
            "recover",
            "--schema",
            sp.to_str().unwrap(),
            "--input",
            wp.to_str().unwrap(),
            "--truncate-out",
            &rel_alias,
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(r2.exit_code, Some(2));
    assert_eq!(
        r2.stdout_json().req("error_code").as_str(),
        "E_IO_UNSAFE_OUTPUT_PATH"
    );

    // 3. Hard link sharing (dev, ino)
    let r3 = run_cli(
        &[
            "recover",
            "--schema",
            sp.to_str().unwrap(),
            "--input",
            wp.to_str().unwrap(),
            "--truncate-out",
            hard.to_str().unwrap(),
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(r3.exit_code, Some(2));
    assert_eq!(
        r3.stdout_json().req("error_code").as_str(),
        "E_IO_UNSAFE_OUTPUT_PATH"
    );

    // 4. encode --out aliasing --schema
    let r4 = run_cli(
        &[
            "encode",
            "--schema",
            sp.to_str().unwrap(),
            "--input",
            "-",
            "--out",
            sp.to_str().unwrap(),
        ],
        Some(b""),
    );
    assert_eq!(r4.exit_code, Some(2));
    assert!(r4.stderr_str().contains("E_IO_UNSAFE_OUTPUT_PATH"));
    assert_eq!(fs::read_to_string(&sp).unwrap(), kv_wal_text());
}

#[test]
fn non_utf8_argv_exits_2_cleanly_without_panic() {
    let bad = OsStr::from_bytes(b"\xff\xfe\xfd");

    // Non-UTF-8 subcommand
    let out1 = Command::new(bin_path())
        .arg(bad)
        .stdin(Stdio::null())
        .output()
        .expect("spawn non-utf8 subcommand");
    assert_eq!(out1.status.code(), Some(2));
    let err1 = String::from_utf8_lossy(&out1.stderr);
    assert!(err1.contains("E_CLI_INVALID_ARG"), "stderr={err1}");
    assert!(!err1.contains("panicked"), "must not panic: {err1}");

    // Non-UTF-8 path argument
    let out2 = Command::new(bin_path())
        .arg("validate-schema")
        .arg("--schema")
        .arg(bad)
        .stdin(Stdio::null())
        .output()
        .expect("spawn non-utf8 path");
    assert_eq!(out2.status.code(), Some(2));
    let err2 = String::from_utf8_lossy(&out2.stderr);
    assert!(err2.contains("E_CLI_INVALID_ARG"), "stderr={err2}");
    assert!(!err2.contains("panicked"), "must not panic: {err2}");
}

#[test]
fn ndjson_35mib_line_cap_rejected_cleanly() {
    let tmp = TempDir::new("ndjson-line-cap");
    let sp = tmp.write_file("kv.walschema", kv_wal_text().as_bytes());
    let big_line_path = tmp.path().join("huge.ndjson");
    {
        let mut f = fs::File::create(&big_line_path).unwrap();
        let chunk = vec![b' '; 1_048_576];
        for _ in 0..35 {
            f.write_all(&chunk).unwrap();
        }
        f.write_all(b"x\n").unwrap(); // 35 MiB + 2 bytes > 36,700,160
    }
    let out_path = tmp.path().join("out.wal");
    let r = run_cli(
        &[
            "encode",
            "--schema",
            sp.to_str().unwrap(),
            "--input",
            big_line_path.to_str().unwrap(),
            "--out",
            out_path.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(r.exit_code, Some(5), "stderr={}", r.stderr_str());
    assert!(r.stderr_str().contains("E_INPUT_LINE_TOO_LARGE"));
    assert!(!out_path.exists());
}

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn is_undefined_three_part_code(tok: &[u8]) -> bool {
    let mut parts = tok.split(|&b| b == b'-');
    let (Some(p1), Some(p2), Some(p3), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let p1_ok = (1..=2).contains(&p1.len()) && p1.iter().all(u8::is_ascii_uppercase);
    let p2_ok = (2..=4).contains(&p2.len()) && p2.iter().all(u8::is_ascii_uppercase);
    let p3_ok = !p3.is_empty() && p3.iter().all(u8::is_ascii_digit);
    p1_ok && p2_ok && p3_ok
}

/// Detects undefined 3-part uppercase reference codes of the form `[A-Z]{1,2}-[A-Z]{2,4}-[0-9]+`
/// while allowing documented 2-part domain identifiers (`WAL-V02`, `SCH-V01`, `CRC-32C`, `UTF-8`).
fn find_undefined_reference_codes(text: &str) -> Vec<(usize, String)> {
    let mut hits = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let lno = idx + 1;
        let bytes = line.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if !is_token_byte(bytes[i]) {
                i += 1;
                continue;
            }
            let start = i;
            while i < bytes.len() && is_token_byte(bytes[i]) {
                i += 1;
            }
            let tok = &bytes[start..i];
            if is_undefined_three_part_code(tok) {
                if let Ok(s) = std::str::from_utf8(tok) {
                    hits.push((lno, s.to_string()));
                }
            }
        }
    }
    hits
}

fn collect_rs_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()))
        .map(|entry| entry.expect("dir entry").path())
        .collect();
    entries.sort();
    for path in entries {
        let meta = fs::symlink_metadata(&path)
            .unwrap_or_else(|e| panic!("metadata {}: {e}", path.display()));
        if meta.file_type().is_dir() {
            collect_rs_files_recursive(&path, out);
        } else if meta.file_type().is_file()
            && path.extension().and_then(|e| e.to_str()) == Some("rs")
        {
            out.push(path);
        }
    }
}

#[test]
fn repo_root_policy_accepts_mit_license_and_rejects_github_and_build_rs() {
    let tmp = TempDir::new("root-policy");
    let root = tmp.path();

    // Missing LICENSE rejected
    let err_missing = check_repo_root_files(root).expect_err("missing LICENSE must fail");
    assert!(
        err_missing.contains("LICENSE"),
        "expected LICENSE error, got: {err_missing}"
    );

    // Non-MIT LICENSE rejected
    let license_path = root.join("LICENSE");
    fs::write(&license_path, "Proprietary All Rights Reserved\n").unwrap();
    let err_non_mit = check_repo_root_files(root).expect_err("non-MIT LICENSE must fail");
    assert!(
        err_non_mit.contains("MIT"),
        "expected MIT error, got: {err_non_mit}"
    );

    // Symlink LICENSE rejected
    fs::remove_file(&license_path).unwrap();
    let valid_target = tmp.write_file(
        "mit_target.txt",
        b"MIT License\n\nCopyright (c) 2026 pb-commits-it\n\nPermission is hereby granted, free of charge, to any person.\n",
    );
    symlink(&valid_target, &license_path).unwrap();
    let err_symlink = check_repo_root_files(root).expect_err("symlink LICENSE must fail");
    assert!(
        err_symlink.contains("regular file"),
        "expected regular file error, got: {err_symlink}"
    );
    fs::remove_file(&license_path).unwrap();

    // Valid regular MIT LICENSE accepted
    fs::write(
        &license_path,
        "MIT License\n\nCopyright (c) 2026 pb-commits-it\n\nPermission is hereby granted, free of charge, to any person.\n",
    )
    .unwrap();
    assert_eq!(check_repo_root_files(root), Ok(()));

    // .github directory rejected
    let gh_dir = root.join(".github");
    fs::create_dir(&gh_dir).unwrap();
    let err_gh = check_repo_root_files(root).expect_err(".github must fail");
    assert!(
        err_gh.contains(".github"),
        "expected .github error, got: {err_gh}"
    );
    fs::remove_dir(&gh_dir).unwrap();

    // build.rs rejected
    let build_rs = root.join("build.rs");
    fs::write(&build_rs, "fn main() {}\n").unwrap();
    let err_build = check_repo_root_files(root).expect_err("build.rs must fail");
    assert!(
        err_build.contains("build.rs"),
        "expected build.rs error, got: {err_build}"
    );
    fs::remove_file(&build_rs).unwrap();

    // Clean again
    assert_eq!(check_repo_root_files(root), Ok(()));
}

#[test]
fn public_repo_hygiene_guard() {
    // Negative-control assertions for undefined 3-part reference codes
    for (p1, p2, n) in [("A", "BCD", 1u32), ("XY", "ZZZ", 9), ("Q", "RST", 42)] {
        let sample = format!("note {p1}-{p2}-{n:02} here");
        assert!(
            !find_undefined_reference_codes(&sample).is_empty(),
            "detector must reject synthetic undefined code in {sample:?}"
        );
    }

    // Positive-control assertions for clean identifiers and documented domain vectors
    let clean_sample = "\
        fn next_arg_val() { let x = 0xFFFF_FFFFu32; }\n\
        // WAL-V02 SCH-V01 CRC-32C UTF-8 RFC-3720 R0..R4 λ-wal-✓\n\
        // Generated by wal-frame-compiler (schema_crc32c = 0x4ccb603a)\n\
    ";
    assert!(
        find_undefined_reference_codes(clean_sample).is_empty(),
        "detector must accept clean domain text"
    );

    let root = manifest_dir();

    // README.md documents scripts/verify.sh and all public subcommands
    let readme = fs::read_to_string(root.join("README.md")).expect("read README.md");
    assert!(
        readme.contains("./scripts/verify.sh"),
        "README.md must document ./scripts/verify.sh"
    );
    for subcmd in [
        "validate-schema",
        "emit-rust",
        "encode",
        "recover",
        "inspect",
        "repair-dry-run",
        "diff",
        "segments",
    ] {
        assert!(
            readme.contains(subcmd),
            "README.md must document subcommand {subcmd}"
        );
    }
    for svg in [
        "assets/wal-framing-architecture.svg",
        "assets/recovery-and-fault-matrix.svg",
    ] {
        assert!(readme.contains(svg), "README.md must embed SVG plate {svg}");
    }

    // Opt-in strict top-level tree allowlist (skips .git whether file or directory)
    if std::env::var("WAL_STRICT_TREE").as_deref() == Ok("1") {
        const ALLOWED: &[&str] = &[
            ".git",
            ".gitignore",
            "Cargo.toml",
            "Cargo.lock",
            "LICENSE",
            "README.md",
            "assets",
            "benches",
            "scripts",
            "src",
            "tests",
            "target",
        ];
        for entry in fs::read_dir(&root).expect("read_dir root") {
            let name = entry
                .expect("root entry")
                .file_name()
                .to_string_lossy()
                .into_owned();
            assert!(
                ALLOWED.contains(&name.as_str()),
                "WAL_STRICT_TREE=1: unexpected top-level entry '{name}'"
            );
        }
    }

    // scripts/verify.sh exists as a regular file enforcing offline mode and root invariants
    let verify_sh = root.join("scripts/verify.sh");
    let verify_meta =
        fs::symlink_metadata(&verify_sh).expect("scripts/verify.sh must exist in repository");
    assert!(
        verify_meta.file_type().is_file() && !verify_meta.file_type().is_symlink(),
        "scripts/verify.sh must be a regular file"
    );
    let verify_text = fs::read_to_string(&verify_sh).expect("read scripts/verify.sh");
    assert!(verify_text.starts_with("#!/usr/bin/env bash\n"));
    assert!(verify_text.contains("CARGO_NET_OFFLINE=true"));
    assert!(verify_text.contains(".github"));
    assert!(verify_text.contains("build.rs"));
    assert!(verify_text.contains("LICENSE"));

    // tests/fixtures.json metadata contains only the documented public keys
    let fixtures = load_fixtures();
    let meta_keys: Vec<&str> = fixtures
        .req("metadata")
        .as_obj()
        .iter()
        .map(|(k, _)| k.as_str())
        .collect();
    assert_eq!(
        meta_keys,
        vec!["project", "origin", "crc_standard"],
        "tests/fixtures.json metadata must contain only public keys"
    );
    assert_eq!(
        fixtures.req("metadata").req("project").as_str(),
        "wal-frame-compiler"
    );
    assert_eq!(fixtures.req("crc_vectors").as_arr().len(), 8);
    assert_eq!(fixtures.req("schema_vectors").as_arr().len(), 13);
    assert_eq!(fixtures.req("wal_vectors").as_arr().len(), 35);

    // Scan repository docs, manifest, fixtures, script, SVGs, and all src/ + tests/ + benches/ Rust sources
    let mut files = vec![
        root.join("README.md"),
        root.join("Cargo.toml"),
        root.join("tests/fixtures.json"),
        verify_sh,
    ];
    collect_rs_files_recursive(&root.join("src"), &mut files);
    collect_rs_files_recursive(&root.join("tests"), &mut files);
    if root.join("benches").is_dir() {
        collect_rs_files_recursive(&root.join("benches"), &mut files);
    }
    if root.join("assets").is_dir() {
        for entry in fs::read_dir(root.join("assets")).expect("read_dir assets") {
            let p = entry.expect("asset entry").path();
            if p.extension().and_then(|e| e.to_str()) == Some("svg") {
                files.push(p);
            }
        }
    }
    assert!(
        files.iter().any(|p| p.ends_with("src/lib.rs")),
        "recursive scan must include src/lib.rs"
    );
    assert!(
        files
            .iter()
            .any(|p| p.ends_with("tests/security_bounds.rs")),
        "recursive scan must include tests/security_bounds.rs"
    );

    let mut violations = Vec::new();
    for path in &files {
        let rel = path.strip_prefix(&root).unwrap_or(path);
        let text = fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", rel.display()));
        assert!(
            !text.as_bytes().contains(&0u8),
            "{} must not contain NUL bytes",
            rel.display()
        );
        for (lno, code) in find_undefined_reference_codes(&text) {
            violations.push(format!(
                "{}:{}: undefined reference code {code}",
                rel.display(),
                lno
            ));
        }
    }
    assert!(
        violations.is_empty(),
        "undefined reference codes found in repository ({} hits):\n{}",
        violations.len(),
        violations.join("\n")
    );
}

#[test]
fn cli_help_output_has_no_internal_labels() {
    let r = run_cli(&["--help"], None);
    assert_eq!(r.exit_code, Some(0), "stderr={}", r.stderr_str());
    let stdout = r.stdout_str();
    for expected in [
        "validate-schema",
        "emit-rust",
        "encode",
        "recover",
        "inspect",
        "repair-dry-run",
        "diff",
        "segments",
        "strict",
        "tolerate-corrupt-tail",
        "CRC-32C",
    ] {
        assert!(
            stdout.contains(expected),
            "CLI --help missing expected text '{expected}'\nstdout:\n{stdout}"
        );
    }
    let hits = find_undefined_reference_codes(&stdout);
    assert!(
        hits.is_empty(),
        "CLI --help output contains undefined reference codes: {hits:?}\nstdout:\n{stdout}"
    );
}
