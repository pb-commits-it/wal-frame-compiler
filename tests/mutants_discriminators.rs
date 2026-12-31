#![cfg(feature = "mutants")]

mod common;

use common::{
    build_untrusted_4gib_len_payload_and_wal, bytes_to_hex, hex_to_bytes, load_fixtures,
    parse_hex_u32, run_cli, run_cli_under_vsz_cap, run_cli_with_env, wide_schema_text,
    write_wide_64mib_segment, TempDir,
};
use wal_frame_compiler::crc32c::{crc32c, mask_crc};
use wal_frame_compiler::mutant::{with_mutant, Mutant, MUTANT_ENV_VAR};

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

#[test]
fn ieee_crc32_polynomial_mutant_goes_red() {
    let fx = load_fixtures();
    let crc02 = &fx.req("crc_vectors").as_arr()[1]; // "123456789"
    let data = hex_to_bytes(crc02.req("input_hex").as_str());
    let exp_raw = parse_hex_u32(crc02.req("expected_raw_crc32c").as_str());

    // Green baseline
    assert_eq!(crc32c(&data), exp_raw);

    // Red on IEEE 802.3 polynomial mutant
    let mut_raw = with_mutant(Mutant::IeeeCrc32Poly, || crc32c(&data));
    assert_ne!(mut_raw, exp_raw, "IeeeCrc32Poly mutant must break CRC-02");

    // WAL-V02 fails CLI recovery under IeeeCrc32Poly mutant
    let tmp = TempDir::new("mutant-ieee-crc");
    let sp = tmp.write_file("kv.walschema", fixture_schema("SCH-V01").as_bytes());
    let wp = tmp.write_file("v02.wal", &fixture_wal("WAL-V02"));
    let r = run_cli_with_env(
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
        &[(MUTANT_ENV_VAR, Mutant::IeeeCrc32Poly.as_str())],
    );
    assert_ne!(
        r.exit_code,
        Some(0),
        "IeeeCrc32Poly mutant must break WAL-V02"
    );
}

#[test]
fn unmasked_crc_mutant_goes_red() {
    let fx = load_fixtures();
    let crc01 = &fx.req("crc_vectors").as_arr()[0];
    let exp_masked = parse_hex_u32(crc01.req("expected_masked_crc32c").as_str());
    assert_eq!(mask_crc(crc32c(b"")), exp_masked);

    let mut_masked = with_mutant(Mutant::UnmaskedCrc, || mask_crc(crc32c(b"")));
    assert_ne!(
        mut_masked, exp_masked,
        "UnmaskedCrc mutant must break CRC-01 masking"
    );

    let tmp = TempDir::new("mutant-unmasked-crc");
    let sp = tmp.write_file("kv.walschema", fixture_schema("SCH-V01").as_bytes());
    let wp = tmp.write_file("v03.wal", &fixture_wal("WAL-V03"));
    let r = run_cli_with_env(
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
        &[(MUTANT_ENV_VAR, Mutant::UnmaskedCrc.as_str())],
    );
    assert_ne!(
        r.exit_code,
        Some(0),
        "UnmaskedCrc mutant must break WAL-V03"
    );
}

#[test]
fn off_by_one_leftover_le_7_mutant_goes_red() {
    let tmp = TempDir::new("mutant-pad-leftover-7");
    let sp = tmp.write_file("kv.walschema", fixture_schema("SCH-V01").as_bytes());
    let ndjson = concat!(
        "{\"record\":\"Put\",\"fields\":{\"key\":\"k\",\"value\":\"3132333435\"}}\n",
        "{\"record\":\"Delete\",\"fields\":{\"key\":\"x\"}}\n"
    );
    let expected_hex = bytes_to_hex(&fixture_wal("WAL-V03"));

    // Green baseline matches WAL-V03 byte-for-byte
    let green = run_cli(
        &[
            "encode",
            "--schema",
            sp.to_str().unwrap(),
            "--input",
            "-",
            "--out",
            "-",
        ],
        Some(ndjson.as_bytes()),
    );
    assert_eq!(green.exit_code, Some(0));
    assert_eq!(bytes_to_hex(&green.stdout), expected_hex);

    // PadAtLeftoverSeven mutant pads 7 zeros instead of 0-len FIRST
    let red = run_cli_with_env(
        &[
            "encode",
            "--schema",
            sp.to_str().unwrap(),
            "--input",
            "-",
            "--out",
            "-",
        ],
        Some(ndjson.as_bytes()),
        &[(MUTANT_ENV_VAR, Mutant::PadAtLeftoverSeven.as_str())],
    );
    assert_ne!(
        bytes_to_hex(&red.stdout),
        expected_hex,
        "PadAtLeftoverSeven mutant must break WAL-V03 exact framing"
    );
}

#[test]
fn missing_crc_verification_mutant_goes_red() {
    let tmp = TempDir::new("mutant-skip-crc");
    let sp = tmp.write_file("kv.walschema", fixture_schema("SCH-V01").as_bytes());
    for (id, expected_green_exit) in [("WAL-C01", 11), ("WAL-C02A", 10), ("WAL-C03", 10)] {
        let wp = tmp.write_file(&format!("{id}.wal"), &fixture_wal(id));
        let green = run_cli(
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
        );
        assert_eq!(green.exit_code, Some(expected_green_exit));

        let red = run_cli_with_env(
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
            &[(MUTANT_ENV_VAR, Mutant::SkipCrcVerify.as_str())],
        );
        assert_eq!(
            red.exit_code,
            Some(0),
            "SkipCrcVerify mutant should falsely accept {id} as clean"
        );
    }
}

#[test]
fn missing_atomic_rewind_mutant_goes_red() {
    let tmp = TempDir::new("mutant-skip-rewind");
    let sp = tmp.write_file("kv.walschema", fixture_schema("SCH-V01").as_bytes());
    for id in ["WAL-T03", "WAL-T04", "WAL-T08"] {
        let wp = tmp.write_file(&format!("{id}.wal"), &fixture_wal(id));
        let green = run_cli(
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
        );
        assert_eq!(green.stdout_json().req("clean_prefix_bytes").as_usize(), 64);

        let red = run_cli_with_env(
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
            &[(MUTANT_ENV_VAR, Mutant::SkipAtomicRewind.as_str())],
        );
        assert_ne!(
            red.stdout_json().req("clean_prefix_bytes").as_usize(),
            64,
            "SkipAtomicRewind mutant must fail to rewind clean_prefix_bytes on {id}"
        );
    }
}

#[test]
fn permissive_interior_recovery_mutant_goes_red() {
    let tmp = TempDir::new("mutant-permissive-interior");
    let sp = tmp.write_file("kv.walschema", fixture_schema("SCH-V01").as_bytes());
    for (id, mode) in [
        ("WAL-C01", "strict"),
        ("WAL-C01B", "tolerate-corrupt-tail"),
        ("WAL-C04", "strict"),
        ("WAL-C05", "strict"),
        ("WAL-C15", "strict"),
    ] {
        let wp = tmp.write_file(&format!("{id}.wal"), &fixture_wal(id));
        let green = run_cli(
            &[
                "recover",
                "--schema",
                sp.to_str().unwrap(),
                "--input",
                wp.to_str().unwrap(),
                "--mode",
                mode,
                "--format",
                "json",
            ],
            None,
        );
        assert_eq!(green.exit_code, Some(11));

        let red = run_cli_with_env(
            &[
                "recover",
                "--schema",
                sp.to_str().unwrap(),
                "--input",
                wp.to_str().unwrap(),
                "--mode",
                mode,
                "--format",
                "json",
            ],
            None,
            &[(MUTANT_ENV_VAR, Mutant::PermissiveInteriorCorrupt.as_str())],
        );
        assert_ne!(
            red.exit_code,
            Some(11),
            "PermissiveInteriorCorrupt mutant must misclassify interior fault {id}"
        );
    }
}

#[test]
fn inverted_eof_before_block_bounds_precedence_mutant_goes_red() {
    let tmp = TempDir::new("mutant-invert-bounds");
    let sp = tmp.write_file("kv.walschema", fixture_schema("SCH-V01").as_bytes());
    let wp = tmp.write_file("c06.wal", &fixture_wal("WAL-C06"));

    let green = run_cli(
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
    );
    assert_eq!(green.exit_code, Some(10));
    assert_eq!(
        green.stdout_json().req("stop_reason").req("code").as_str(),
        "E_FRAME_LENGTH_EXCEEDS_BLOCK"
    );

    let red = run_cli_with_env(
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
        &[(MUTANT_ENV_VAR, Mutant::InvertEofBeforeBlockBounds.as_str())],
    );
    assert_eq!(
        red.exit_code,
        Some(4),
        "InvertEofBeforeBlockBounds mutant must misclassify WAL-C06 as torn_tail"
    );
    assert_eq!(
        red.stdout_json().req("stop_reason").req("code").as_str(),
        "TORN_PAYLOAD_EOF"
    );
}

#[test]
fn unchecked_trailer_nonzero_mutant_goes_red() {
    let tmp = TempDir::new("mutant-skip-trailer");
    let sp = tmp.write_file("kv.walschema", fixture_schema("SCH-V01").as_bytes());
    let wp = tmp.write_file("c04.wal", &fixture_wal("WAL-C04"));

    let green = run_cli(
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
    );
    assert_eq!(green.exit_code, Some(11));

    let red = run_cli_with_env(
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
        &[(MUTANT_ENV_VAR, Mutant::SkipTrailerZeroCheck.as_str())],
    );
    assert_eq!(
        red.exit_code,
        Some(0),
        "SkipTrailerZeroCheck mutant must falsely accept WAL-C04"
    );
}

#[test]
fn skip_canonical_decode_mutant_goes_red() {
    let tmp = TempDir::new("mutant-skip-decode");
    let sp = tmp.write_file("kv.walschema", fixture_schema("SCH-V01").as_bytes());
    for id in [
        "WAL-C09", "WAL-C10", "WAL-C11", "WAL-C12", "WAL-C13", "WAL-C15", "WAL-C17",
    ] {
        let wp = tmp.write_file(&format!("{id}.wal"), &fixture_wal(id));
        let red = run_cli_with_env(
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
            &[(MUTANT_ENV_VAR, Mutant::SkipLogicalDecode.as_str())],
        );
        assert_eq!(
            red.exit_code,
            Some(0),
            "SkipLogicalDecode mutant must bypass logical decode on {id}"
        );
    }
}

#[test]
fn ignore_recovery_mode_mutant_goes_red() {
    let tmp = TempDir::new("mutant-ignore-mode");
    let sp = tmp.write_file("kv.walschema", fixture_schema("SCH-V01").as_bytes());
    for id in ["WAL-C02B", "WAL-C16B"] {
        let wp = tmp.write_file(&format!("{id}.wal"), &fixture_wal(id));
        let green = run_cli(
            &[
                "recover",
                "--schema",
                sp.to_str().unwrap(),
                "--input",
                wp.to_str().unwrap(),
                "--mode",
                "tolerate-corrupt-tail",
                "--format",
                "json",
            ],
            None,
        );
        assert_eq!(green.exit_code, Some(4));

        let red = run_cli_with_env(
            &[
                "recover",
                "--schema",
                sp.to_str().unwrap(),
                "--input",
                wp.to_str().unwrap(),
                "--mode",
                "tolerate-corrupt-tail",
                "--format",
                "json",
            ],
            None,
            &[(MUTANT_ENV_VAR, Mutant::IgnoreRecoveryMode.as_str())],
        );
        assert_eq!(
            red.exit_code,
            Some(10),
            "IgnoreRecoveryMode mutant must break tolerate-corrupt-tail on {id}"
        );
    }
}

#[test]
fn untrusted_prealloc_mutant_aborts_under_vsz_cap() {
    let tmp = TempDir::new("mutant-untrusted-prealloc");
    let sp = tmp.write_file("kv.walschema", fixture_schema("SCH-V01").as_bytes());
    let (_, wal) = build_untrusted_4gib_len_payload_and_wal();
    let wp = tmp.write_file("untrusted_len.wal", &wal);

    let red = run_cli_under_vsz_cap(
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
        &[(MUTANT_ENV_VAR, Mutant::UntrustedPrealloc.as_str())],
    );
    assert_ne!(
        red.exit_code,
        Some(10),
        "UntrustedPrealloc mutant must OOM-abort under 1 GiB ulimit -v instead of returning clean exit 10"
    );
}

#[test]
fn missing_rust_keyword_check_mutant_goes_red() {
    let sch_r08 = fixture_schema("SCH-R08");
    let green = run_cli(
        &["validate-schema", "--schema", "-", "--format", "json"],
        Some(sch_r08.as_bytes()),
    );
    assert_eq!(green.exit_code, Some(3));

    let red = run_cli_with_env(
        &["validate-schema", "--schema", "-", "--format", "json"],
        Some(sch_r08.as_bytes()),
        &[(MUTANT_ENV_VAR, Mutant::SkipRustKeywordCheck.as_str())],
    );
    assert_eq!(
        red.exit_code,
        Some(0),
        "SkipRustKeywordCheck mutant must falsely accept Rust keyword 'unsafe' in SCH-R08"
    );
}

#[test]
fn missing_decoded_field_cap_mutant_aborts_under_vsz_cap() {
    let tmp = TempDir::new("mutant-skip-field-cap");
    let sp = tmp.write_file("wide.walschema", wide_schema_text().as_bytes());
    let wp = tmp.path().join("wide.wal");
    let _ = write_wide_64mib_segment(&wp);

    let red = run_cli_under_vsz_cap(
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
        &[(MUTANT_ENV_VAR, Mutant::SkipDecodedFieldCap.as_str())],
    );
    assert_ne!(
        red.exit_code,
        Some(2),
        "SkipDecodedFieldCap mutant must OOM-abort under 1 GiB ulimit -v instead of exiting cleanly with exit 2"
    );
}

#[test]
fn missing_encode_segment_cap_and_non_atomic_stdout_goes_red() {
    let tmp = TempDir::new("mutant-skip-encode-cap");
    let sp = tmp.write_file("kv.walschema", fixture_schema("SCH-V01").as_bytes());
    let line = "{\"record\":\"Commit\",\"fields\":{\"tx_id\":1,\"durable\":true}}\n";
    let input_2731 = line.repeat(2_731);

    let red_cap = run_cli_with_env(
        &[
            "encode",
            "--schema",
            sp.to_str().unwrap(),
            "--input",
            "-",
            "--out",
            "-",
        ],
        Some(input_2731.as_bytes()),
        &[(
            MUTANT_ENV_VAR,
            Mutant::SkipEncodeSegmentCapAndStream.as_str(),
        )],
    );
    assert_eq!(
        red_cap.exit_code,
        Some(0),
        "SkipEncodeSegmentCapAndStream mutant must bypass max_segment_bytes cap on 2731 Commit records"
    );
    assert_eq!(red_cap.stdout.len(), 65_546);

    // Also non-atomic stdout leak on invalid line 2
    let bad_two = format!("{line}{{not json}}\n");
    let red_leak = run_cli_with_env(
        &[
            "encode",
            "--schema",
            sp.to_str().unwrap(),
            "--input",
            "-",
            "--out",
            "-",
        ],
        Some(bad_two.as_bytes()),
        &[(
            MUTANT_ENV_VAR,
            Mutant::SkipEncodeSegmentCapAndStream.as_str(),
        )],
    );
    assert!(
        !red_leak.stdout.is_empty(),
        "SkipEncodeSegmentCapAndStream mutant must leak line 1 bytes on --out - before failing line 2"
    );
}

#[test]
fn missing_streaming_corruption_error_mutant_goes_red() {
    use std::io::Cursor;
    use wal_frame_compiler::recovery::{RecoveryClassification, RecoveryMode};
    use wal_frame_compiler::schema::parse_and_validate_schema;
    use wal_frame_compiler::streaming::{StreamingLimits, WalRecordStream};

    let schema = parse_and_validate_schema(&fixture_schema("SCH-V01")).expect("SCH-V01");
    let limits = StreamingLimits::for_schema(&schema);

    for (id, expected_cls) in [
        ("WAL-C01", RecoveryClassification::CorruptInterior),
        ("WAL-C02A", RecoveryClassification::CorruptTail),
    ] {
        let wal = fixture_wal(id);

        // Production path: fails closed with terminal Err and poisons stream
        let mut green_stream =
            WalRecordStream::new(Cursor::new(&wal), &schema, RecoveryMode::Strict, limits)
                .expect("green stream");
        let mut green_err = None;
        loop {
            match green_stream.next_borrowed_record() {
                Ok(Some(_)) => {}
                Ok(None) => break,
                Err(e) => {
                    green_err = Some(e);
                    break;
                }
            }
        }
        let err = green_err.unwrap_or_else(|| panic!("{id} must return terminal Err"));
        assert_eq!(err.classification, Some(expected_cls));
        assert!(green_stream.is_poisoned());

        // Mutant path: SkipStreamingCorruptionError silently returns Ok(None) without poisoning
        let (mut_err, mut_poisoned) = with_mutant(Mutant::SkipStreamingCorruptionError, || {
            let mut red_stream =
                WalRecordStream::new(Cursor::new(&wal), &schema, RecoveryMode::Strict, limits)
                    .expect("red stream");
            let mut err_opt = None;
            loop {
                match red_stream.next_borrowed_record() {
                    Ok(Some(_)) => {}
                    Ok(None) => break,
                    Err(e) => {
                        err_opt = Some(e);
                        break;
                    }
                }
            }
            (err_opt, red_stream.is_poisoned())
        });
        assert!(
            mut_err.is_none(),
            "SkipStreamingCorruptionError mutant must suppress terminal Err on {id}"
        );
        assert!(
            !mut_poisoned,
            "SkipStreamingCorruptionError mutant must fail to poison stream on {id}"
        );
    }
}

#[test]
fn missing_lsn_continuity_and_manifest_crc_check_mutants_go_red() {
    use wal_frame_compiler::error::ErrorCode;
    use wal_frame_compiler::schema::parse_and_validate_schema;
    use wal_frame_compiler::segment_set::{
        format_segment_filename, parse_and_validate_manifest, ManifestSegmentEntry, SegmentState,
        WalSetManifest,
    };

    let schema = parse_and_validate_schema(&fixture_schema("SCH-V01")).expect("SCH-V01");

    // 1. SkipLsnContinuityCheck: manifest with a gap (seg1 LSN 1..3, seg2 LSN 10..12)
    let gap_manifest = WalSetManifest {
        schema_name: schema.name.clone(),
        schema_version: schema.version,
        schema_crc32c: schema.schema_crc32c,
        block_size: schema.block_size,
        set_id: 42,
        epoch: 2,
        next_lsn: 12,
        next_seq: 3,
        segments: vec![
            ManifestSegmentEntry {
                seq: 1,
                base_lsn: 1,
                record_count: 2,
                file_bytes: 40,
                crc32c: 0x1111_2222,
                state: SegmentState::Sealed,
                filename: format_segment_filename(1, 1).unwrap(),
            },
            ManifestSegmentEntry {
                seq: 2,
                base_lsn: 10,
                record_count: 2,
                file_bytes: 40,
                crc32c: 0x3333_4444,
                state: SegmentState::Active,
                filename: format_segment_filename(2, 10).unwrap(),
            },
        ],
    };
    let gap_bytes = gap_manifest.serialize();

    // Production fails closed with E_SEG_GAP
    let green_gap = parse_and_validate_manifest(gap_bytes.as_bytes(), &schema)
        .expect_err("gap manifest must be rejected");
    assert_eq!(green_gap.code, ErrorCode::ESegGap);

    // Mutant falsely accepts gap manifest
    let red_gap = with_mutant(Mutant::SkipLsnContinuityCheck, || {
        parse_and_validate_manifest(gap_bytes.as_bytes(), &schema)
    });
    assert!(
        red_gap.is_ok(),
        "SkipLsnContinuityCheck mutant must falsely accept LSN gap manifest"
    );

    // 2. SkipManifestCrcCheck: valid manifest with corrupted manifest_crc32c
    let valid_manifest = WalSetManifest {
        schema_name: schema.name.clone(),
        schema_version: schema.version,
        schema_crc32c: schema.schema_crc32c,
        block_size: schema.block_size,
        set_id: 77,
        epoch: 1,
        next_lsn: 1,
        next_seq: 1,
        segments: Vec::new(),
    };
    let mut bad_crc_text = valid_manifest.serialize();
    let last_hex_pos = bad_crc_text.rfind("0x").expect("crc hex prefix") + 2;
    let replacement = if bad_crc_text.as_bytes()[last_hex_pos] == b'0' {
        "1"
    } else {
        "0"
    };
    bad_crc_text.replace_range(last_hex_pos..last_hex_pos + 1, replacement);

    // Production fails closed with E_SEG_MANIFEST_CORRUPT
    let green_crc = parse_and_validate_manifest(bad_crc_text.as_bytes(), &schema)
        .expect_err("corrupted manifest CRC must be rejected");
    assert_eq!(green_crc.code, ErrorCode::ESegManifestCorrupt);

    // Mutant falsely accepts corrupted manifest CRC
    let red_crc = with_mutant(Mutant::SkipManifestCrcCheck, || {
        parse_and_validate_manifest(bad_crc_text.as_bytes(), &schema)
    });
    assert!(
        red_crc.is_ok(),
        "SkipManifestCrcCheck mutant must falsely accept corrupted manifest_crc32c"
    );
}

#[test]
fn missing_repair_refuse_corrupt_mutant_goes_red() {
    let tmp = TempDir::new("mutant-repair-refuse");
    let sp = tmp.write_file("kv.walschema", fixture_schema("SCH-V01").as_bytes());

    // 1. WAL-C01B (corrupt_interior under tolerate-corrupt-tail)
    let c01b_path = tmp.write_file("c01b.wal", &fixture_wal("WAL-C01B"));
    let green_int = run_cli(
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
    assert_eq!(green_int.exit_code, Some(11));
    assert_eq!(green_int.stdout_json().req("action").as_str(), "refuse");

    let red_int = run_cli_with_env(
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
        &[(MUTANT_ENV_VAR, Mutant::SkipRepairRefuseCorrupt.as_str())],
    );
    assert_eq!(
        red_int.exit_code,
        Some(4),
        "SkipRepairRefuseCorrupt mutant must wrongly suggest truncate on WAL-C01B"
    );
    assert_eq!(red_int.stdout_json().req("action").as_str(), "truncate");

    // 2. Synthetic tolerate-mode corrupt_tail fixture: unknown fragment type 0x05 at tail
    let mut bad_type_wal = fixture_wal("WAL-V02");
    // Append a 7-byte header with raw_type = 0x05 at tail of the clean segment (after block alignment)
    let rem = 32 - (bad_type_wal.len() % 32);
    if rem < 7 {
        bad_type_wal.resize(bad_type_wal.len() + rem, 0u8);
    }
    bad_type_wal.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x00, 0x00, 0x05]);
    let unk_path = tmp.write_file("unk05.wal", &bad_type_wal);

    let green_tail = run_cli(
        &[
            "repair-dry-run",
            "--schema",
            sp.to_str().unwrap(),
            "--input",
            unk_path.to_str().unwrap(),
            "--mode",
            "tolerate-corrupt-tail",
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(green_tail.exit_code, Some(10));
    assert_eq!(green_tail.stdout_json().req("action").as_str(), "refuse");
    assert_eq!(
        green_tail.stdout_json().req("classification").as_str(),
        "corrupt_tail"
    );

    let red_tail = run_cli_with_env(
        &[
            "repair-dry-run",
            "--schema",
            sp.to_str().unwrap(),
            "--input",
            unk_path.to_str().unwrap(),
            "--mode",
            "tolerate-corrupt-tail",
            "--format",
            "json",
        ],
        None,
        &[(MUTANT_ENV_VAR, Mutant::SkipRepairRefuseCorrupt.as_str())],
    );
    assert_eq!(
        red_tail.exit_code,
        Some(4),
        "SkipRepairRefuseCorrupt mutant must wrongly suggest truncate on tolerate-mode 0x05 corrupt_tail"
    );
    assert_eq!(red_tail.stdout_json().req("action").as_str(), "truncate");
}

#[test]
fn fuzz_campaign_discriminates_permissive_interior_and_skip_crc_mutants() {
    use wal_frame_compiler::codec::{encode_logical_record, FieldValue, RecordInput};
    use wal_frame_compiler::fault_inject::run_fault_campaign;
    use wal_frame_compiler::framing::WalEncoder;
    use wal_frame_compiler::schema::parse_and_validate_schema;

    let schema = parse_and_validate_schema(&fixture_schema("SCH-V01")).expect("SCH-V01");
    let mut enc = WalEncoder::from_schema(&schema);
    for i in 1u64..=12 {
        let p = encode_logical_record(
            &schema,
            &RecordInput {
                record_name: "Commit".to_string(),
                fields: vec![
                    ("tx_id".to_string(), FieldValue::U64(i)),
                    ("durable".to_string(), FieldValue::Bool(i % 2 == 0)),
                ],
            },
        )
        .expect("encode");
        enc.push_logical_record(&p).expect("push");
    }
    let baseline = enc.finish();
    let seed = 0x5741_4C56_3032_465A;

    // Production path passes GREEN
    run_fault_campaign(&schema, &baseline, seed, 60).expect("green fault campaign");

    // PermissiveInteriorCorrupt mutant MUST go RED
    let red_perm = with_mutant(Mutant::PermissiveInteriorCorrupt, || {
        run_fault_campaign(&schema, &baseline, seed, 60)
    });
    assert!(
        red_perm.is_err(),
        "PermissiveInteriorCorrupt mutant must be caught by 3-way equivalence campaign"
    );

    // SkipCrcVerify mutant MUST go RED
    let red_crc = with_mutant(Mutant::SkipCrcVerify, || {
        run_fault_campaign(&schema, &baseline, seed, 60)
    });
    assert!(
        red_crc.is_err(),
        "SkipCrcVerify mutant must be caught by 3-way equivalence campaign"
    );
}
