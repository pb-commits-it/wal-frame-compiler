mod common;

use std::collections::HashMap;
use std::fs;

use common::{
    bytes_to_hex, hex_to_bytes, load_fixtures, parse_hex_u32, run_cli, test_crc32c_bitwise,
    test_mask_crc, JsonVal, TempDir,
};
use wal_frame_compiler::codec::{encode_logical_record, FieldValue, RecordInput};
use wal_frame_compiler::crc32c::{crc32c, mask_crc, unmask_crc};
use wal_frame_compiler::framing::WalEncoder;
use wal_frame_compiler::recovery::{recover_segment, RecoveryClassification, RecoveryMode};
use wal_frame_compiler::schema::{canonical_schema_text, parse_and_validate_schema};

fn schema_map(fixtures: &JsonVal) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for sv in fixtures.req("schema_vectors").as_arr() {
        let id = sv.req("id").as_str().to_string();
        let text = sv.req("schema_text").as_str().to_string();
        map.insert(id, text);
    }
    map
}

fn json_to_field_value(ty: &wal_frame_compiler::schema::FieldType, v: &JsonVal) -> FieldValue {
    use wal_frame_compiler::schema::FieldType;
    match ty {
        FieldType::Bool => FieldValue::Bool(v.as_bool()),
        FieldType::U8 => FieldValue::U8(u8::try_from(v.as_u64()).expect("u8")),
        FieldType::U16 => FieldValue::U16(u16::try_from(v.as_u64()).expect("u16")),
        FieldType::U32 => FieldValue::U32(u32::try_from(v.as_u64()).expect("u32")),
        FieldType::U64 => FieldValue::U64(v.as_u64()),
        FieldType::I64 => FieldValue::I64(v.as_i64()),
        FieldType::Bytes { .. } => FieldValue::Bytes(hex_to_bytes(v.as_str())),
        FieldType::Utf8 { .. } => FieldValue::Utf8(v.as_str().to_string()),
    }
}

fn assert_json_records_equal(expected: &[JsonVal], actual: &[JsonVal], ctx: &str) {
    assert_eq!(expected.len(), actual.len(), "{ctx}: records len mismatch");
    for (i, (e, a)) in expected.iter().zip(actual.iter()).enumerate() {
        assert_eq!(
            e.req("index").as_usize(),
            a.req("index").as_usize(),
            "{ctx}[{i}].index"
        );
        assert_eq!(
            e.req("start_offset").as_usize(),
            a.req("start_offset").as_usize(),
            "{ctx}[{i}].start_offset"
        );
        assert_eq!(
            e.req("end_offset").as_usize(),
            a.req("end_offset").as_usize(),
            "{ctx}[{i}].end_offset"
        );
        assert_eq!(
            e.req("fragment_count").as_usize(),
            a.req("fragment_count").as_usize(),
            "{ctx}[{i}].fragment_count"
        );
        assert_eq!(
            e.req("record").as_str(),
            a.req("record").as_str(),
            "{ctx}[{i}].record"
        );
        assert_eq!(e.req("fields"), a.req("fields"), "{ctx}[{i}].fields");
    }
}

#[test]
fn crc_vectors_all_8() {
    let fx = load_fixtures();
    let vecs = fx.req("crc_vectors").as_arr();
    assert_eq!(vecs.len(), 8);
    for v in vecs {
        let id = v.req("id").as_str();
        let data = hex_to_bytes(v.req("input_hex").as_str());
        let exp_raw = parse_hex_u32(v.req("expected_raw_crc32c").as_str());
        let exp_masked = parse_hex_u32(v.req("expected_masked_crc32c").as_str());
        let exp_le = hex_to_bytes(v.req("expected_masked_le_hex").as_str());
        let contrast_ieee = parse_hex_u32(v.req("contrast_ieee_crc32").as_str());

        let got_raw = crc32c(&data);
        let got_masked = mask_crc(got_raw);
        assert_eq!(got_raw, exp_raw, "{id} raw crc32c");
        assert_eq!(got_masked, exp_masked, "{id} masked crc32c");
        assert_eq!(
            got_masked.to_le_bytes().as_slice(),
            exp_le.as_slice(),
            "{id} le bytes"
        );
        assert_eq!(unmask_crc(got_masked), got_raw, "{id} unmask roundtrip");
        if !data.is_empty() {
            assert_ne!(got_raw, contrast_ieee, "{id} must differ from IEEE CRC32");
        }
    }
}

#[test]
fn schema_valid_and_reject_vectors_cli_and_lib() {
    let fx = load_fixtures();
    let vecs = fx.req("schema_vectors").as_arr();
    assert_eq!(vecs.len(), 13);
    let tmp = TempDir::new("schema-vecs");

    for v in vecs {
        let id = v.req("id").as_str();
        let kind = v.req("kind").as_str();
        let text = v.req("schema_text").as_str();
        let exp = v.req("expected");
        let exp_exit = i32::try_from(exp.req("exit_code").as_i128()).expect("exit code");
        let schema_file = tmp.write_file(&format!("{id}.walschema"), text.as_bytes());
        let schema_path_str = schema_file.to_str().expect("utf8 path");

        // File mode
        let out_file = run_cli(
            &[
                "validate-schema",
                "--schema",
                schema_path_str,
                "--format",
                "json",
            ],
            None,
        );
        assert_eq!(
            out_file.exit_code,
            Some(exp_exit),
            "{id} file exit mismatch; stderr={}",
            out_file.stderr_str()
        );
        let j = out_file.stdout_json();

        // Stdin mode (--schema -)
        let out_stdin = run_cli(
            &["validate-schema", "--schema", "-", "--format", "json"],
            Some(text.as_bytes()),
        );
        assert_eq!(
            out_stdin.exit_code,
            Some(exp_exit),
            "{id} stdin exit mismatch"
        );
        assert_eq!(
            out_stdin.stdout, out_file.stdout,
            "{id} stdin/file stdout parity"
        );

        if kind == "valid" {
            assert!(j.req("ok").as_bool(), "{id} ok=true");
            assert_eq!(
                j.req("schema").as_str(),
                exp.req("schema").as_str(),
                "{id} schema"
            );
            assert_eq!(
                j.req("version").as_u64(),
                exp.req("version").as_u64(),
                "{id} version"
            );
            assert_eq!(
                j.req("block_size").as_usize(),
                exp.req("block_size").as_usize(),
                "{id} block_size"
            );
            assert_eq!(
                j.req("max_record_bytes").as_usize(),
                exp.req("max_record_bytes").as_usize(),
                "{id} max_record_bytes"
            );
            assert_eq!(
                j.req("max_segment_bytes").as_usize(),
                exp.req("max_segment_bytes").as_usize(),
                "{id} max_segment_bytes"
            );
            assert_eq!(
                j.req("canonical_bytes").as_usize(),
                exp.req("canonical_bytes").as_usize(),
                "{id} canonical_bytes"
            );
            assert_eq!(
                j.req("schema_crc32c").as_str(),
                exp.req("schema_crc32c").as_str(),
                "{id} schema_crc32c"
            );
            let exp_recs = exp.req("records").as_arr();
            let got_recs = j.req("records").as_arr();
            assert_eq!(got_recs.len(), exp_recs.len(), "{id} record count");
            for (er, gr) in exp_recs.iter().zip(got_recs.iter()) {
                assert_eq!(
                    gr.req("name").as_str(),
                    er.req("name").as_str(),
                    "{id} rec name"
                );
                assert_eq!(
                    gr.req("tag").as_u64(),
                    er.req("tag").as_u64(),
                    "{id} rec tag"
                );
                assert_eq!(
                    gr.req("min_encoded_bytes").as_usize(),
                    er.req("min_encoded_bytes").as_usize(),
                    "{id} min_encoded_bytes"
                );
                assert_eq!(
                    gr.req("max_encoded_bytes").as_usize(),
                    er.req("max_encoded_bytes").as_usize(),
                    "{id} max_encoded_bytes"
                );
            }

            // Library API check
            let s = parse_and_validate_schema(text).expect("valid schema in lib");
            let canon = canonical_schema_text(&s);
            assert_eq!(
                canon.len(),
                exp.req("canonical_bytes").as_usize(),
                "{id} lib canon len"
            );
            assert_eq!(
                s.schema_crc32c,
                parse_hex_u32(exp.req("schema_crc32c").as_str()),
                "{id} lib crc"
            );
        } else {
            assert!(!j.req("ok").as_bool(), "{id} ok=false");
            assert_eq!(
                j.req("error_code").as_str(),
                exp.req("error_code").as_str(),
                "{id} error_code"
            );
            let err = parse_and_validate_schema(text).expect_err("reject schema in lib");
            assert_eq!(
                err.code.as_str(),
                exp.req("error_code").as_str(),
                "{id} lib error_code"
            );
        }
    }

    // Verify reserved-keyword screen rejects `version` as a field name (exit 3)
    let bad_version_field = "schema bad_v;\nversion 1;\nrecord R @1 { version: i64; }\n";
    let out = run_cli(
        &["validate-schema", "--schema", "-", "--format", "json"],
        Some(bad_version_field.as_bytes()),
    );
    assert_eq!(out.exit_code, Some(3));
    assert_eq!(
        out.stdout_json().req("error_code").as_str(),
        "E_SCHEMA_RESERVED_IDENT"
    );
}

#[test]
fn wal_all_35_vectors_cli_lib_and_truncation_idempotence() {
    let fx = load_fixtures();
    let schemas = schema_map(&fx);
    let vecs = fx.req("wal_vectors").as_arr();
    assert_eq!(vecs.len(), 35);
    let tmp = TempDir::new("wal-vecs");

    for v in vecs {
        let id = v.req("id").as_str();
        let schema_text = if let Some(sr) = v.get("schema_ref") {
            schemas
                .get(sr.as_str())
                .unwrap_or_else(|| panic!("missing schema_ref {}", sr.as_str()))
                .as_str()
        } else {
            v.req("schema_inline").as_str()
        };
        let mode_str = v.req("mode").as_str();
        let mode = match mode_str {
            "strict" => RecoveryMode::Strict,
            "tolerate-corrupt-tail" => RecoveryMode::TolerateCorruptTail,
            other => panic!("unknown mode {other}"),
        };
        let wal_bytes = hex_to_bytes(v.req("wal_hex").as_str());
        let exp = v.req("expected");
        let exp_exit = i32::try_from(exp.req("exit_code").as_i128()).expect("exit");
        let exp_class = exp.req("classification").as_str();

        let schema_path = tmp.write_file(&format!("{id}.walschema"), schema_text.as_bytes());
        let wal_path = tmp.write_file(&format!("{id}.wal"), &wal_bytes);
        let trunc_path = tmp.path().join(format!("{id}.trunc.wal"));

        let out = run_cli(
            &[
                "recover",
                "--schema",
                schema_path.to_str().unwrap(),
                "--input",
                wal_path.to_str().unwrap(),
                "--mode",
                mode_str,
                "--truncate-out",
                trunc_path.to_str().unwrap(),
                "--format",
                "json",
            ],
            None,
        );
        assert_eq!(
            out.exit_code,
            Some(exp_exit),
            "{id} CLI exit mismatch; stdout={} stderr={}",
            out.stdout_str(),
            out.stderr_str()
        );
        let j = out.stdout_json();
        assert_eq!(
            j.req("classification").as_str(),
            exp_class,
            "{id} classification"
        );
        assert_eq!(
            j.req("file_bytes").as_usize(),
            exp.req("file_bytes").as_usize(),
            "{id} file_bytes"
        );
        assert_eq!(
            j.req("clean_prefix_bytes").as_usize(),
            exp.req("clean_prefix_bytes").as_usize(),
            "{id} clean_prefix_bytes"
        );
        if exp.req("dropped_tail_bytes").is_null() {
            assert!(
                j.req("dropped_tail_bytes").is_null(),
                "{id} dropped_tail_bytes must be null"
            );
        } else {
            assert_eq!(
                j.req("dropped_tail_bytes").as_usize(),
                exp.req("dropped_tail_bytes").as_usize(),
                "{id} dropped_tail_bytes"
            );
        }
        assert_eq!(
            j.req("fragments_read").as_usize(),
            exp.req("fragments_read").as_usize(),
            "{id} fragments_read"
        );
        assert_eq!(
            j.req("trailer_zero_bytes").as_usize(),
            exp.req("trailer_zero_bytes").as_usize(),
            "{id} trailer_zero_bytes"
        );
        assert_eq!(
            j.req("records_recovered").as_usize(),
            exp.req("records_recovered").as_usize(),
            "{id} records_recovered"
        );
        assert_eq!(
            j.req("records").as_arr().len(),
            exp.req("records_recovered").as_usize(),
            "{id} records array len"
        );

        if let Some(exp_recs) = exp.get("records") {
            assert_json_records_equal(exp_recs.as_arr(), j.req("records").as_arr(), id);
        }

        if exp.req("stop_reason").is_null() {
            assert!(
                j.req("stop_reason").is_null(),
                "{id} stop_reason must be null"
            );
        } else {
            let esr = exp.req("stop_reason");
            let gsr = j.req("stop_reason");
            assert_eq!(
                gsr.req("code").as_str(),
                esr.req("code").as_str(),
                "{id} stop code"
            );
            assert_eq!(
                gsr.req("offset").as_usize(),
                esr.req("offset").as_usize(),
                "{id} stop offset"
            );
            assert_eq!(
                gsr.req("block").as_usize(),
                esr.req("block").as_usize(),
                "{id} stop block"
            );
            assert_eq!(
                gsr.req("block_offset").as_usize(),
                esr.req("block_offset").as_usize(),
                "{id} stop block_offset"
            );
            for crc_key in [
                "stored_masked_crc",
                "expected_masked_crc",
                "expected_raw_crc",
            ] {
                if let Some(ec) = esr.get(crc_key) {
                    assert_eq!(gsr.req(crc_key).as_str(), ec.as_str(), "{id} {crc_key}");
                }
            }
        }

        // Truncate-out & truncation-closure idempotence checks
        if exp_class == "clean" || exp_class == "torn_tail" {
            assert!(trunc_path.exists(), "{id}: --truncate-out must be created");
            let trunc_bytes = fs::read(&trunc_path).expect("read trunc_out");
            let cpb = exp.req("clean_prefix_bytes").as_usize();
            assert_eq!(trunc_bytes.len(), cpb, "{id}: trunc_out length");
            assert_eq!(
                trunc_bytes.as_slice(),
                &wal_bytes[..cpb],
                "{id}: trunc_out bytes"
            );

            // Re-running recover in Strict mode on truncated output must return clean
            let re = run_cli(
                &[
                    "recover",
                    "--schema",
                    schema_path.to_str().unwrap(),
                    "--input",
                    trunc_path.to_str().unwrap(),
                    "--mode",
                    "strict",
                    "--format",
                    "json",
                ],
                None,
            );
            assert_eq!(
                re.exit_code,
                Some(0),
                "{id}: truncation idempotence re-recover must exit 0"
            );
            let rj = re.stdout_json();
            assert_eq!(
                rj.req("classification").as_str(),
                "clean",
                "{id}: truncation idempotence clean"
            );
            assert_eq!(
                rj.req("clean_prefix_bytes").as_usize(),
                cpb,
                "{id}: truncation idempotence cpb"
            );
            assert_eq!(
                rj.req("dropped_tail_bytes").as_usize(),
                0,
                "{id}: truncation idempotence dropped=0"
            );
            assert_json_records_equal(
                j.req("records").as_arr(),
                rj.req("records").as_arr(),
                &format!("{id} truncation idempotence"),
            );
        } else {
            assert!(
                !trunc_path.exists(),
                "{id}: --truncate-out must NOT be created on fatal {exp_class}"
            );
        }

        // Library parity check
        let schema = parse_and_validate_schema(schema_text).expect("parse schema");
        let rep = recover_segment(&schema, &wal_bytes, mode).expect("lib recover");
        assert_eq!(rep.classification.as_str(), exp_class, "{id} lib class");
        assert_eq!(
            rep.clean_prefix_bytes,
            exp.req("clean_prefix_bytes").as_usize(),
            "{id} lib cpb"
        );
        assert_eq!(
            rep.fragments_read,
            exp.req("fragments_read").as_usize(),
            "{id} lib frags"
        );
        assert_eq!(
            rep.trailer_zero_bytes,
            exp.req("trailer_zero_bytes").as_usize(),
            "{id} lib trailers"
        );
        assert_eq!(
            rep.records.len(),
            exp.req("records_recovered").as_usize(),
            "{id} lib recs"
        );

        // Byte-exact encode roundtrip for canonical segments WAL-V02, V03, V04, V06, V07
        if matches!(
            id,
            "WAL-V02" | "WAL-V03" | "WAL-V04" | "WAL-V06" | "WAL-V07"
        ) {
            // Library WalEncoder
            let mut enc = WalEncoder::from_schema(&schema);
            for rec in exp.req("records").as_arr() {
                let rname = rec.req("record").as_str();
                let rdef = schema.record_by_name(rname).expect("record def");
                let fobj = rec.req("fields");
                let mut fields = Vec::new();
                for fdef in &rdef.fields {
                    fields.push((
                        fdef.name.clone(),
                        json_to_field_value(&fdef.ty, fobj.req(&fdef.name)),
                    ));
                }
                let payload = encode_logical_record(
                    &schema,
                    &RecordInput {
                        record_name: rname.to_string(),
                        fields,
                    },
                )
                .expect("encode logical");
                enc.push_logical_record(&payload).expect("push logical");
            }
            assert_eq!(
                bytes_to_hex(enc.as_bytes()),
                v.req("wal_hex").as_str(),
                "{id}: lib WalEncoder byte-exact parity"
            );

            // CLI default NDJSON recover -> CLI encode --out - roundtrip
            let ndjson_out = run_cli(
                &[
                    "recover",
                    "--schema",
                    schema_path.to_str().unwrap(),
                    "--input",
                    wal_path.to_str().unwrap(),
                ],
                None,
            );
            assert_eq!(
                ndjson_out.exit_code,
                Some(0),
                "{id}: recover default NDJSON"
            );
            let re_enc = run_cli(
                &[
                    "encode",
                    "--schema",
                    schema_path.to_str().unwrap(),
                    "--input",
                    "-",
                    "--out",
                    "-",
                ],
                Some(&ndjson_out.stdout),
            );
            assert_eq!(
                re_enc.exit_code,
                Some(0),
                "{id}: CLI encode stderr={}",
                re_enc.stderr_str()
            );
            assert_eq!(
                bytes_to_hex(&re_enc.stdout),
                v.req("wal_hex").as_str(),
                "{id}: CLI recover->encode byte-exact parity"
            );
        }

        // WAL-T07 must also return identical torn_tail under tolerate-corrupt-tail
        if id == "WAL-T07" {
            let tol = recover_segment(&schema, &wal_bytes, RecoveryMode::TolerateCorruptTail)
                .expect("WAL-T07 tolerate");
            assert_eq!(tol.classification, RecoveryClassification::TornTail);
            assert_eq!(tol.clean_prefix_bytes, 64);
            assert_eq!(tol.dropped_tail_bytes, Some(91));
            assert_eq!(tol.records.len(), 3);
            assert_eq!(
                tol.stop_reason.as_ref().unwrap().code.as_str(),
                "TORN_PAYLOAD_EOF"
            );
            assert_eq!(tol.stop_reason.as_ref().unwrap().offset, 128);
        }
    }
}

#[test]
fn preallocated_zero_block_tail_corruption_probe() {
    // Preallocated zero-block tail boundary probe:
    // kv_wal (block_size = 32), 64 B:
    //   Block 0: two intact Delete{key:""} records (8 B logical -> 15 B framed each: 0..15, 15..30)
    //            + 2-byte 0x00 trailer (30..32)
    //   Block 1: 32 bytes of 0x00 (32..64)
    // Mutate first record's length from 8 (0x08 0x00) to 23 (0x17 0x00):
    //   0 + 7 + 23 = 30 <= 32, wal[30..64] all zeros -> is_interior == false.
    // Strict -> corrupt_tail (exit 10, E_FRAME_CRC_MISMATCH @ 0, no truncate file).
    // Tolerate -> torn_tail (exit 4, TORN_TAIL_CRC_MISMATCH @ 0, clean_prefix_bytes = 0, dropped = 64).
    let fx = load_fixtures();
    let schemas = schema_map(&fx);
    let kv_text = schemas.get("SCH-V01").unwrap();
    let kv = parse_and_validate_schema(kv_text).unwrap();

    let rec = RecordInput {
        record_name: "Delete".to_string(),
        fields: vec![("key".to_string(), FieldValue::Utf8(String::new()))],
    };
    let payload = encode_logical_record(&kv, &rec).unwrap();
    assert_eq!(payload.len(), 8);

    let mut enc = WalEncoder::from_schema(&kv);
    enc.push_logical_record(&payload).unwrap();
    enc.push_logical_record(&payload).unwrap();
    let mut wal = enc.finish();
    assert_eq!(wal.len(), 30);
    wal.resize(64, 0u8); // 2-byte trailer + 32-byte zero Block 1

    // Sanity: unmutated probe has 2 clean records + zero tail (torn_tail @ 32)
    let base_rep = recover_segment(&kv, &wal, RecoveryMode::Strict).unwrap();
    assert_eq!(base_rep.classification, RecoveryClassification::TornTail);
    assert_eq!(base_rep.records.len(), 2);
    assert_eq!(base_rep.clean_prefix_bytes, 32);

    // Mutate first record length from 8 to 23
    assert_eq!(wal[4], 8);
    assert_eq!(wal[5], 0);
    wal[4] = 23;

    let tmp = TempDir::new("zero-block-probe");
    let sp = tmp.write_file("kv.walschema", kv_text.as_bytes());
    let wp = tmp.write_file("probe.wal", &wal);
    let trunc_strict = tmp.path().join("strict.trunc");
    let trunc_tol = tmp.path().join("tol.trunc");

    let out_strict = run_cli(
        &[
            "recover",
            "--schema",
            sp.to_str().unwrap(),
            "--input",
            wp.to_str().unwrap(),
            "--mode",
            "strict",
            "--truncate-out",
            trunc_strict.to_str().unwrap(),
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(out_strict.exit_code, Some(10));
    let js = out_strict.stdout_json();
    assert_eq!(js.req("classification").as_str(), "corrupt_tail");
    assert_eq!(
        js.req("stop_reason").req("code").as_str(),
        "E_FRAME_CRC_MISMATCH"
    );
    assert_eq!(js.req("stop_reason").req("offset").as_usize(), 0);
    assert!(!trunc_strict.exists());

    let out_tol = run_cli(
        &[
            "recover",
            "--schema",
            sp.to_str().unwrap(),
            "--input",
            wp.to_str().unwrap(),
            "--mode",
            "tolerate-corrupt-tail",
            "--truncate-out",
            trunc_tol.to_str().unwrap(),
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(out_tol.exit_code, Some(4));
    let jt = out_tol.stdout_json();
    assert_eq!(jt.req("classification").as_str(), "torn_tail");
    assert_eq!(
        jt.req("stop_reason").req("code").as_str(),
        "TORN_TAIL_CRC_MISMATCH"
    );
    assert_eq!(jt.req("stop_reason").req("offset").as_usize(), 0);
    assert_eq!(jt.req("clean_prefix_bytes").as_usize(), 0);
    assert_eq!(jt.req("dropped_tail_bytes").as_usize(), 64);
    assert_eq!(jt.req("records_recovered").as_usize(), 0);
    assert_eq!(fs::read(&trunc_tol).unwrap().len(), 0);

    // Truncation-closure idempotence on 0-byte truncated file
    let re = run_cli(
        &[
            "recover",
            "--schema",
            sp.to_str().unwrap(),
            "--input",
            trunc_tol.to_str().unwrap(),
            "--mode",
            "strict",
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(re.exit_code, Some(0));
    assert_eq!(re.stdout_json().req("classification").as_str(), "clean");
}

#[test]
fn invalid_ndjson_atomic_no_partial_output() {
    let fx = load_fixtures();
    let schemas = schema_map(&fx);
    let kv_text = schemas.get("SCH-V01").unwrap();
    let tmp = TempDir::new("enc-invalid-ndjson");
    let sp = tmp.write_file("kv.walschema", kv_text.as_bytes());
    let valid_line = "{\"record\":\"Commit\",\"fields\":{\"tx_id\":1,\"durable\":true}}\n";

    let bad_cases = [
        ("invalid_json", "{not json}\n"),
        (
            "dup_root_key",
            "{\"record\":\"Commit\",\"record\":\"Commit\",\"fields\":{\"tx_id\":1,\"durable\":true}}\n",
        ),
        (
            "dup_field_key",
            "{\"record\":\"Commit\",\"fields\":{\"tx_id\":1,\"tx_id\":2,\"durable\":true}}\n",
        ),
        (
            "unknown_root_key",
            "{\"record\":\"Commit\",\"fields\":{\"tx_id\":1,\"durable\":true},\"extra\":1}\n",
        ),
        (
            "missing_field",
            "{\"record\":\"Commit\",\"fields\":{\"tx_id\":1}}\n",
        ),
        (
            "unknown_field",
            "{\"record\":\"Commit\",\"fields\":{\"tx_id\":1,\"durable\":true,\"bogus\":0}}\n",
        ),
        (
            "oversize_field",
            &format!(
                "{{\"record\":\"Delete\",\"fields\":{{\"key\":\"{}\"}}}}\n",
                "a".repeat(65)
            ),
        ),
    ];

    for (name, bad_line) in bad_cases {
        let mut combined = String::from(valid_line);
        combined.push_str(bad_line);
        let in_path = tmp.write_file(&format!("{name}.ndjson"), combined.as_bytes());
        let out_path = tmp.path().join(format!("{name}.wal"));

        // File output must not be created
        let r_file = run_cli(
            &[
                "encode",
                "--schema",
                sp.to_str().unwrap(),
                "--input",
                in_path.to_str().unwrap(),
                "--out",
                out_path.to_str().unwrap(),
            ],
            None,
        );
        assert_eq!(
            r_file.exit_code,
            Some(5),
            "{name} file exit mismatch; stderr={}",
            r_file.stderr_str()
        );
        assert!(
            !out_path.exists(),
            "{name}: --out file must not be created on error"
        );

        // Stdout output (--out -) must be strictly 0 bytes even after valid line 1
        let r_stdout = run_cli(
            &[
                "encode",
                "--schema",
                sp.to_str().unwrap(),
                "--input",
                "-",
                "--out",
                "-",
            ],
            Some(combined.as_bytes()),
        );
        assert_eq!(r_stdout.exit_code, Some(5), "{name} stdout exit mismatch");
        assert!(
            r_stdout.stdout.is_empty(),
            "{name}: --out - must emit 0 bytes on error, got {} bytes",
            r_stdout.stdout.len()
        );
    }
}

#[test]
fn encode_segment_cap_atomic() {
    let fx = load_fixtures();
    let schemas = schema_map(&fx);
    let kv_text = schemas.get("SCH-V01").unwrap();
    let tmp = TempDir::new("enc-segment-cap");
    let sp = tmp.write_file("kv.walschema", kv_text.as_bytes());

    let line = "{\"record\":\"Commit\",\"fields\":{\"tx_id\":1,\"durable\":true}}\n";
    let input_2730 = line.repeat(2_730);
    let input_2731 = line.repeat(2_731);

    let out_ok_path = tmp.path().join("ok_2730.wal");
    let r_ok = run_cli(
        &[
            "encode",
            "--schema",
            sp.to_str().unwrap(),
            "--input",
            "-",
            "--out",
            out_ok_path.to_str().unwrap(),
        ],
        Some(input_2730.as_bytes()),
    );
    assert_eq!(r_ok.exit_code, Some(0), "2730 stderr={}", r_ok.stderr_str());
    let ok_bytes = fs::read(&out_ok_path).unwrap();
    assert_eq!(ok_bytes.len(), 65_519);

    let rec_ok = run_cli(
        &[
            "recover",
            "--schema",
            sp.to_str().unwrap(),
            "--input",
            out_ok_path.to_str().unwrap(),
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(rec_ok.exit_code, Some(0));
    let rj = rec_ok.stdout_json();
    assert_eq!(rj.req("classification").as_str(), "clean");
    assert_eq!(rj.req("records_recovered").as_usize(), 2_730);

    // 2,731 lines -> exit 5 (E_INPUT_SEGMENT_FULL), no file, 0 stdout bytes
    let out_bad_path = tmp.path().join("bad_2731.wal");
    let r_bad_file = run_cli(
        &[
            "encode",
            "--schema",
            sp.to_str().unwrap(),
            "--input",
            "-",
            "--out",
            out_bad_path.to_str().unwrap(),
        ],
        Some(input_2731.as_bytes()),
    );
    assert_eq!(r_bad_file.exit_code, Some(5));
    assert!(
        r_bad_file.stderr_str().contains("E_INPUT_SEGMENT_FULL"),
        "stderr={}",
        r_bad_file.stderr_str()
    );
    assert!(!out_bad_path.exists());

    let r_bad_stdout = run_cli(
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
    );
    assert_eq!(r_bad_stdout.exit_code, Some(5));
    assert!(r_bad_stdout.stdout.is_empty());
}

#[test]
fn forensic_inspector_fragments_and_anomalies() {
    let fx = load_fixtures();
    let wal_vecs = fx.req("wal_vectors").as_arr();
    let find_hex = |id: &str| {
        hex_to_bytes(
            wal_vecs
                .iter()
                .find(|v| v.req("id").as_str() == id)
                .unwrap()
                .req("wal_hex")
                .as_str(),
        )
    };
    let tmp = TempDir::new("forensic-inspect");

    // WAL-V02 -> 7 fragments + 1 4-byte zero trailer at offset 60
    let v02 = tmp.write_file("v02.wal", &find_hex("WAL-V02"));
    let r01 = run_cli(
        &[
            "inspect",
            "--input",
            v02.to_str().unwrap(),
            "--block-size",
            "32",
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(r01.exit_code, Some(0), "stderr={}", r01.stderr_str());
    let j01 = r01.stdout_json();
    let entries01 = j01.req("entries").as_arr();
    let frags01: Vec<_> = entries01
        .iter()
        .filter(|e| e.req("entry_kind").as_str() == "fragment")
        .collect();
    let trailers01: Vec<_> = entries01
        .iter()
        .filter(|e| e.req("entry_kind").as_str() == "trailer")
        .collect();
    assert_eq!(frags01.len(), 7);
    assert!(frags01.iter().all(|f| f.req("crc_ok").as_bool()));
    assert_eq!(trailers01.len(), 1);
    assert_eq!(trailers01[0].req("offset").as_usize(), 60);
    assert_eq!(trailers01[0].req("length").as_usize(), 4);
    assert!(trailers01[0].req("all_zero").as_bool());
    assert!(!trailers01[0].req("partial_eof").as_bool());

    // WAL-C01 -> fragment 0 crc_ok: false, still dumps blocks 1..4, exit 0
    let c01 = tmp.write_file("c01.wal", &find_hex("WAL-C01"));
    let r02 = run_cli(
        &[
            "inspect",
            "--input",
            c01.to_str().unwrap(),
            "--block-size",
            "32",
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(r02.exit_code, Some(0));
    let entries02 = r02.stdout_json().req("entries").as_arr().to_vec();
    let frags02: Vec<_> = entries02
        .iter()
        .filter(|e| e.req("entry_kind").as_str() == "fragment")
        .collect();
    assert_eq!(frags02.len(), 7);
    assert!(!frags02[0].req("crc_ok").as_bool());
    assert_eq!(frags02[0].req("stored_masked_crc").as_str(), "0x64da3c02");
    assert_eq!(frags02[0].req("computed_masked_crc").as_str(), "0x66d3a0d5");
    assert!(frags02[1..].iter().all(|f| f.req("crc_ok").as_bool()));

    // WAL-C06 (length_exceeds_block), WAL-C08 (unknown_type), resync to block 1
    let c06 = tmp.write_file("c06.wal", &find_hex("WAL-C06"));
    let r06 = run_cli(
        &[
            "inspect",
            "--input",
            c06.to_str().unwrap(),
            "--block-size",
            "32",
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(r06.exit_code, Some(0));
    let e06 = r06.stdout_json().req("entries").as_arr().to_vec();
    assert_eq!(e06[0].req("entry_kind").as_str(), "anomaly");
    assert_eq!(e06[0].req("kind").as_str(), "length_exceeds_block");

    let mut c08_plus_blk1 = find_hex("WAL-C08");
    c08_plus_blk1.resize(32, 0u8);
    // Append a valid Block 1 fragment from WAL-V02[32..64]
    let v02_bytes = find_hex("WAL-V02");
    c08_plus_blk1.extend_from_slice(&v02_bytes[32..64]);
    let c08_resync = tmp.write_file("c08_resync.wal", &c08_plus_blk1);
    let r08 = run_cli(
        &[
            "inspect",
            "--input",
            c08_resync.to_str().unwrap(),
            "--block-size",
            "32",
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(r08.exit_code, Some(0));
    let e08 = r08.stdout_json().req("entries").as_arr().to_vec();
    assert_eq!(e08[0].req("entry_kind").as_str(), "anomaly");
    assert_eq!(e08[0].req("kind").as_str(), "unknown_type");
    assert_eq!(e08[1].req("entry_kind").as_str(), "fragment");
    assert_eq!(e08[1].req("block").as_usize(), 1);
    assert_eq!(e08[1].req("offset").as_usize(), 32);

    // Invalid --block-size 48 -> exit 2 (E_CLI_INVALID_ARG)
    let r_bad_bs = run_cli(
        &[
            "inspect",
            "--input",
            v02.to_str().unwrap(),
            "--block-size",
            "48",
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(r_bad_bs.exit_code, Some(2));
    assert!(r_bad_bs.stderr_str().contains("E_CLI_INVALID_ARG"));

    // > 64 MiB (67,108,865 B) -> exit 2 (E_IO_SEGMENT_TOO_LARGE)
    let big_path = tmp.path().join("too_big.wal");
    {
        let f = fs::File::create(&big_path).unwrap();
        f.set_len(67_108_865).unwrap();
    }
    let r_big = run_cli(
        &[
            "inspect",
            "--input",
            big_path.to_str().unwrap(),
            "--block-size",
            "32768",
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(r_big.exit_code, Some(2));
    assert!(r_big.stderr_str().contains("E_IO_SEGMENT_TOO_LARGE"));
}

#[test]
fn non_canonical_fragmentation_chain_recovers_clean() {
    // Non-canonical chain with 0-length MIDDLE fragments and completed <7 zero trailers
    let fx = load_fixtures();
    let schemas = schema_map(&fx);
    let kv = parse_and_validate_schema(schemas.get("SCH-V01").unwrap()).unwrap();
    let rec = RecordInput {
        record_name: "Commit".to_string(),
        fields: vec![
            ("tx_id".to_string(), FieldValue::U64(42)),
            ("durable".to_string(), FieldValue::Bool(true)),
        ],
    };
    let payload = encode_logical_record(&kv, &rec).unwrap(); // 13 B

    // Build a non-canonical 244-byte chain (block_size=32):
    // 7 blocks of four 7-byte 0-len fragments + 4-byte 0x00 trailer = 7 * 32 = 224 B,
    // followed by LAST(13 B) at 224..244.
    let mut wal = Vec::new();
    let push_frag = |buf: &mut Vec<u8>, ftype: u8, data: &[u8]| {
        let mut crc_in = Vec::with_capacity(1 + data.len());
        crc_in.push(ftype);
        crc_in.extend_from_slice(data);
        let mc = test_mask_crc(test_crc32c_bitwise(&crc_in));
        buf.extend_from_slice(&mc.to_le_bytes());
        buf.extend_from_slice(&(data.len() as u16).to_le_bytes());
        buf.push(ftype);
        buf.extend_from_slice(data);
    };
    push_frag(&mut wal, 2, &[]); // FIRST len 0
    for _ in 0..3 {
        push_frag(&mut wal, 3, &[]); // MIDDLE len 0 (block 0 reaches 28)
    }
    wal.extend_from_slice(&[0u8; 4]); // 4-byte trailer -> 32
    for _blk in 1..7 {
        for _ in 0..4 {
            push_frag(&mut wal, 3, &[]); // 28 B
        }
        wal.extend_from_slice(&[0u8; 4]); // 4-byte trailer -> +32
    }
    push_frag(&mut wal, 4, &payload); // LAST (20 B) -> 244 B
    assert_eq!(wal.len(), 244);

    let rep = recover_segment(&kv, &wal, RecoveryMode::Strict).unwrap();
    assert_eq!(rep.classification, RecoveryClassification::Clean);
    assert_eq!(rep.records.len(), 1);
    assert_eq!(rep.records[0].start_offset, 0);
    assert_eq!(rep.records[0].end_offset, 244);
    assert_eq!(rep.records[0].fragment_count, 29);
    assert_eq!(rep.trailer_zero_bytes, 28);
    assert_eq!(rep.clean_prefix_bytes, 244);
}
