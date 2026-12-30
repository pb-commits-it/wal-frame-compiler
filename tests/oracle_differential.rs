mod common;

use std::collections::HashMap;

use common::{hex_to_bytes, load_fixtures, parse_hex_u32};
use wal_frame_compiler::codec::{encode_logical_record, FieldValue, RecordInput};
use wal_frame_compiler::crc32c::{crc32c, mask_crc, unmask_crc};
use wal_frame_compiler::framing::WalEncoder;
use wal_frame_compiler::recovery::{
    recover_segment, RecoveryClassification, RecoveryMode, MAX_DECODED_FIELDS_PER_SEGMENT,
    MAX_RECORDS_PER_SEGMENT,
};
use wal_frame_compiler::schema::{parse_and_validate_schema, FieldType, Schema};

// =========================================================================
// Structurally Independent Bit-by-Bit Reference Oracle (Zero Shared src/)
// =========================================================================

fn oracle_crc32c(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0x82F6_3B78;
            } else {
                crc >>= 1;
            }
        }
    }
    crc ^ 0xFFFF_FFFF
}

fn oracle_mask_crc(c: u32) -> u32 {
    c.rotate_right(15).wrapping_add(0xA282_EAD8)
}

fn oracle_unmask_crc(m: u32) -> u32 {
    m.wrapping_sub(0xA282_EAD8).rotate_left(15)
}

fn oracle_encode_segment(block_size: usize, logical_records: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut block_index: usize = 0;
    let mut pos_in_block: usize = 0;

    for payload in logical_records {
        // Lazy end-of-stream padding: emit <7 zero trailer ONLY before a subsequent fragment
        let leftover = block_size - pos_in_block;
        if leftover < 7 {
            out.extend(std::iter::repeat(0u8).take(leftover));
            block_index += 1;
            pos_in_block = 0;
        }

        let mut cursor: usize = 0;
        let mut first = true;
        loop {
            let rem = block_size - pos_in_block;
            let avail = rem - 7;
            let remaining = payload.len() - cursor;
            let take = remaining.min(avail);
            let last = cursor + take == payload.len();
            let rec_type: u8 = match (first, last) {
                (true, true) => 1,   // FULL
                (true, false) => 2,  // FIRST (including 0-byte FIRST when leftover == 7)
                (false, false) => 3, // MIDDLE
                (false, true) => 4,  // LAST
            };
            let frag_slice = &payload[cursor..cursor + take];
            let mut crc_buf = Vec::with_capacity(1 + frag_slice.len());
            crc_buf.push(rec_type);
            crc_buf.extend_from_slice(frag_slice);
            let masked = oracle_mask_crc(oracle_crc32c(&crc_buf));

            out.extend_from_slice(&masked.to_le_bytes());
            out.extend_from_slice(&(take as u16).to_le_bytes());
            out.push(rec_type);
            out.extend_from_slice(frag_slice);

            pos_in_block += 7 + take;
            if pos_in_block == block_size {
                block_index += 1;
                pos_in_block = 0;
            }
            let _ = block_index;
            cursor += take;
            first = false;
            if last {
                break;
            }
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OracleStop {
    code: &'static str,
    offset: usize,
    block: usize,
    block_offset: usize,
    stored_masked_crc: Option<u32>,
    expected_masked_crc: Option<u32>,
    expected_raw_crc: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OracleDecodedRecord {
    index: usize,
    start_offset: usize,
    end_offset: usize,
    fragment_count: usize,
    raw_payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OracleResult {
    classification: &'static str,
    stop: Option<OracleStop>,
    clean_prefix_bytes: usize,
    dropped_tail_bytes: Option<usize>,
    fragments_read: usize,
    trailer_zero_bytes: usize,
    records: Vec<OracleDecodedRecord>,
}

fn oracle_decode_check(
    schema: &Schema,
    buf: &[u8],
    total_fields: usize,
) -> Result<usize, &'static str> {
    if buf.len() < 4 {
        return Err("E_CODEC_TRUNCATED");
    }
    let ver = u16::from_le_bytes([buf[0], buf[1]]);
    if ver != schema.version {
        return Err("E_CODEC_VERSION_MISMATCH");
    }
    let tag = buf[2];
    let Some(rdef) = schema.records.iter().find(|r| r.tag == tag) else {
        return Err("E_CODEC_UNKNOWN_TAG");
    };
    let flags = buf[3];
    if flags != 0 {
        return Err("E_CODEC_RESERVED_FLAGS");
    }
    if total_fields
        .checked_add(rdef.fields.len())
        .map_or(true, |n| n > MAX_DECODED_FIELDS_PER_SEGMENT)
    {
        return Err("E_IO_TOO_MANY_FIELDS");
    }
    let mut cur = 4usize;
    for f in &rdef.fields {
        match f.ty {
            FieldType::Bool => {
                let b = *buf.get(cur).ok_or("E_CODEC_TRUNCATED")?;
                if b > 1 {
                    return Err("E_CODEC_INVALID_BOOL");
                }
                cur += 1;
            }
            FieldType::U8 => {
                if cur + 1 > buf.len() {
                    return Err("E_CODEC_TRUNCATED");
                }
                cur += 1;
            }
            FieldType::U16 => {
                if cur + 2 > buf.len() {
                    return Err("E_CODEC_TRUNCATED");
                }
                cur += 2;
            }
            FieldType::U32 => {
                if cur + 4 > buf.len() {
                    return Err("E_CODEC_TRUNCATED");
                }
                cur += 4;
            }
            FieldType::U64 | FieldType::I64 => {
                if cur + 8 > buf.len() {
                    return Err("E_CODEC_TRUNCATED");
                }
                cur += 8;
            }
            FieldType::Bytes { max } => {
                let len_slice = buf.get(cur..cur + 4).ok_or("E_CODEC_TRUNCATED")?;
                let flen =
                    u32::from_le_bytes([len_slice[0], len_slice[1], len_slice[2], len_slice[3]])
                        as usize;
                cur += 4;
                if flen > max {
                    return Err("E_CODEC_FIELD_TOO_LARGE");
                }
                let end = cur.checked_add(flen).ok_or("E_CODEC_TRUNCATED")?;
                if end > buf.len() {
                    return Err("E_CODEC_TRUNCATED");
                }
                cur = end;
            }
            FieldType::Utf8 { max } => {
                let len_slice = buf.get(cur..cur + 4).ok_or("E_CODEC_TRUNCATED")?;
                let flen =
                    u32::from_le_bytes([len_slice[0], len_slice[1], len_slice[2], len_slice[3]])
                        as usize;
                cur += 4;
                if flen > max {
                    return Err("E_CODEC_FIELD_TOO_LARGE");
                }
                let end = cur.checked_add(flen).ok_or("E_CODEC_TRUNCATED")?;
                let s = buf.get(cur..end).ok_or("E_CODEC_TRUNCATED")?;
                if std::str::from_utf8(s).is_err() {
                    return Err("E_CODEC_INVALID_UTF8");
                }
                cur = end;
            }
        }
    }
    if cur < buf.len() {
        return Err("E_CODEC_TRAILING_BYTES");
    }
    Ok(rdef.fields.len())
}

fn oracle_recover(
    schema: &Schema,
    wal: &[u8],
    mode: RecoveryMode,
) -> Result<OracleResult, (&'static str, usize)> {
    let file_len = wal.len();
    let bs = schema.block_size;
    if file_len > schema.max_segment_bytes {
        return Err(("E_IO_SEGMENT_TOO_LARGE", 0));
    }

    let mut offset: usize = 0;
    let mut last_clean_offset: usize = 0;
    let mut in_flight = false;
    let mut record_start_offset: usize = 0;
    let mut rec_frags: usize = 0;
    let mut fragments_read: usize = 0;
    let mut trailer_zero_bytes: usize = 0;
    let mut total_fields: usize = 0;
    let mut reassembly: Vec<u8> = Vec::new();
    let mut records: Vec<OracleDecodedRecord> = Vec::new();
    let mut iters: usize = 0;

    let make_stop = |code: &'static str, off: usize| OracleStop {
        code,
        offset: off,
        block: off / bs,
        block_offset: off % bs,
        stored_masked_crc: None,
        expected_masked_crc: None,
        expected_raw_crc: None,
    };

    while offset < file_len {
        iters += 1;
        let pos = offset % bs;
        let rem = bs - pos;
        let avail = file_len - offset;

        // Step 1
        if rem < 7 {
            let check = rem.min(avail);
            if let Some(idx) = wal[offset..offset + check].iter().position(|&b| b != 0) {
                let is_int = offset + rem < file_len;
                return Ok(OracleResult {
                    classification: if is_int {
                        "corrupt_interior"
                    } else {
                        "corrupt_tail"
                    },
                    stop: Some(make_stop("E_FRAME_NONZERO_TRAILER", offset + idx)),
                    clean_prefix_bytes: last_clean_offset,
                    dropped_tail_bytes: None,
                    fragments_read,
                    trailer_zero_bytes,
                    records,
                });
            }
            if avail < rem {
                return Ok(OracleResult {
                    classification: "torn_tail",
                    stop: Some(make_stop("TORN_PARTIAL_TRAILER_EOF", offset)),
                    clean_prefix_bytes: last_clean_offset,
                    dropped_tail_bytes: Some(file_len - last_clean_offset),
                    fragments_read,
                    trailer_zero_bytes,
                    records,
                });
            }
            trailer_zero_bytes += rem;
            offset += rem;
            if !in_flight {
                last_clean_offset = offset;
            }
            continue;
        }

        // Step 2
        if avail < 7 {
            return Ok(OracleResult {
                classification: "torn_tail",
                stop: Some(make_stop("TORN_HEADER_EOF", offset)),
                clean_prefix_bytes: last_clean_offset,
                dropped_tail_bytes: Some(file_len - last_clean_offset),
                fragments_read,
                trailer_zero_bytes,
                records,
            });
        }

        // Step 3
        let stored_crc = u32::from_le_bytes([
            wal[offset],
            wal[offset + 1],
            wal[offset + 2],
            wal[offset + 3],
        ]);
        let length = usize::from(u16::from_le_bytes([wal[offset + 4], wal[offset + 5]]));
        let rec_type = wal[offset + 6];

        // Step 4
        if rec_type == 0 {
            if stored_crc == 0 && length == 0 && wal[offset..].iter().all(|&b| b == 0) {
                let (code, off) = if in_flight {
                    ("TORN_FRAGMENT_CHAIN_EOF", record_start_offset)
                } else {
                    ("TORN_ZERO_TAIL_EOF", offset)
                };
                return Ok(OracleResult {
                    classification: "torn_tail",
                    stop: Some(make_stop(code, off)),
                    clean_prefix_bytes: last_clean_offset,
                    dropped_tail_bytes: Some(file_len - last_clean_offset),
                    fragments_read,
                    trailer_zero_bytes,
                    records,
                });
            }
            let is_int = (offset + rem < file_len) || wal[offset + 7..].iter().any(|&b| b != 0);
            return Ok(OracleResult {
                classification: if is_int {
                    "corrupt_interior"
                } else {
                    "corrupt_tail"
                },
                stop: Some(make_stop("E_FRAME_ZERO_TYPE", offset)),
                clean_prefix_bytes: last_clean_offset,
                dropped_tail_bytes: None,
                fragments_read,
                trailer_zero_bytes,
                records,
            });
        }

        // Step 5
        if rec_type > 4 {
            let is_int = offset + rem < file_len;
            return Ok(OracleResult {
                classification: if is_int {
                    "corrupt_interior"
                } else {
                    "corrupt_tail"
                },
                stop: Some(make_stop("E_FRAME_UNKNOWN_TYPE", offset)),
                clean_prefix_bytes: last_clean_offset,
                dropped_tail_bytes: None,
                fragments_read,
                trailer_zero_bytes,
                records,
            });
        }

        // Step 6
        if length > rem - 7 {
            let is_int = offset + rem < file_len;
            return Ok(OracleResult {
                classification: if is_int {
                    "corrupt_interior"
                } else {
                    "corrupt_tail"
                },
                stop: Some(make_stop("E_FRAME_LENGTH_EXCEEDS_BLOCK", offset)),
                clean_prefix_bytes: last_clean_offset,
                dropped_tail_bytes: None,
                fragments_read,
                trailer_zero_bytes,
                records,
            });
        }

        // Step 7
        let next_off = offset + 7 + length;
        let fsm_ok = (!in_flight && (rec_type == 1 || rec_type == 2))
            || (in_flight && (rec_type == 3 || rec_type == 4));
        if next_off > file_len {
            if !fsm_ok {
                return Ok(OracleResult {
                    classification: "corrupt_tail",
                    stop: Some(make_stop("E_FRAME_BAD_SEQUENCE", offset)),
                    clean_prefix_bytes: last_clean_offset,
                    dropped_tail_bytes: None,
                    fragments_read,
                    trailer_zero_bytes,
                    records,
                });
            }
            return Ok(OracleResult {
                classification: "torn_tail",
                stop: Some(make_stop("TORN_PAYLOAD_EOF", offset)),
                clean_prefix_bytes: last_clean_offset,
                dropped_tail_bytes: Some(file_len - last_clean_offset),
                fragments_read,
                trailer_zero_bytes,
                records,
            });
        }

        // Step 8
        let payload = &wal[offset + 7..next_off];
        let mut crc_in = Vec::with_capacity(1 + payload.len());
        crc_in.push(rec_type);
        crc_in.extend_from_slice(payload);
        let raw_crc = oracle_crc32c(&crc_in);
        let exp_masked = oracle_mask_crc(raw_crc);
        if exp_masked != stored_crc {
            let is_int = next_off < file_len && wal[next_off..].iter().any(|&b| b != 0);
            let mut st = make_stop(
                if !is_int && mode == RecoveryMode::TolerateCorruptTail {
                    "TORN_TAIL_CRC_MISMATCH"
                } else {
                    "E_FRAME_CRC_MISMATCH"
                },
                offset,
            );
            st.stored_masked_crc = Some(stored_crc);
            st.expected_masked_crc = Some(exp_masked);
            st.expected_raw_crc = Some(raw_crc);
            let (cls, dropped) = if is_int {
                ("corrupt_interior", None)
            } else if mode == RecoveryMode::TolerateCorruptTail {
                ("torn_tail", Some(file_len - last_clean_offset))
            } else {
                ("corrupt_tail", None)
            };
            return Ok(OracleResult {
                classification: cls,
                stop: Some(st),
                clean_prefix_bytes: last_clean_offset,
                dropped_tail_bytes: dropped,
                fragments_read,
                trailer_zero_bytes,
                records,
            });
        }

        // Step 9
        if !fsm_ok {
            let is_int = next_off < file_len && wal[next_off..].iter().any(|&b| b != 0);
            return Ok(OracleResult {
                classification: if is_int {
                    "corrupt_interior"
                } else {
                    "corrupt_tail"
                },
                stop: Some(make_stop("E_FRAME_BAD_SEQUENCE", offset)),
                clean_prefix_bytes: last_clean_offset,
                dropped_tail_bytes: None,
                fragments_read,
                trailer_zero_bytes,
                records,
            });
        }

        // Step 10
        if reassembly.len() + length > schema.max_record_bytes {
            let is_int = next_off < file_len && wal[next_off..].iter().any(|&b| b != 0);
            return Ok(OracleResult {
                classification: if is_int {
                    "corrupt_interior"
                } else {
                    "corrupt_tail"
                },
                stop: Some(make_stop("E_FRAME_RECORD_TOO_LARGE", offset)),
                clean_prefix_bytes: last_clean_offset,
                dropped_tail_bytes: None,
                fragments_read,
                trailer_zero_bytes,
                records,
            });
        }

        // Step 11
        if (rec_type == 1 || rec_type == 4) && records.len() >= MAX_RECORDS_PER_SEGMENT {
            let rej_off = if rec_type == 1 {
                offset
            } else {
                record_start_offset
            };
            return Err(("E_IO_TOO_MANY_RECORDS", rej_off));
        }
        if rec_type == 1 || rec_type == 2 {
            record_start_offset = offset;
            rec_frags = 0;
            reassembly.clear();
        }
        reassembly.extend_from_slice(payload);
        rec_frags += 1;
        fragments_read += 1;
        offset = next_off;

        if rec_type == 2 || rec_type == 3 {
            in_flight = true;
            continue;
        }

        // Step 12
        match oracle_decode_check(schema, &reassembly, total_fields) {
            Err("E_IO_TOO_MANY_FIELDS") => {
                return Err(("E_IO_TOO_MANY_FIELDS", record_start_offset));
            }
            Err(code) => {
                let is_int = offset < file_len && wal[offset..].iter().any(|&b| b != 0);
                return Ok(OracleResult {
                    classification: if is_int {
                        "corrupt_interior"
                    } else {
                        "corrupt_tail"
                    },
                    stop: Some(make_stop(code, record_start_offset)),
                    clean_prefix_bytes: last_clean_offset,
                    dropped_tail_bytes: None,
                    fragments_read,
                    trailer_zero_bytes,
                    records,
                });
            }
            Ok(fcount) => {
                total_fields += fcount;
                records.push(OracleDecodedRecord {
                    index: records.len(),
                    start_offset: record_start_offset,
                    end_offset: offset,
                    fragment_count: rec_frags,
                    raw_payload: reassembly.clone(),
                });
                reassembly.clear();
                in_flight = false;
                last_clean_offset = offset;
            }
        }
    }

    // Linear iteration bound check
    let max_iters = file_len.div_ceil(7) + file_len.div_ceil(bs);
    assert!(
        iters <= max_iters,
        "linear iteration bound violated: iters={iters} > bound={max_iters}"
    );

    // Step 13
    if in_flight {
        Ok(OracleResult {
            classification: "torn_tail",
            stop: Some(make_stop("TORN_FRAGMENT_CHAIN_EOF", record_start_offset)),
            clean_prefix_bytes: last_clean_offset,
            dropped_tail_bytes: Some(file_len - last_clean_offset),
            fragments_read,
            trailer_zero_bytes,
            records,
        })
    } else {
        Ok(OracleResult {
            classification: "clean",
            stop: None,
            clean_prefix_bytes: file_len,
            dropped_tail_bytes: Some(0),
            fragments_read,
            trailer_zero_bytes,
            records,
        })
    }
}

fn assert_prod_matches_oracle(schema: &Schema, wal: &[u8], mode: RecoveryMode, ctx: &str) {
    let prod = recover_segment(schema, wal, mode).expect("prod recover ok");
    let ora = oracle_recover(schema, wal, mode).expect("oracle recover ok");

    assert_eq!(
        prod.classification.as_str(),
        ora.classification,
        "{ctx}: classification"
    );
    assert_eq!(
        prod.clean_prefix_bytes, ora.clean_prefix_bytes,
        "{ctx}: clean_prefix_bytes"
    );
    assert_eq!(
        prod.dropped_tail_bytes, ora.dropped_tail_bytes,
        "{ctx}: dropped_tail_bytes"
    );
    assert_eq!(
        prod.fragments_read, ora.fragments_read,
        "{ctx}: fragments_read"
    );
    assert_eq!(
        prod.trailer_zero_bytes, ora.trailer_zero_bytes,
        "{ctx}: trailer_zero_bytes"
    );
    assert_eq!(prod.records.len(), ora.records.len(), "{ctx}: records len");
    for (pr, or) in prod.records.iter().zip(ora.records.iter()) {
        assert_eq!(pr.index, or.index, "{ctx}: rec index");
        assert_eq!(pr.start_offset, or.start_offset, "{ctx}: rec start_offset");
        assert_eq!(pr.end_offset, or.end_offset, "{ctx}: rec end_offset");
        assert_eq!(
            pr.fragment_count, or.fragment_count,
            "{ctx}: rec frag_count"
        );
        let re_enc = encode_logical_record(
            schema,
            &RecordInput {
                record_name: pr.record_name.clone(),
                fields: pr.fields.clone(),
            },
        )
        .expect("re-encode decoded record");
        assert_eq!(re_enc, or.raw_payload, "{ctx}: canonical payload bijection");
    }

    match (&prod.stop_reason, &ora.stop) {
        (None, None) => {}
        (Some(ps), Some(os)) => {
            assert_eq!(ps.code.as_str(), os.code, "{ctx}: stop code");
            assert_eq!(ps.offset, os.offset, "{ctx}: stop offset");
            assert_eq!(ps.block, os.block, "{ctx}: stop block");
            assert_eq!(ps.block_offset, os.block_offset, "{ctx}: stop block_offset");
            assert_eq!(
                ps.stored_masked_crc, os.stored_masked_crc,
                "{ctx}: stored crc"
            );
            assert_eq!(
                ps.expected_masked_crc, os.expected_masked_crc,
                "{ctx}: expected crc"
            );
            assert_eq!(ps.expected_raw_crc, os.expected_raw_crc, "{ctx}: raw crc");
        }
        (p, o) => panic!("{ctx}: stop_reason mismatch prod={p:?} ora={o:?}"),
    }

    // Truncation-closure idempotence on Clean / TornTail
    if matches!(
        prod.classification,
        RecoveryClassification::Clean | RecoveryClassification::TornTail
    ) {
        let prefix = &wal[..prod.clean_prefix_bytes];
        let re = recover_segment(schema, prefix, RecoveryMode::Strict)
            .expect("truncation idempotence re-recover");
        assert_eq!(
            re.classification,
            RecoveryClassification::Clean,
            "{ctx}: truncation idempotence clean"
        );
        assert_eq!(
            re.clean_prefix_bytes, prod.clean_prefix_bytes,
            "{ctx}: truncation idempotence cpb"
        );
        assert_eq!(
            re.dropped_tail_bytes,
            Some(0),
            "{ctx}: truncation idempotence dropped=0"
        );
        assert_eq!(
            re.records, prod.records,
            "{ctx}: truncation idempotence identical records"
        );
    }
}

#[test]
fn campaign_1_rfc3720_and_all_56_fixtures_oracle_crosscheck() {
    let fx = load_fixtures();

    // Verify independent bit-by-bit oracle against all 8 CRC vectors (including RFC 3720 B.4 CRC-02..06)
    for v in fx.req("crc_vectors").as_arr() {
        let id = v.req("id").as_str();
        let data = hex_to_bytes(v.req("input_hex").as_str());
        let exp_raw = parse_hex_u32(v.req("expected_raw_crc32c").as_str());
        let exp_masked = parse_hex_u32(v.req("expected_masked_crc32c").as_str());
        let o_raw = oracle_crc32c(&data);
        let o_masked = oracle_mask_crc(o_raw);
        assert_eq!(o_raw, exp_raw, "oracle {id} raw");
        assert_eq!(o_masked, exp_masked, "oracle {id} masked");
        assert_eq!(oracle_unmask_crc(o_masked), o_raw, "oracle {id} unmask");
        assert_eq!(crc32c(&data), o_raw, "prod vs oracle {id} raw");
        assert_eq!(
            mask_crc(crc32c(&data)),
            o_masked,
            "prod vs oracle {id} masked"
        );
        assert_eq!(unmask_crc(o_masked), o_raw, "prod vs oracle {id} unmask");
    }

    // Build schema map
    let mut schemas: HashMap<String, Schema> = HashMap::new();
    for sv in fx.req("schema_vectors").as_arr() {
        if sv.req("kind").as_str() == "valid" {
            let s = parse_and_validate_schema(sv.req("schema_text").as_str()).unwrap();
            schemas.insert(sv.req("id").as_str().to_string(), s);
        }
    }

    // Cross-check all 35 WAL vectors
    for wv in fx.req("wal_vectors").as_arr() {
        let id = wv.req("id").as_str();
        let schema = if let Some(sr) = wv.get("schema_ref") {
            schemas.get(sr.as_str()).unwrap().clone()
        } else {
            parse_and_validate_schema(wv.req("schema_inline").as_str()).unwrap()
        };
        let wal = hex_to_bytes(wv.req("wal_hex").as_str());
        let mode = match wv.req("mode").as_str() {
            "strict" => RecoveryMode::Strict,
            "tolerate-corrupt-tail" => RecoveryMode::TolerateCorruptTail,
            m => panic!("unknown mode {m}"),
        };
        assert_prod_matches_oracle(&schema, &wal, mode, id);
    }
}

#[test]
fn campaign_2_exhaustive_239_prefix_truncation_sweep() {
    let fx = load_fixtures();
    let kv_text = fx
        .req("schema_vectors")
        .as_arr()
        .iter()
        .find(|s| s.req("id").as_str() == "SCH-V01")
        .unwrap()
        .req("schema_text")
        .as_str();
    let kv = parse_and_validate_schema(kv_text).unwrap();

    let mut total_prefixes = 0usize;
    for target in ["WAL-V02", "WAL-V03", "WAL-V04"] {
        let wal = hex_to_bytes(
            fx.req("wal_vectors")
                .as_arr()
                .iter()
                .find(|v| v.req("id").as_str() == target)
                .unwrap()
                .req("wal_hex")
                .as_str(),
        );
        for len in 0..=wal.len() {
            total_prefixes += 1;
            let prefix = &wal[..len];
            let ctx = format!("{target}[0..{len}]");
            assert_prod_matches_oracle(&kv, prefix, RecoveryMode::Strict, &format!("{ctx} strict"));
            assert_prod_matches_oracle(
                &kv,
                prefix,
                RecoveryMode::TolerateCorruptTail,
                &format!("{ctx} tolerate"),
            );
            // Tolerate mode modifies only CRC-32C verification; valid prefixes must agree across both modes
            let r_s = recover_segment(&kv, prefix, RecoveryMode::Strict).unwrap();
            let r_t = recover_segment(&kv, prefix, RecoveryMode::TolerateCorruptTail).unwrap();
            assert_eq!(r_s.classification, r_t.classification, "{ctx}: mode parity");
            assert_eq!(
                r_s.clean_prefix_bytes, r_t.clean_prefix_bytes,
                "{ctx}: cpb parity"
            );
            assert_eq!(r_s.stop_reason, r_t.stop_reason, "{ctx}: stop parity");
        }
    }
    assert_eq!(total_prefixes, 239);
}

#[test]
fn campaign_3_exhaustive_all_bit_single_bit_flip_sweep() {
    let fx = load_fixtures();
    let kv_text = fx
        .req("schema_vectors")
        .as_arr()
        .iter()
        .find(|s| s.req("id").as_str() == "SCH-V01")
        .unwrap()
        .req("schema_text")
        .as_str();
    let kv = parse_and_validate_schema(kv_text).unwrap();
    let base_wal = hex_to_bytes(
        fx.req("wal_vectors")
            .as_arr()
            .iter()
            .find(|v| v.req("id").as_str() == "WAL-V02")
            .unwrap()
            .req("wal_hex")
            .as_str(),
    );
    assert_eq!(base_wal.len(), 140);

    let mut strict_counts = (0usize, 0usize, 0usize, 0usize); // clean, torn, tail, interior
    let mut tol_counts = (0usize, 0usize, 0usize, 0usize);
    let mut strict_torn_flips: Vec<(usize, u8)> = Vec::new();

    for byte_idx in 0..base_wal.len() {
        for bit in 0u8..8 {
            let mut mutated = base_wal.clone();
            mutated[byte_idx] ^= 1u8 << bit;
            let ctx = format!("flip[{byte_idx}]:bit{bit}");

            assert_prod_matches_oracle(
                &kv,
                &mutated,
                RecoveryMode::Strict,
                &format!("{ctx} strict"),
            );
            assert_prod_matches_oracle(
                &kv,
                &mutated,
                RecoveryMode::TolerateCorruptTail,
                &format!("{ctx} tol"),
            );

            let rs = recover_segment(&kv, &mutated, RecoveryMode::Strict).unwrap();
            let rt = recover_segment(&kv, &mutated, RecoveryMode::TolerateCorruptTail).unwrap();

            // Zero silent corruption across all 2,240 runs
            assert_ne!(
                rs.classification,
                RecoveryClassification::Clean,
                "{ctx} strict clean"
            );
            assert_ne!(
                rt.classification,
                RecoveryClassification::Clean,
                "{ctx} tol clean"
            );

            // Zero TornTail for any flip in non-final blocks 0..128
            if byte_idx < 128 {
                assert_ne!(
                    rs.classification,
                    RecoveryClassification::TornTail,
                    "{ctx} non-final strict torn"
                );
                assert_ne!(
                    rt.classification,
                    RecoveryClassification::TornTail,
                    "{ctx} non-final tol torn"
                );
            }

            match rs.classification {
                RecoveryClassification::Clean => strict_counts.0 += 1,
                RecoveryClassification::TornTail => {
                    strict_counts.1 += 1;
                    strict_torn_flips.push((byte_idx, bit));
                    let sr = rs.stop_reason.as_ref().unwrap();
                    assert_eq!(sr.code.as_str(), "TORN_PAYLOAD_EOF");
                    assert_eq!(sr.offset, 128);
                    assert_eq!(rs.clean_prefix_bytes, 64);
                }
                RecoveryClassification::CorruptTail => strict_counts.2 += 1,
                RecoveryClassification::CorruptInterior => strict_counts.3 += 1,
            }
            match rt.classification {
                RecoveryClassification::Clean => tol_counts.0 += 1,
                RecoveryClassification::TornTail => tol_counts.1 += 1,
                RecoveryClassification::CorruptTail => tol_counts.2 += 1,
                RecoveryClassification::CorruptInterior => tol_counts.3 += 1,
            }
        }
    }

    // Exhaustive 140 * 8 = 1,120 single-bit flip classification totals for WAL-V02
    assert_eq!(strict_counts, (0, 3, 90, 1_027));
    assert_eq!(strict_torn_flips, vec![(132, 1), (132, 3), (132, 4)]);
    assert_eq!(tol_counts, (0, 75, 18, 1_027));
}

struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn range(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        (self.next_u64() as usize) % bound
    }
}

fn build_corpus_schema(kind: usize, block_size: usize) -> Schema {
    // Override block_size per sequence and size field/record caps so 3-block
    // spanning payloads are genuinely exercised at every block_size (32..=32768).
    let var_max = (2 * block_size + 64).max(256);
    let max_rec = (6 * block_size + 512).clamp(4096, 16_777_216);
    let text = match kind {
        0 => format!(
            "schema kv_wal;\nversion 1;\nblock_size {block_size};\nmax_record_bytes {max_rec};\nmax_segment_bytes 67108864;\nrecord Put @1 {{ key: utf8(max={var_max}); value: bytes(max={var_max}); }}\nrecord Delete @2 {{ key: utf8(max={var_max}); }}\nrecord Commit @3 {{ tx_id: u64; durable: bool; }}\n",
        ),
        1 => format!(
            "schema marker_only;\nversion 1;\nblock_size {block_size};\nmax_record_bytes 4096;\nmax_segment_bytes 67108864;\nrecord SyncMarker @7 {{}}\n"
        ),
        _ => format!(
            "schema all_types_wal;\nversion 1;\nblock_size {block_size};\nmax_record_bytes {max_rec};\nmax_segment_bytes 67108864;\nrecord AllTypes @1 {{ flag: bool; v_u8: u8; v_u16: u16; v_u32: u32; v_u64: u64; v_i64: i64; raw: bytes(max={var_max}); text: utf8(max={var_max}); }}\n",
        ),
    };
    parse_and_validate_schema(&text).expect("valid corpus schema")
}

fn gen_utf8_exact_bytes(rng: &mut SplitMix64, target_bytes: usize) -> String {
    // Valid 1..=4 byte UTF-8 codepoints summing to exact target_bytes
    const SAMPLES_1: &[char] = &['a', 'Z', '0', '-', '_'];
    const SAMPLES_2: &[char] = &['λ', 'é', 'Ω']; // 2 UTF-8 bytes
    const SAMPLES_3: &[char] = &['✓', '中', '€']; // 3 UTF-8 bytes
    const SAMPLES_4: &[char] = &['😀', '🦀']; // 4 UTF-8 bytes

    let mut s = String::with_capacity(target_bytes);
    let mut rem = target_bytes;
    while rem > 0 {
        let pick = rng.range(10);
        let ch = if rem >= 4 && pick == 0 {
            SAMPLES_4[rng.range(SAMPLES_4.len())]
        } else if rem >= 3 && pick == 1 {
            SAMPLES_3[rng.range(SAMPLES_3.len())]
        } else if rem >= 2 && pick == 2 {
            SAMPLES_2[rng.range(SAMPLES_2.len())]
        } else {
            SAMPLES_1[rng.range(SAMPLES_1.len())]
        };
        s.push(ch);
        rem -= ch.len_utf8();
    }
    assert_eq!(s.len(), target_bytes);
    s
}

#[test]
fn campaign_4_seeded_500_sequence_differential_corpus() {
    let mut rng = SplitMix64::new(0x5741_4C5F_4352_4333);
    let block_sizes = [32usize, 64, 512, 4096, 32_768];
    let mut total_sequences = 0usize;
    let mut three_block_by_bs = [0usize; 5];
    let mut leftover_hits = [false; 8]; // indices 1..=7

    for (bs_idx, &bs) in block_sizes.iter().enumerate() {
        for seq_idx in 0..100usize {
            total_sequences += 1;
            let schema_kind = (seq_idx + rng.range(3)) % 3;
            let schema = build_corpus_schema(schema_kind, bs);
            // Keep 32 KiB batches compact in debug while covering 0..=32 on smaller block sizes
            let batch_len = if seq_idx == 0 && schema_kind != 1 {
                1 + rng.range(4)
            } else if bs == 32_768 {
                rng.range(10)
            } else {
                rng.range(33)
            };

            let mut inputs: Vec<RecordInput> = Vec::with_capacity(batch_len);
            let mut logicals: Vec<Vec<u8>> = Vec::with_capacity(batch_len);
            let mut enc = WalEncoder::from_schema(&schema);

            for rec_i in 0..batch_len {
                let force_three_block =
                    (three_block_by_bs[bs_idx] < 3 && rec_i == 0 && schema_kind != 1)
                        || (bs <= 4096 && rng.range(16) == 0);
                let rdef = if force_three_block && schema_kind == 0 {
                    // Put (@1) or Delete (@2) both have varlen fields capable of spanning 3 blocks
                    &schema.records[rng.range(2)]
                } else {
                    &schema.records[rng.range(schema.records.len())]
                };
                let pos = enc.len() % bs;
                let leftover = bs - pos;
                if (1..=7).contains(&leftover) {
                    leftover_hits[leftover] = true;
                }

                // Choose target strategy for variable-length fields (clamped to field & record max)
                let target_boundary = !force_three_block && rng.range(10) < 3;
                let desired_leftover = 1 + rng.range(7); // 1..=7

                // Compute fixed overhead of this record (excluding largest varlen field)
                let mut fields = Vec::with_capacity(rdef.fields.len());
                let mut used_bytes = 4usize; // envelope
                for f in &rdef.fields {
                    used_bytes += match f.ty {
                        FieldType::Bool | FieldType::U8 => 1,
                        FieldType::U16 => 2,
                        FieldType::U32 => 4,
                        FieldType::U64 | FieldType::I64 => 8,
                        FieldType::Bytes { .. } | FieldType::Utf8 { .. } => 4,
                    };
                }

                for (fi, f) in rdef.fields.iter().enumerate() {
                    let is_last_var =
                        matches!(f.ty, FieldType::Bytes { .. } | FieldType::Utf8 { .. })
                            && !rdef.fields[fi + 1..].iter().any(|nf| {
                                matches!(nf.ty, FieldType::Bytes { .. } | FieldType::Utf8 { .. })
                            });
                    let boundary_roll = rng.range(4) == 0; // 25% boundary scalars
                    let val = match f.ty {
                        FieldType::Bool => FieldValue::Bool(rng.next_u64() & 1 == 1),
                        FieldType::U8 => {
                            let v = if boundary_roll {
                                [0u8, 1, u8::MAX][rng.range(3)]
                            } else {
                                rng.next_u64() as u8
                            };
                            FieldValue::U8(v)
                        }
                        FieldType::U16 => {
                            let v = if boundary_roll {
                                [0u16, 1, u16::MAX][rng.range(3)]
                            } else {
                                rng.next_u64() as u16
                            };
                            FieldValue::U16(v)
                        }
                        FieldType::U32 => {
                            let v = if boundary_roll {
                                [0u32, 1, u32::MAX][rng.range(3)]
                            } else {
                                rng.next_u64() as u32
                            };
                            FieldValue::U32(v)
                        }
                        FieldType::U64 => {
                            let v = if boundary_roll {
                                [0u64, 1, u64::MAX][rng.range(3)]
                            } else {
                                rng.next_u64()
                            };
                            FieldValue::U64(v)
                        }
                        FieldType::I64 => {
                            let v = if boundary_roll {
                                [i64::MIN, -1, 0, 1, i64::MAX][rng.range(5)]
                            } else {
                                rng.next_u64() as i64
                            };
                            FieldValue::I64(v)
                        }
                        FieldType::Bytes { max } | FieldType::Utf8 { max } => {
                            let rec_budget = schema.max_record_bytes.saturating_sub(used_bytes);
                            let cap = max.min(rec_budget);
                            let target = if force_three_block && is_last_var {
                                // Needs > 2 * (bs - 7) logical bytes to span 3 blocks
                                let want = 2 * (bs - 7) + 13;
                                want.min(cap)
                            } else if target_boundary && is_last_var {
                                // Compute payload length that lands at desired_leftover in current/next block
                                let cur_rem = if leftover < 7 { bs } else { leftover };
                                let want_total = if cur_rem >= 7 + desired_leftover {
                                    cur_rem - 7 - desired_leftover
                                } else {
                                    (cur_rem - 7) + (bs - 7 - desired_leftover)
                                };
                                want_total.saturating_sub(used_bytes).min(cap)
                            } else if rng.range(5) == 0 {
                                0
                            } else {
                                rng.range(cap.min(2 * bs).saturating_add(1))
                            };
                            let len = target.min(cap);
                            used_bytes += len;
                            match f.ty {
                                FieldType::Bytes { .. } => {
                                    let mut b = Vec::with_capacity(len);
                                    for _ in 0..len {
                                        b.push(rng.next_u64() as u8);
                                    }
                                    FieldValue::Bytes(b)
                                }
                                FieldType::Utf8 { .. } => {
                                    FieldValue::Utf8(gen_utf8_exact_bytes(&mut rng, len))
                                }
                                _ => unreachable!(),
                            }
                        }
                    };
                    fields.push((f.name.clone(), val));
                }

                let inp = RecordInput {
                    record_name: rdef.name.clone(),
                    fields,
                };
                let payload = encode_logical_record(&schema, &inp).expect("encode corpus record");
                enc.push_logical_record(&payload)
                    .expect("push corpus record");
                inputs.push(inp);
                logicals.push(payload);
            }

            // 1. Encoder byte-identity with independent oracle (including lazy EOF padding)
            let prod_wal = enc.finish();
            let ora_wal = oracle_encode_segment(bs, &logicals);
            assert_eq!(
                prod_wal, ora_wal,
                "seq ({bs}, {seq_idx}): encoder vs oracle byte mismatch"
            );

            // 2. Round-trip recover(encode(batch)) == batch
            let rep = recover_segment(&schema, &prod_wal, RecoveryMode::Strict).unwrap();
            assert_eq!(rep.classification, RecoveryClassification::Clean);
            assert_eq!(rep.records.len(), inputs.len());
            for (dec, inp) in rep.records.iter().zip(inputs.iter()) {
                assert_eq!(dec.record_name, inp.record_name);
                assert_eq!(dec.fields, inp.fields);
                if dec.fragment_count >= 3 {
                    three_block_by_bs[bs_idx] += 1;
                }
            }
            assert_prod_matches_oracle(
                &schema,
                &prod_wal,
                RecoveryMode::Strict,
                &format!("corpus({bs},{seq_idx}) clean"),
            );

            // 3. Random EOF truncations (checking oracle parity & truncation-closure idempotence)
            if !prod_wal.is_empty() {
                let cut = rng.range(prod_wal.len());
                assert_prod_matches_oracle(
                    &schema,
                    &prod_wal[..cut],
                    RecoveryMode::Strict,
                    &format!("corpus({bs},{seq_idx}) trunc@{cut}"),
                );
            }

            // 4. Random single-bit flip in a non-final block followed by non-zero bytes
            if prod_wal.len() > bs {
                let full_non_final_bytes = ((prod_wal.len() - 1) / bs) * bs;
                if full_non_final_bytes > 0
                    && prod_wal[full_non_final_bytes..].iter().any(|&b| b != 0)
                {
                    let idx = rng.range(full_non_final_bytes);
                    let bit = (rng.range(8)) as u8;
                    let mut flipped = prod_wal.clone();
                    flipped[idx] ^= 1u8 << bit;

                    let rs = recover_segment(&schema, &flipped, RecoveryMode::Strict).unwrap();
                    let rt = recover_segment(&schema, &flipped, RecoveryMode::TolerateCorruptTail)
                        .unwrap();
                    assert_eq!(
                        rs.classification,
                        RecoveryClassification::CorruptInterior,
                        "corpus({bs},{seq_idx}) non-final flip@{idx}:bit{bit} strict must be corrupt_interior"
                    );
                    assert_eq!(
                        rt.classification,
                        RecoveryClassification::CorruptInterior,
                        "corpus({bs},{seq_idx}) non-final flip@{idx}:bit{bit} tol must be corrupt_interior"
                    );
                    assert_prod_matches_oracle(
                        &schema,
                        &flipped,
                        RecoveryMode::Strict,
                        &format!("corpus({bs},{seq_idx}) flip@{idx}"),
                    );
                }
            }
        }
    }

    assert_eq!(total_sequences, 500);
    // Verify 3-block spanning payloads were genuinely exercised at every block_size
    for (idx, &bs) in block_sizes.iter().enumerate() {
        assert!(
            three_block_by_bs[idx] > 0,
            "no 3-block spanning records exercised at block_size={bs}"
        );
    }
    // Verify all leftover boundaries 1..=7 were hit across the corpus
    for (l, &hit) in leftover_hits.iter().enumerate().skip(1) {
        assert!(
            hit,
            "leftover boundary {l} was not exercised in 500-sequence corpus"
        );
    }
}
