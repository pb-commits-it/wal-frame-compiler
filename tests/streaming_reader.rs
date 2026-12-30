#![forbid(unsafe_code)]

mod common;

use std::collections::HashMap;
use std::io::{self, Cursor, Read};
use std::process::{Command, Stdio};

use common::{hex_to_bytes, load_fixtures, test_crc32c_bitwise, test_mask_crc, JsonVal};
use wal_frame_compiler::codec::{
    decode_logical_record, encode_logical_record, FieldValue, RecordInput,
};
use wal_frame_compiler::error::ErrorCode;
use wal_frame_compiler::framing::{inspect_segment, WalEncoder};
use wal_frame_compiler::recovery::{
    recover_segment, DecodedRecord, RecoveryClassification, RecoveryMode,
};
use wal_frame_compiler::schema::{parse_and_validate_schema, Schema};
use wal_frame_compiler::streaming::{
    decode_logical_borrowed, BorrowedFieldValue, BorrowedFrame, FrameStreamReader, StreamingLimits,
    WalRecordStream,
};

fn schema_map(fixtures: &JsonVal) -> HashMap<String, Schema> {
    let mut map = HashMap::new();
    for sv in fixtures.req("schema_vectors").as_arr() {
        if sv.req("kind").as_str() == "valid" {
            let id = sv.req("id").as_str().to_string();
            let text = sv.req("schema_text").as_str();
            let schema = parse_and_validate_schema(text).expect("valid fixture schema");
            map.insert(id, schema);
        }
    }
    map
}

fn fixture_wal(fixtures: &JsonVal, id: &str) -> Vec<u8> {
    let v = fixtures
        .req("wal_vectors")
        .as_arr()
        .iter()
        .find(|v| v.req("id").as_str() == id)
        .unwrap_or_else(|| panic!("missing WAL vector {id}"));
    hex_to_bytes(v.req("wal_hex").as_str())
}

/// Adversarial `Read` adapter returning at most 1 byte per call and injecting
/// synthetic `ErrorKind::Interrupted` errors between reads.
struct TrickleReader<'a> {
    data: &'a [u8],
    pos: usize,
    step: usize,
}

impl<'a> TrickleReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            step: 0,
        }
    }
}

impl Read for TrickleReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.step += 1;
        if self.step % 3 == 1 {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "synthetic EINTR",
            ));
        }
        if self.pos >= self.data.len() || buf.is_empty() {
            return Ok(0);
        }
        buf[0] = self.data[self.pos];
        self.pos += 1;
        Ok(1)
    }
}

fn assert_stream_matches_recover(
    schema: &Schema,
    wal: &[u8],
    mode: RecoveryMode,
    trickle: bool,
    ctx: &str,
) {
    let report = recover_segment(schema, wal, mode).expect("recover_segment");
    let limits = StreamingLimits::for_schema(schema);

    // 1. Test borrowed streaming path
    let mut borrowed_records: Vec<DecodedRecord> = Vec::new();
    let (terminal_err, summary, poisoned_after, extra_after) = if trickle {
        let mut stream =
            WalRecordStream::new(TrickleReader::new(wal), schema, mode, limits).expect("stream");
        let mut err_opt = None;
        loop {
            match stream.next_borrowed_record() {
                Ok(Some(rec)) => borrowed_records.push(rec.into_owned()),
                Ok(None) => break,
                Err(e) => {
                    err_opt = Some(e);
                    break;
                }
            }
        }
        let extra_some = stream
            .next_borrowed_record()
            .expect("subsequent call after terminal must return Ok(None)")
            .is_some();
        (
            err_opt,
            stream.summary().cloned(),
            stream.is_poisoned(),
            extra_some,
        )
    } else {
        let mut stream = WalRecordStream::new(Cursor::new(wal), schema, mode, limits)
            .expect("stream contiguous");
        let mut err_opt = None;
        loop {
            match stream.next_borrowed_record() {
                Ok(Some(rec)) => borrowed_records.push(rec.into_owned()),
                Ok(None) => break,
                Err(e) => {
                    err_opt = Some(e);
                    break;
                }
            }
        }
        let extra_some = stream
            .next_borrowed_record()
            .expect("subsequent call after terminal must return Ok(None)")
            .is_some();
        (
            err_opt,
            stream.summary().cloned(),
            stream.is_poisoned(),
            extra_some,
        )
    };

    assert!(
        !extra_after,
        "{ctx}: post-terminal next_borrowed_record must yield None"
    );
    assert_eq!(borrowed_records, report.records, "{ctx}: records mismatch");

    let summary = summary.expect("StreamSummary must be populated at termination");
    assert_eq!(summary.classification, report.classification, "{ctx}");
    assert_eq!(summary.mode, report.mode, "{ctx}");
    assert_eq!(summary.file_bytes, report.file_bytes, "{ctx}");
    assert_eq!(summary.block_size, report.block_size, "{ctx}");
    assert_eq!(
        summary.clean_prefix_bytes, report.clean_prefix_bytes,
        "{ctx}"
    );
    assert_eq!(
        summary.dropped_tail_bytes, report.dropped_tail_bytes,
        "{ctx}"
    );
    assert_eq!(summary.fragments_read, report.fragments_read, "{ctx}");
    assert_eq!(
        summary.trailer_zero_bytes, report.trailer_zero_bytes,
        "{ctx}"
    );
    assert_eq!(summary.records_recovered, report.records.len(), "{ctx}");
    assert_eq!(summary.stop_reason, report.stop_reason, "{ctx}");

    match report.classification {
        RecoveryClassification::Clean | RecoveryClassification::TornTail => {
            assert!(
                terminal_err.is_none(),
                "{ctx}: Clean/TornTail must not return Err, got {terminal_err:?}"
            );
            assert!(
                !poisoned_after,
                "{ctx}: Clean/TornTail must not poison stream"
            );
        }
        RecoveryClassification::CorruptTail | RecoveryClassification::CorruptInterior => {
            let err =
                terminal_err.unwrap_or_else(|| panic!("{ctx}: Corrupt* must surface terminal Err"));
            assert!(poisoned_after, "{ctx}: Corrupt* must poison stream");
            assert_eq!(err.classification, Some(report.classification), "{ctx}");
            let expected_sr = report.stop_reason.as_ref().expect("stop_reason");
            assert_eq!(err.code, expected_sr.code, "{ctx}");
            assert_eq!(err.stop_reason.as_deref(), Some(expected_sr), "{ctx}");
            assert_eq!(err.records_recovered, Some(report.records.len()), "{ctx}");
            assert_eq!(
                err.clean_prefix_bytes,
                Some(report.clean_prefix_bytes),
                "{ctx}"
            );
        }
    }

    // 2. Test OwnedWalRecordIter parity on contiguous reader
    if !trickle {
        let mut iter = WalRecordStream::new(Cursor::new(wal), schema, mode, limits)
            .expect("owned iter stream")
            .into_owned_iter();
        let mut iter_recs = Vec::new();
        let mut iter_err = None;
        for item in &mut iter {
            match item {
                Ok(rec) => iter_recs.push(rec),
                Err(e) => {
                    assert!(iter_err.is_none(), "{ctx}: must yield at most one Err");
                    iter_err = Some(e);
                }
            }
        }
        assert!(iter.next().is_none(), "{ctx}: iter must remain exhausted");
        assert_eq!(iter_recs, report.records, "{ctx}: owned iter records");
        assert_eq!(iter.summary(), Some(&summary), "{ctx}: owned iter summary");
        assert_eq!(
            iter.is_poisoned(),
            poisoned_after,
            "{ctx}: owned iter poison"
        );
        assert_eq!(
            iter_err.is_some(),
            matches!(
                report.classification,
                RecoveryClassification::CorruptTail | RecoveryClassification::CorruptInterior
            ),
            "{ctx}: owned iter err presence"
        );
    }
}

fn vector_schema(v: &JsonVal, schemas: &HashMap<String, Schema>) -> Schema {
    if let Some(inline) = v.get("schema_inline") {
        parse_and_validate_schema(inline.as_str()).expect("valid inline schema")
    } else {
        let id = v.req("schema_ref").as_str();
        schemas
            .get(id)
            .unwrap_or_else(|| panic!("missing schema {id}"))
            .clone()
    }
}

#[test]
fn streaming_35_golden_vectors_parity_and_fail_closed_corruption() {
    let fixtures = load_fixtures();
    let schemas = schema_map(&fixtures);
    let vectors = fixtures.req("wal_vectors").as_arr();
    assert_eq!(vectors.len(), 35);

    for v in vectors {
        let id = v.req("id").as_str();
        let schema = vector_schema(v, &schemas);
        let wal = hex_to_bytes(v.req("wal_hex").as_str());

        for mode in [RecoveryMode::Strict, RecoveryMode::TolerateCorruptTail] {
            let ctx = format!("{id} ({})", mode.as_str());
            assert_stream_matches_recover(&schema, &wal, mode, false, &ctx);
            assert_stream_matches_recover(&schema, &wal, mode, true, &format!("{ctx} trickle"));
        }
    }
}

#[test]
fn empty_middle_chain_1201_fragments_matches_recover_segment() {
    let fixtures = load_fixtures();
    let schemas = schema_map(&fixtures);
    let schema = schemas.get("SCH-V01").expect("SCH-V01");
    assert_eq!(schema.block_size, 32);
    assert_eq!(schema.max_record_bytes, 4096);

    // Encode a valid 9-byte logical record: Delete { key: "a" } (4 B env + 4 B len + 1 B "a")
    let logical = encode_logical_record(
        schema,
        &RecordInput {
            record_name: "Delete".to_string(),
            fields: vec![("key".to_string(), FieldValue::Utf8("a".to_string()))],
        },
    )
    .expect("encode Delete");
    assert_eq!(logical.len(), 9);

    let mut wal = Vec::new();
    let push_frag = |wal: &mut Vec<u8>, frag_type: u8, payload: &[u8]| {
        let pos = wal.len() % schema.block_size;
        let rem = schema.block_size - pos;
        if rem < 7 {
            wal.resize(wal.len() + rem, 0u8);
        }
        let mut crc_in = Vec::with_capacity(1 + payload.len());
        crc_in.push(frag_type);
        crc_in.extend_from_slice(payload);
        let masked = test_mask_crc(test_crc32c_bitwise(&crc_in));
        wal.extend_from_slice(&masked.to_le_bytes());
        wal.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        wal.push(frag_type);
        wal.extend_from_slice(payload);
    };

    // 1 empty FIRST + 1,199 empty MIDDLE + 9-byte LAST = 1,201 fragments
    push_frag(&mut wal, 2, &[]);
    for _ in 0..1_199 {
        push_frag(&mut wal, 3, &[]);
    }
    push_frag(&mut wal, 4, &logical);

    let report = recover_segment(schema, &wal, RecoveryMode::Strict).expect("recover 1201 frags");
    assert_eq!(report.classification, RecoveryClassification::Clean);
    assert_eq!(report.records.len(), 1);
    assert_eq!(report.records[0].fragment_count, 1_201);

    assert_stream_matches_recover(
        schema,
        &wal,
        RecoveryMode::Strict,
        false,
        "1201-frag empty-MIDDLE chain",
    );
}

#[test]
fn frame_stream_reader_matches_inspect_segment_stream_all_vectors() {
    let fixtures = load_fixtures();
    let schemas = schema_map(&fixtures);
    let vectors = fixtures.req("wal_vectors").as_arr();

    for v in vectors {
        let id = v.req("id").as_str();
        let schema = vector_schema(v, &schemas);
        let wal = hex_to_bytes(v.req("wal_hex").as_str());

        let expected = inspect_segment(&wal, schema.block_size).expect("inspect_segment");

        for trickle in [false, true] {
            let mut got = Vec::new();
            if trickle {
                let mut reader = FrameStreamReader::new(
                    TrickleReader::new(&wal),
                    schema.block_size,
                    schema.max_segment_bytes,
                )
                .expect("frame stream trickle");
                assert_eq!(reader.buffer_capacity(), schema.block_size);
                while let Some(frame) = reader.next_frame().expect("next_frame trickle") {
                    if let BorrowedFrame::Fragment {
                        offset,
                        length,
                        payload,
                        ..
                    } = frame
                    {
                        assert_eq!(payload, &wal[offset + 7..offset + 7 + length]);
                    }
                    got.push(frame.to_inspection());
                }
            } else {
                let mut reader = FrameStreamReader::new(
                    Cursor::new(&wal),
                    schema.block_size,
                    schema.max_segment_bytes,
                )
                .expect("frame stream");
                assert_eq!(reader.buffer_capacity(), schema.block_size);
                while let Some(frame) = reader.next_frame().expect("next_frame") {
                    if let BorrowedFrame::Fragment {
                        offset,
                        length,
                        payload,
                        ..
                    } = frame
                    {
                        assert_eq!(payload, &wal[offset + 7..offset + 7 + length]);
                    }
                    got.push(frame.to_inspection());
                }
            }
            assert_eq!(got, expected, "{id} (trickle={trickle})");
        }
    }
}

#[test]
fn zero_copy_borrowed_logical_matches_owned_and_borrows_input_slice() {
    let schema = parse_and_validate_schema(
        "schema all_types;\nversion 7;\nblock_size 128;\n\
         record All @1 {\n\
           f_bool: bool;\n\
           f_u8: u8;\n\
           f_u16: u16;\n\
           f_u32: u32;\n\
           f_u64: u64;\n\
           f_i64: i64;\n\
           f_bytes: bytes(max=64);\n\
           f_utf8: utf8(max=64);\n\
         }\n",
    )
    .expect("valid schema");

    let input = RecordInput {
        record_name: "All".to_string(),
        fields: vec![
            ("f_bool".to_string(), FieldValue::Bool(true)),
            ("f_u8".to_string(), FieldValue::U8(0xAB)),
            ("f_u16".to_string(), FieldValue::U16(0xBEEF)),
            ("f_u32".to_string(), FieldValue::U32(0xDEAD_BEEF)),
            ("f_u64".to_string(), FieldValue::U64(0x0123_4567_89AB_CDEF)),
            ("f_i64".to_string(), FieldValue::I64(-987_654_321_098)),
            (
                "f_bytes".to_string(),
                FieldValue::Bytes(vec![0x00, 0xFF, 0x10, 0x20, 0x30]),
            ),
            (
                "f_utf8".to_string(),
                FieldValue::Utf8("zero-copy-\u{03bb}-\u{1F600}".to_string()),
            ),
        ],
    };

    let wire = encode_logical_record(&schema, &input).expect("encode");
    let owned = decode_logical_record(&schema, &wire).expect("owned decode");
    let borrowed = decode_logical_borrowed(&schema, &wire).expect("borrowed decode");
    assert_eq!(borrowed.into_owned(), owned);

    // Verify zero-copy pointer provenance into `wire`
    let wire_start = wire.as_ptr() as usize;
    let wire_end = wire_start + wire.len();
    for (name, val) in &borrowed.fields {
        match (*name, val) {
            ("f_bytes", BorrowedFieldValue::Bytes(slice)) => {
                let p = slice.as_ptr() as usize;
                assert!(p >= wire_start && p + slice.len() <= wire_end);
            }
            ("f_utf8", BorrowedFieldValue::Utf8(s)) => {
                let p = s.as_ptr() as usize;
                assert!(p >= wire_start && p + s.len() <= wire_end);
            }
            _ => {}
        }
    }
}

#[test]
fn wal_record_stream_from_offset_resumes_mid_block_cleanly() {
    let fixtures = load_fixtures();
    let schemas = schema_map(&fixtures);
    let schema = schemas.get("SCH-V01").expect("SCH-V01");
    let limits = StreamingLimits::for_schema(schema);

    // WAL-V02: resume at record index 2 (mid-block offset 44 in block 1)
    let v02 = fixture_wal(&fixtures, "WAL-V02");
    let full_v02 = recover_segment(schema, &v02, RecoveryMode::Strict).expect("v02");
    let rec2 = &full_v02.records[2];
    assert_eq!(rec2.start_offset, 44);

    let s_v02 = WalRecordStream::from_offset(
        Cursor::new(&v02[44..]),
        schema,
        RecoveryMode::Strict,
        limits,
        44,
    )
    .expect("from_offset 44");
    let resumed_v02: Vec<DecodedRecord> = s_v02
        .into_owned_iter()
        .collect::<Result<Vec<_>, _>>()
        .expect("resumed v02");
    assert_eq!(resumed_v02.len(), full_v02.records.len() - 2);
    assert_eq!(resumed_v02[0].start_offset, rec2.start_offset);
    assert_eq!(resumed_v02[0].end_offset, rec2.end_offset);
    assert_eq!(resumed_v02[0].record_name, rec2.record_name);
    assert_eq!(resumed_v02[0].fields, rec2.fields);

    // Check summary via non-consuming next_borrowed_record path
    let mut s_v02_check = WalRecordStream::from_offset(
        TrickleReader::new(&v02[44..]),
        schema,
        RecoveryMode::Strict,
        limits,
        44,
    )
    .expect("from_offset 44 trickle");
    while s_v02_check.next_borrowed_record().expect("next").is_some() {}
    let sum_v02 = s_v02_check.summary().expect("summary");
    assert_eq!(sum_v02.classification, RecoveryClassification::Clean);
    assert_eq!(sum_v02.file_bytes, v02.len());
    assert_eq!(sum_v02.clean_prefix_bytes, v02.len());

    // WAL-V03: resume at offset 25 (exact leftover == 7, zero-length FIRST + LAST)
    let v03 = fixture_wal(&fixtures, "WAL-V03");
    let full_v03 = recover_segment(schema, &v03, RecoveryMode::Strict).expect("v03");
    assert_eq!(full_v03.records[1].start_offset, 25);

    let mut s_v03 = WalRecordStream::from_offset(
        Cursor::new(&v03[25..]),
        schema,
        RecoveryMode::Strict,
        limits,
        25,
    )
    .expect("from_offset 25");
    let mut got_v03 = Vec::new();
    while let Some(rec) = s_v03.next_borrowed_record().expect("v03 next") {
        got_v03.push(rec.into_owned());
    }
    assert_eq!(got_v03.len(), 1);
    assert_eq!(got_v03[0].start_offset, 25);
    assert_eq!(got_v03[0].end_offset, full_v03.records[1].end_offset);
    assert_eq!(got_v03[0].fragment_count, 2);
    assert_eq!(got_v03[0].fields, full_v03.records[1].fields);
    let sum_v03 = s_v03.summary().expect("v03 summary");
    assert_eq!(sum_v03.classification, RecoveryClassification::Clean);
    assert_eq!(sum_v03.file_bytes, v03.len());
    assert_eq!(sum_v03.clean_prefix_bytes, v03.len());
}

#[test]
fn streaming_rejects_segment_exceeding_max_segment_bytes_immediately() {
    let schema = parse_and_validate_schema(
        "schema small_cap;\nversion 1;\nblock_size 32;\nmax_record_bytes 64;\nmax_segment_bytes 64;\n\
         record Ping @1 { id: u64; }\n",
    )
    .expect("valid schema");

    // 65 zero bytes exceeds max_segment_bytes = 64
    let oversized = vec![0u8; 65];
    let limits = StreamingLimits::for_schema(&schema);
    let mut stream = WalRecordStream::new(
        Cursor::new(&oversized),
        &schema,
        RecoveryMode::Strict,
        limits,
    )
    .expect("new");
    let err = stream
        .next_borrowed_record()
        .expect_err("must reject 65-byte segment");
    assert_eq!(err.code, ErrorCode::EIoSegmentTooLarge);
    assert!(stream.is_poisoned());
    assert!(stream.next_borrowed_record().expect("post-error").is_none());

    // FrameStreamReader also rejects byte 65 immediately
    let mut frames = FrameStreamReader::new(Cursor::new(&oversized), 32, 64).expect("frames");
    let mut saw_err = None;
    loop {
        match frames.next_frame() {
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(e) => {
                saw_err = Some(e);
                break;
            }
        }
    }
    assert_eq!(
        saw_err.expect("must error").code,
        ErrorCode::EIoSegmentTooLarge
    );
}

// =========================================================================
// Non-Vacuous Bounded-Memory Proof under `ulimit -v 163840` (160 MiB VSZ)
// =========================================================================

const LAZY_MEM_BLOCKS: usize = 1_920; // 1,920 * 32 KiB = 60 MiB (62,914,560 B)
const LAZY_BLOCK_SIZE: usize = 32_768;

fn mem_bench_schema() -> Schema {
    parse_and_validate_schema(
        "schema stream_mem;\nversion 1;\nblock_size 32768;\n\
         max_record_bytes 65536;\nmax_segment_bytes 67108864;\n\
         record Entry @1 {\n\
           seq: u64;\n\
           payload: bytes(max=4096);\n\
         }\n",
    )
    .expect("valid mem schema")
}

/// Lazy generator synthesizing a valid 60 MiB WAL segment on the fly from one 32 KiB block
/// template (holding ~32 KiB of RAM total).
struct GeneratingWalReader {
    template_block: Vec<u8>,
    blocks_remaining: usize,
    pos_in_block: usize,
    records_per_block: usize,
}

impl GeneratingWalReader {
    fn new(schema: &Schema, total_blocks: usize) -> Self {
        let mut enc = WalEncoder::new(LAZY_BLOCK_SIZE, LAZY_BLOCK_SIZE).expect("block encoder");
        let rec = encode_logical_record(
            schema,
            &RecordInput {
                record_name: "Entry".to_string(),
                fields: vec![
                    ("seq".to_string(), FieldValue::U64(42)),
                    ("payload".to_string(), FieldValue::Bytes(vec![0x5Au8; 220])),
                ],
            },
        )
        .expect("encode Entry");
        let mut records_per_block = 0usize;
        while enc.len() + 7 + rec.len() <= LAZY_BLOCK_SIZE {
            enc.push_logical_record(&rec).expect("push record");
            records_per_block += 1;
        }
        // Pad the remainder of this 32 KiB block so each block is cleanly self-aligned.
        // Choose payload size so remainder is < 7 bytes (legal zero trailer!).
        let rem = LAZY_BLOCK_SIZE - enc.len();
        assert!(rem >= 23, "expected room for exact-fit filler record");
        let filler_payload_len = rem - 7 - 4 - 8 - 4;
        let filler = encode_logical_record(
            schema,
            &RecordInput {
                record_name: "Entry".to_string(),
                fields: vec![
                    ("seq".to_string(), FieldValue::U64(99)),
                    (
                        "payload".to_string(),
                        FieldValue::Bytes(vec![0xA5u8; filler_payload_len]),
                    ),
                ],
            },
        )
        .expect("encode filler");
        enc.push_logical_record(&filler).expect("push filler");
        records_per_block += 1;
        let template = enc.finish();
        assert_eq!(template.len(), LAZY_BLOCK_SIZE);

        Self {
            template_block: template,
            blocks_remaining: total_blocks,
            pos_in_block: 0,
            records_per_block,
        }
    }

    fn expected_total_records(&self) -> usize {
        self.records_per_block * self.blocks_remaining
    }
}

impl Read for GeneratingWalReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.blocks_remaining == 0 || buf.is_empty() {
            return Ok(0);
        }
        let avail = &self.template_block[self.pos_in_block..];
        let take = avail.len().min(buf.len());
        buf[..take].copy_from_slice(&avail[..take]);
        self.pos_in_block += take;
        if self.pos_in_block == self.template_block.len() {
            self.pos_in_block = 0;
            self.blocks_remaining -= 1;
        }
        Ok(take)
    }
}

#[test]
#[ignore]
fn bounded_memory_60mib_positive_child() {
    let schema = mem_bench_schema();
    let gen = GeneratingWalReader::new(&schema, LAZY_MEM_BLOCKS);
    let expected_records = gen.expected_total_records();
    let limits = StreamingLimits::for_schema(&schema);

    let mut stream =
        WalRecordStream::new(gen, &schema, RecoveryMode::Strict, limits).expect("stream");
    let mut count = 0usize;
    let mut checksum: u64 = 0;
    while let Some(rec) = stream.next_borrowed_record().expect("next_borrowed_record") {
        count += 1;
        if let (_, BorrowedFieldValue::U64(seq)) = rec.fields[0] {
            checksum = checksum.wrapping_add(seq);
        }
    }
    let (read_cap, reasm_cap) = stream.buffer_capacities();
    assert_eq!(read_cap, LAZY_BLOCK_SIZE);
    assert!(
        reasm_cap <= schema.max_record_bytes,
        "reassembly cap {reasm_cap} > {}",
        schema.max_record_bytes
    );
    assert_eq!(count, expected_records);
    assert!(checksum > 0);
    let sum = stream.summary().expect("summary");
    assert_eq!(sum.classification, RecoveryClassification::Clean);
    assert_eq!(sum.file_bytes, LAZY_MEM_BLOCKS * LAZY_BLOCK_SIZE);
    assert_eq!(sum.records_recovered, expected_records);
}

#[test]
#[ignore]
fn bounded_memory_60mib_negative_naive_child() {
    let schema = mem_bench_schema();
    let mut gen = GeneratingWalReader::new(&schema, LAZY_MEM_BLOCKS);
    // Naive full-segment buffering + full DecodedRecord materialization (> 180 MiB peak)
    let mut raw = Vec::new();
    gen.read_to_end(&mut raw).expect("read_to_end");
    let report = recover_segment(&schema, &raw, RecoveryMode::Strict).expect("recover");
    assert_eq!(report.classification, RecoveryClassification::Clean);
    std::hint::black_box((raw, report));
}

fn run_self_under_vsz_cap(vsz_kib: u64, test_name: &str) -> std::process::Output {
    let exe = std::env::current_exe().expect("resolve current test executable");
    Command::new("sh")
        .arg("-c")
        .arg("ulimit -v \"$1\"; shift; exec \"$@\"")
        .arg("_")
        .arg(vsz_kib.to_string())
        .arg(&exe)
        .arg("--exact")
        .arg(test_name)
        .arg("--ignored")
        .arg("--test-threads=1")
        .arg("--nocapture")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn ulimit -v child")
}

#[test]
fn bounded_memory_60mib_ulimit_v_positive_and_negative_controls() {
    // 160 MiB VSZ cap (163,840 KiB)
    const VSZ_CAP_KIB: u64 = 163_840;

    // Positive control: zero-copy streaming processes all 60 MiB cleanly under 160 MiB VSZ
    let pos = run_self_under_vsz_cap(VSZ_CAP_KIB, "bounded_memory_60mib_positive_child");
    assert!(
        pos.status.success(),
        "streaming 60 MiB positive control must succeed under ulimit -v {VSZ_CAP_KIB};\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&pos.stdout),
        String::from_utf8_lossy(&pos.stderr)
    );

    // Negative control: naive read_to_end + recover_segment OOM-aborts under the exact same cap
    let neg = run_self_under_vsz_cap(VSZ_CAP_KIB, "bounded_memory_60mib_negative_naive_child");
    assert!(
        !neg.status.success(),
        "naive buffering negative control must OOM-abort under ulimit -v {VSZ_CAP_KIB} to prove the cap binds;\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&neg.stdout),
        String::from_utf8_lossy(&neg.stderr)
    );
}
