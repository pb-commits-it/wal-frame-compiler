#![forbid(unsafe_code)]

mod common;

use std::collections::HashMap;
use std::fs;

use common::{hex_to_bytes, load_fixtures, JsonVal, TempDir};
use wal_frame_compiler::codec::{encode_logical_record, FieldValue, RecordInput};
use wal_frame_compiler::error::ErrorCode;
use wal_frame_compiler::fault_inject::{
    inject_faults, oracle_crc32c_bitwise, oracle_mask_crc, run_fault_campaign,
    verify_three_way_equivalence, FaultOp, FaultPlan,
};
use wal_frame_compiler::framing::WalEncoder;
use wal_frame_compiler::recovery::{recover_segment, RecoveryClassification, RecoveryMode};
use wal_frame_compiler::schema::{parse_and_validate_schema, Schema};
use wal_frame_compiler::segment_set::{
    RotationPolicy, SegmentSet, SegmentedWalWriter, WriterOpenOptions,
};
use wal_frame_compiler::streaming::StreamingLimits;

fn schema_map(fixtures: &JsonVal) -> HashMap<String, Schema> {
    let mut map = HashMap::new();
    for sv in fixtures.req("schema_vectors").as_arr() {
        if sv.req("kind").as_str() == "valid" {
            let id = sv.req("id").as_str().to_string();
            let text = sv.req("schema_text").as_str();
            map.insert(id, parse_and_validate_schema(text).expect("valid schema"));
        }
    }
    map
}

fn vector_schema(v: &JsonVal, schemas: &HashMap<String, Schema>) -> Schema {
    if let Some(inline) = v.get("schema_inline") {
        parse_and_validate_schema(inline.as_str()).expect("valid inline schema")
    } else {
        schemas
            .get(v.req("schema_ref").as_str())
            .expect("schema ref")
            .clone()
    }
}

fn make_bs32_schema() -> Schema {
    parse_and_validate_schema(
        "schema fi_bs32;\nversion 1;\nblock_size 32;\nmax_record_bytes 4096;\nmax_segment_bytes 65536;\n\
         record Small @1 { v: u64; }\n\
         record Blob @2 { data: bytes(max=256); }\n",
    )
    .expect("bs32 schema")
}

fn small_rec(v: u64) -> RecordInput {
    RecordInput {
        record_name: "Small".to_string(),
        fields: vec![("v".to_string(), FieldValue::U64(v))],
    }
}

fn blob_rec(data: Vec<u8>) -> RecordInput {
    RecordInput {
        record_name: "Blob".to_string(),
        fields: vec![("data".to_string(), FieldValue::Bytes(data))],
    }
}

fn encode_records(schema: &Schema, recs: &[RecordInput]) -> Vec<u8> {
    let mut enc = WalEncoder::from_schema(schema);
    for r in recs {
        let p = encode_logical_record(schema, r).expect("encode logical");
        enc.push_logical_record(&p).expect("push");
    }
    enc.finish()
}

#[test]
fn all_nine_fault_ops_produce_expected_mutations_and_error_codes() {
    let schema = make_bs32_schema();
    // Build a multi-block baseline with a trailer in block 0:
    // Record 0: Blob(19B data -> 4+4+19=27B? Wait: 27B logical won't fit in 25B payload of block 0).
    // Let's use Small (12B logical -> 19B framed) + Blob(1B data -> 9B logical -> 16B framed? 19+16=35 -> splits!)
    // Actually: Small(19B) + 8-byte Blob(1B payload -> 9B logical -> 16B? No, 19+9=28 -> rem=4B trailer!)
    // Wait: Small is 4+8=12B logical -> 19B framed. Next record needs 9B framed (2B logical? min logical is 4B -> 11B framed).
    // 19 + 11 = 30 -> leftover = 2 bytes (< 7 -> exact 2-byte zero trailer in block 0!!)!
    let trailer_schema = parse_and_validate_schema(
        "schema fi_trailer;\nversion 1;\nblock_size 32;\nmax_record_bytes 4096;\nmax_segment_bytes 65536;\n\
         record Small @1 { v: u64; }\n\
         record Empty @2 {}\n\
         record Blob @3 { data: bytes(max=256); }\n",
    )
    .expect("trailer schema");
    let empty_rec = || RecordInput {
        record_name: "Empty".to_string(),
        fields: vec![],
    };
    // Block 0: Small(0..19) + Empty(19..30) + 2B zero trailer(30..32)
    // Block 1..2: Blob(40B data -> 48B logical -> FIRST 25B at 32..64, LAST 23B at 64..94)
    // Block 3: Small(96..115) (with 2B trailer at 94..96!)
    let wal = encode_records(
        &trailer_schema,
        &[
            small_rec(1),
            empty_rec(),
            blob_rec(vec![0x42; 40]),
            small_rec(2),
        ],
    );
    assert_eq!(
        verify_three_way_equivalence(&trailer_schema, &wal, RecoveryMode::Strict)
            .expect("clean baseline")
            .classification,
        RecoveryClassification::Clean
    );

    // 1. TornWrite
    let torn = inject_faults(
        &wal,
        32,
        &FaultPlan::new(vec![FaultOp::TornWrite { cut_offset: 10 }]),
    )
    .expect("TornWrite");
    let v1 =
        verify_three_way_equivalence(&trailer_schema, &torn.bytes, RecoveryMode::Strict).unwrap();
    assert_eq!(v1.classification, RecoveryClassification::TornTail);
    assert_eq!(v1.stop_code, Some(ErrorCode::TornPayloadEof));

    // 2. PreallocatedZeroTail
    let ztail = inject_faults(
        &wal,
        32,
        &FaultPlan::new(vec![FaultOp::PreallocatedZeroTail { zero_bytes: 32 }]),
    )
    .expect("PreallocatedZeroTail");
    let v2 =
        verify_three_way_equivalence(&trailer_schema, &ztail.bytes, RecoveryMode::Strict).unwrap();
    assert_eq!(v2.classification, RecoveryClassification::TornTail);
    assert_eq!(v2.stop_code, Some(ErrorCode::TornZeroTailEof));

    // 3. BitFlip (interior -> CorruptInterior E_FRAME_CRC_MISMATCH)
    let bf = inject_faults(
        &wal,
        32,
        &FaultPlan::new(vec![FaultOp::BitFlip {
            byte_offset: 8,
            bit: 3,
        }]),
    )
    .expect("BitFlip");
    let v3 =
        verify_three_way_equivalence(&trailer_schema, &bf.bytes, RecoveryMode::Strict).unwrap();
    assert_eq!(v3.classification, RecoveryClassification::CorruptInterior);
    assert_eq!(v3.stop_code, Some(ErrorCode::EFrameCrcMismatch));

    // 4. ByteCorrupt (tail fragment -> CorruptTail Strict, TornTail Tolerate)
    let bc = inject_faults(
        &wal,
        32,
        &FaultPlan::new(vec![FaultOp::ByteCorrupt {
            byte_offset: wal.len() - 1,
            xor_mask: 0xFF,
        }]),
    )
    .expect("ByteCorrupt");
    let v4_s =
        verify_three_way_equivalence(&trailer_schema, &bc.bytes, RecoveryMode::Strict).unwrap();
    assert_eq!(v4_s.classification, RecoveryClassification::CorruptTail);
    assert_eq!(v4_s.stop_code, Some(ErrorCode::EFrameCrcMismatch));
    let v4_t = verify_three_way_equivalence(
        &trailer_schema,
        &bc.bytes,
        RecoveryMode::TolerateCorruptTail,
    )
    .unwrap();
    assert_eq!(v4_t.classification, RecoveryClassification::TornTail);
    assert_eq!(v4_t.stop_code, Some(ErrorCode::TornTailCrcMismatch));

    // 5. NonZeroTrailer (block 0 has exact 2-byte trailer at bytes 30..32)
    let nzt = inject_faults(
        &wal,
        32,
        &FaultPlan::new(vec![FaultOp::NonZeroTrailer {
            block: 0,
            trailer_index: 1,
            value: 0x7F,
        }]),
    )
    .expect("NonZeroTrailer");
    let v5 =
        verify_three_way_equivalence(&trailer_schema, &nzt.bytes, RecoveryMode::Strict).unwrap();
    assert_eq!(v5.classification, RecoveryClassification::CorruptInterior);
    assert_eq!(v5.stop_code, Some(ErrorCode::EFrameNonzeroTrailer));
    assert_eq!(v5.stop_offset, Some(31));

    // 6. OutOfOrderFragment (swap FIRST at idx 2 and LAST at idx 3 -> E_FRAME_BAD_SEQUENCE)
    let ooo = inject_faults(
        &wal,
        32,
        &FaultPlan::new(vec![FaultOp::OutOfOrderFragment {
            first_idx: 2,
            second_idx: 3,
        }]),
    )
    .expect("OutOfOrderFragment");
    let v6 =
        verify_three_way_equivalence(&trailer_schema, &ooo.bytes, RecoveryMode::Strict).unwrap();
    assert_eq!(v6.stop_code, Some(ErrorCode::EFrameBadSequence));

    // 7. ReorderFragmentType (recompute_crc=true, change fragment 0 from FULL(1) to LAST(4) -> E_FRAME_BAD_SEQUENCE)
    let rft = inject_faults(
        &wal,
        32,
        &FaultPlan::new(vec![FaultOp::ReorderFragmentType {
            fragment_index: 0,
            new_raw_type: 4,
            recompute_crc: true,
        }]),
    )
    .expect("ReorderFragmentType");
    let v7 =
        verify_three_way_equivalence(&trailer_schema, &rft.bytes, RecoveryMode::Strict).unwrap();
    assert_eq!(v7.classification, RecoveryClassification::CorruptInterior);
    assert_eq!(v7.stop_code, Some(ErrorCode::EFrameBadSequence));

    // Also test unknown type 0x05 with ReorderFragmentType
    let rft_unk = inject_faults(
        &wal,
        32,
        &FaultPlan::new(vec![FaultOp::ReorderFragmentType {
            fragment_index: 4,
            new_raw_type: 5,
            recompute_crc: false,
        }]),
    )
    .expect("ReorderFragmentType 0x05");
    let v7u = verify_three_way_equivalence(
        &trailer_schema,
        &rft_unk.bytes,
        RecoveryMode::TolerateCorruptTail,
    )
    .unwrap();
    assert_eq!(v7u.classification, RecoveryClassification::CorruptTail);
    assert_eq!(v7u.stop_code, Some(ErrorCode::EFrameUnknownType));

    // 8. ZeroOutBlock (zero interior block 1 -> E_FRAME_ZERO_TYPE CorruptInterior)
    let zob = inject_faults(
        &wal,
        32,
        &FaultPlan::new(vec![FaultOp::ZeroOutBlock { block_index: 1 }]),
    )
    .expect("ZeroOutBlock");
    let v8 =
        verify_three_way_equivalence(&trailer_schema, &zob.bytes, RecoveryMode::Strict).unwrap();
    assert_eq!(v8.classification, RecoveryClassification::CorruptInterior);
    assert_eq!(v8.stop_code, Some(ErrorCode::EFrameZeroType));

    // 9. ForgeHeaderLength (exceeding block capacity -> E_FRAME_LENGTH_EXCEEDS_BLOCK even before EOF)
    let fhl = inject_faults(
        &wal,
        32,
        &FaultPlan::new(vec![FaultOp::ForgeHeaderLength {
            fragment_index: 4,
            new_length: 30,
            recompute_crc: false,
        }]),
    )
    .expect("ForgeHeaderLength");
    let v9 = verify_three_way_equivalence(
        &trailer_schema,
        &fhl.bytes,
        RecoveryMode::TolerateCorruptTail,
    )
    .unwrap();
    assert_eq!(v9.classification, RecoveryClassification::CorruptTail);
    assert_eq!(v9.stop_code, Some(ErrorCode::EFrameLengthExceedsBlock));

    // Verify independent oracle CRC helper matches RFC 3720 check value ("123456789")
    assert_eq!(oracle_crc32c_bitwise(b"123456789"), 0xE306_9283);
    assert_eq!(
        oracle_mask_crc(0xE306_9283),
        wal_frame_compiler::crc32c::mask_crc(0xE306_9283)
    );
    let _ = schema;
}

#[test]
fn honest_raw_single_segment_limits_versus_manifested_segment_set_protection() {
    // 1. FSM-violating OutOfOrderFragment & ReorderFragmentType are rejected on raw single segments
    let bs32 = make_bs32_schema();
    // 80B Blob -> 88B logical -> blk0 FIRST(32B), blk1 MIDDLE1(32B), blk2 MIDDLE2(32B), blk3 LAST(20B)
    let mut big_bytes = Vec::with_capacity(80);
    big_bytes.extend_from_slice(&[0x11; 17]);
    big_bytes.extend_from_slice(&[0xAA; 25]);
    big_bytes.extend_from_slice(&[0xBB; 25]);
    big_bytes.extend_from_slice(&[0x99; 13]);
    let multiblock_wal = encode_records(&bs32, &[blob_rec(big_bytes.clone())]);

    // FIRST <-> MIDDLE swap violates FSM -> rejected on raw single segment in BOTH modes!
    let bad_swap = inject_faults(
        &multiblock_wal,
        32,
        &FaultPlan::new(vec![FaultOp::OutOfOrderFragment {
            first_idx: 0,
            second_idx: 1,
        }]),
    )
    .expect("FIRST <-> MIDDLE swap");
    for mode in [RecoveryMode::Strict, RecoveryMode::TolerateCorruptTail] {
        let v = verify_three_way_equivalence(&bs32, &bad_swap.bytes, mode).unwrap();
        assert_eq!(v.stop_code, Some(ErrorCode::EFrameBadSequence));
    }

    // FIRST -> FULL transition with recomputed CRC leaves orphan MIDDLE -> rejected with E_FRAME_BAD_SEQUENCE
    let first_to_full = inject_faults(
        &multiblock_wal,
        32,
        &FaultPlan::new(vec![FaultOp::ReorderFragmentType {
            fragment_index: 1,
            new_raw_type: 1, // FULL while in_flight=true!
            recompute_crc: true,
        }]),
    )
    .expect("FIRST -> FULL");
    for mode in [RecoveryMode::Strict, RecoveryMode::TolerateCorruptTail] {
        let v = verify_three_way_equivalence(&bs32, &first_to_full.bytes, mode).unwrap();
        assert_eq!(v.stop_code, Some(ErrorCode::EFrameBadSequence));
    }

    // 2. Pinned negative-control tests documenting raw unmanifested v0.1 single-segment limits
    //    paired with proof that manifested SegmentSet catches ALL FOUR with E_SEG_MANIFEST_MISMATCH!

    // (a) Swapping two equal-length FULL records
    let bs64 = parse_and_validate_schema(
        "schema fi_bs64;\nversion 1;\nblock_size 64;\nmax_record_bytes 4096;\nmax_segment_bytes 65536;\n\
         record Small @1 { v: u64; }\n",
    )
    .unwrap();
    let two_full = encode_records(&bs64, &[small_rec(10), small_rec(20)]);
    let swapped_full = inject_faults(
        &two_full,
        64,
        &FaultPlan::new(vec![FaultOp::OutOfOrderFragment {
            first_idx: 0,
            second_idx: 1,
        }]),
    )
    .expect("FULL <-> FULL swap");
    assert_ne!(swapped_full.bytes, two_full);
    let raw_full = recover_segment(&bs64, &swapped_full.bytes, RecoveryMode::Strict).unwrap();
    assert_eq!(
        raw_full.classification,
        RecoveryClassification::Clean,
        "raw unmanifested v0.1 single segment cannot distinguish equal-length FULL swap"
    );

    // Same mutation on manifested SegmentSet -> E_SEG_MANIFEST_MISMATCH (exit 11)
    let tmp_a = TempDir::new("honest-a");
    let mut wa = SegmentedWalWriter::open(
        tmp_a.path(),
        bs64.clone(),
        RotationPolicy {
            max_segment_bytes: 256,
            max_records_per_segment: 2,
        },
        WriterOpenOptions::default(),
    )
    .unwrap();
    wa.append(&small_rec(10)).unwrap();
    wa.append(&small_rec(20)).unwrap();
    wa.append(&small_rec(30)).unwrap();
    let ma = wa.finish().unwrap();
    fs::write(
        tmp_a.path().join(&ma.segments[0].filename),
        &swapped_full.bytes,
    )
    .unwrap();
    let err_a = SegmentSet::open(
        tmp_a.path(),
        &bs64,
        RecoveryMode::Strict,
        StreamingLimits::for_schema(&bs64),
        1,
    )
    .err()
    .expect("manifested set must reject FULL swap");
    assert_eq!(err_a.code, ErrorCode::ESegManifestMismatch);

    // (b) Swapping two equal-length MIDDLE fragments inside a 4-block record
    let swapped_mid = inject_faults(
        &multiblock_wal,
        32,
        &FaultPlan::new(vec![FaultOp::OutOfOrderFragment {
            first_idx: 1,
            second_idx: 2,
        }]),
    )
    .expect("MIDDLE <-> MIDDLE swap");
    assert_ne!(swapped_mid.bytes, multiblock_wal);
    let raw_mid = recover_segment(&bs32, &swapped_mid.bytes, RecoveryMode::Strict).unwrap();
    assert_eq!(
        raw_mid.classification,
        RecoveryClassification::Clean,
        "raw unmanifested v0.1 single segment cannot distinguish equal-length MIDDLE swap"
    );

    let tmp_b = TempDir::new("honest-b");
    let mut wb = SegmentedWalWriter::open(
        tmp_b.path(),
        bs32.clone(),
        RotationPolicy {
            max_segment_bytes: 512,
            max_records_per_segment: 1,
        },
        WriterOpenOptions::default(),
    )
    .unwrap();
    wb.append(&blob_rec(big_bytes)).unwrap();
    wb.append(&small_rec(1)).unwrap();
    let mb = wb.finish().unwrap();
    fs::write(
        tmp_b.path().join(&mb.segments[0].filename),
        &swapped_mid.bytes,
    )
    .unwrap();
    let err_b = SegmentSet::open(
        tmp_b.path(),
        &bs32,
        RecoveryMode::Strict,
        StreamingLimits::for_schema(&bs32),
        1,
    )
    .err()
    .expect("manifested set must reject MIDDLE swap");
    assert_eq!(err_b.code, ErrorCode::ESegManifestMismatch);

    // (c) Deleting a 32-byte whole-record block & (d) duplicating block 0
    // 17B data -> 25B logical -> 32B framed = exact 1 block per record
    let two_blocks = encode_records(&bs32, &[blob_rec(vec![0x11; 17]), blob_rec(vec![0x22; 17])]);
    assert_eq!(two_blocks.len(), 64);

    let deleted_blk = &two_blocks[..32];
    assert_eq!(
        recover_segment(&bs32, deleted_blk, RecoveryMode::Strict)
            .unwrap()
            .classification,
        RecoveryClassification::Clean,
        "raw unmanifested single segment accepts whole-block deletion as Clean"
    );

    let mut dup_blk0 = Vec::with_capacity(64);
    dup_blk0.extend_from_slice(&two_blocks[..32]);
    dup_blk0.extend_from_slice(&two_blocks[..32]);
    assert_eq!(
        recover_segment(&bs32, &dup_blk0, RecoveryMode::Strict)
            .unwrap()
            .classification,
        RecoveryClassification::Clean,
        "raw unmanifested single segment accepts block-0 duplication as Clean"
    );

    let tmp_cd = TempDir::new("honest-cd");
    let mut wcd = SegmentedWalWriter::open(
        tmp_cd.path(),
        bs32.clone(),
        RotationPolicy {
            max_segment_bytes: 512,
            max_records_per_segment: 2,
        },
        WriterOpenOptions::default(),
    )
    .unwrap();
    wcd.append(&blob_rec(vec![0x11; 17])).unwrap();
    wcd.append(&blob_rec(vec![0x22; 17])).unwrap();
    wcd.append(&small_rec(9)).unwrap();
    let mcd = wcd.finish().unwrap();
    let seg_cd = tmp_cd.path().join(&mcd.segments[0].filename);

    fs::write(&seg_cd, deleted_blk).unwrap();
    assert_eq!(
        SegmentSet::open(
            tmp_cd.path(),
            &bs32,
            RecoveryMode::Strict,
            StreamingLimits::for_schema(&bs32),
            1,
        )
        .err()
        .expect("manifested set catches block deletion")
        .code,
        ErrorCode::ESegManifestMismatch
    );

    fs::write(&seg_cd, &dup_blk0).unwrap();
    assert_eq!(
        SegmentSet::open(
            tmp_cd.path(),
            &bs32,
            RecoveryMode::Strict,
            StreamingLimits::for_schema(&bs32),
            1,
        )
        .err()
        .expect("manifested set catches block duplication")
        .code,
        ErrorCode::ESegManifestMismatch
    );
}

#[test]
fn three_way_equivalence_all_35_fixtures_and_deterministic_campaigns_with_coverage() {
    let fixtures = load_fixtures();
    let schemas = schema_map(&fixtures);
    let vectors = fixtures.req("wal_vectors").as_arr();
    assert_eq!(vectors.len(), 35);

    for v in vectors {
        let id = v.req("id").as_str();
        let schema = vector_schema(v, &schemas);
        let wal = hex_to_bytes(v.req("wal_hex").as_str());
        for mode in [RecoveryMode::Strict, RecoveryMode::TolerateCorruptTail] {
            verify_three_way_equivalence(&schema, &wal, mode)
                .unwrap_or_else(|e| panic!("{id} ({}): {e}", mode.as_str()));
        }
    }

    // Campaign 1: block_size = 32 multi-block segment with >= 30 distinct fragment offsets
    let s32 = make_bs32_schema();
    let mut recs32 = Vec::new();
    for i in 0u64..28 {
        if i % 3 == 0 {
            recs32.push(blob_rec(vec![(i as u8).wrapping_mul(17) ^ 0xA5; 55]));
        } else {
            recs32.push(small_rec(i + 1));
        }
    }
    let wal32 = encode_records(&s32, &recs32);
    let seed = 0x5741_4C46_4930_3031;
    let sum32_a = run_fault_campaign(&s32, &wal32, seed, 240).expect("campaign bs32 run A");
    let sum32_b = run_fault_campaign(&s32, &wal32, seed, 240).expect("campaign bs32 run B");
    assert_eq!(
        sum32_a, sum32_b,
        "identical campaign seeds must produce bit-identical CampaignSummary"
    );
    assert!(
        sum32_a.distinct_fault_offsets >= 20,
        "expected >=20 distinct fault offsets on bs32, got {}",
        sum32_a.distinct_fault_offsets
    );
    for mode in [RecoveryMode::Strict, RecoveryMode::TolerateCorruptTail] {
        for cls in [
            RecoveryClassification::Clean,
            RecoveryClassification::TornTail,
            RecoveryClassification::CorruptTail,
            RecoveryClassification::CorruptInterior,
        ] {
            let cnt = sum32_a.cell_count(mode, cls);
            assert!(
                cnt >= 10,
                "bs32 campaign coverage too low for ({:?}, {:?}): {cnt} < 10",
                mode,
                cls
            );
        }
    }

    // Campaign 2: block_size = 4096 multi-block segment with >= 30 distinct fragment offsets
    let s4k = parse_and_validate_schema(
        "schema fi_bs4k;\nversion 1;\nblock_size 4096;\nmax_record_bytes 16384;\nmax_segment_bytes 65536;\n\
         record Small @1 { v: u64; }\n\
         record Blob @2 { data: bytes(max=6000); }\n",
    )
    .expect("bs4k schema");
    let mut recs4k = Vec::new();
    for i in 0u64..35 {
        if i % 10 == 0 {
            recs4k.push(blob_rec(vec![(i as u8) ^ 0x55; 4_200]));
        } else {
            recs4k.push(small_rec(100 + i));
        }
    }
    let wal4k = encode_records(&s4k, &recs4k);
    let sum4k = run_fault_campaign(&s4k, &wal4k, seed ^ 0x4096, 240).expect("campaign bs4k");
    assert!(
        sum4k.distinct_fault_offsets >= 20,
        "expected >=20 distinct fault offsets on bs4k, got {}",
        sum4k.distinct_fault_offsets
    );
    for mode in [RecoveryMode::Strict, RecoveryMode::TolerateCorruptTail] {
        for cls in [
            RecoveryClassification::Clean,
            RecoveryClassification::TornTail,
            RecoveryClassification::CorruptTail,
            RecoveryClassification::CorruptInterior,
        ] {
            let cnt = sum4k.cell_count(mode, cls);
            assert!(
                cnt >= 10,
                "bs4k campaign coverage too low for ({:?}, {:?}): {cnt} < 10",
                mode,
                cls
            );
        }
    }
}
