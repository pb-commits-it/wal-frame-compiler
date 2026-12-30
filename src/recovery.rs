//! Normative WAL segment recovery engine (steps 0..=13).
//!
//! Observational classification notes:
//! - Physical and logical recovery checks detect all single-bit flips of type,
//!   payload, CRC, and trailer bytes, and other corruptions except with probability
//!   ~2^-32; block-exceeding lengths never masquerade as `TORN_PAYLOAD_EOF`
//!   (physical block-bounds check precedes EOF truncation check).
//! - Under `RecoveryMode::TolerateCorruptTail`, the CRC-32C verification step
//!   classifies a CRC mismatch with no trailing non-zero bytes as
//!   `TornTail (TORN_TAIL_CRC_MISMATCH)`. This applies to the last non-zero block
//!   (the final block, or any block followed only by zero bytes, such as
//!   preallocated zero blocks).
//! - Exit-2 cap errors (`E_IO_TOO_MANY_RECORDS`, `E_IO_TOO_MANY_FIELDS`) pin
//!   `stop_offset = record_start_offset` (the rejected record's start offset).

use crate::codec::{decode_logical_record_with_field_cap, FieldValue};
use crate::crc32c::{crc32c_with_type, mask_crc};
use crate::error::{ErrorCode, WalError};
use crate::framing::HEADER_SIZE;
use crate::schema::Schema;

pub const MAX_RECORDS_PER_SEGMENT: usize = 524_288;
pub const MAX_DECODED_FIELDS_PER_SEGMENT: usize = 2_097_152;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryMode {
    Strict,
    TolerateCorruptTail,
}

impl RecoveryMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::TolerateCorruptTail => "tolerate-corrupt-tail",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryClassification {
    Clean,
    TornTail,
    CorruptTail,
    CorruptInterior,
}

impl RecoveryClassification {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::TornTail => "torn_tail",
            Self::CorruptTail => "corrupt_tail",
            Self::CorruptInterior => "corrupt_interior",
        }
    }

    pub const fn exit_code(self) -> u8 {
        match self {
            Self::Clean => 0,
            Self::TornTail => 4,
            Self::CorruptTail => 10,
            Self::CorruptInterior => 11,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StopReason {
    pub code: ErrorCode,
    pub offset: usize,
    pub block: usize,
    pub block_offset: usize,
    pub detail: String,
    pub stored_masked_crc: Option<u32>,
    pub expected_masked_crc: Option<u32>,
    pub expected_raw_crc: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedRecord {
    pub index: usize,
    pub start_offset: usize,
    pub end_offset: usize,
    pub fragment_count: usize,
    pub record_name: String,
    pub tag: u8,
    pub fields: Vec<(String, FieldValue)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryReport {
    pub classification: RecoveryClassification,
    pub mode: RecoveryMode,
    pub file_bytes: usize,
    pub block_size: usize,
    pub clean_prefix_bytes: usize,
    pub dropped_tail_bytes: Option<usize>,
    pub fragments_read: usize,
    pub trailer_zero_bytes: usize,
    pub records: Vec<DecodedRecord>,
    pub stop_reason: Option<StopReason>,
}

fn all_zero(slice: &[u8]) -> bool {
    slice.iter().all(|&b| b == 0)
}

fn any_nonzero(slice: &[u8]) -> bool {
    slice.iter().any(|&b| b != 0)
}

fn make_stop(
    code: ErrorCode,
    offset: usize,
    block_size: usize,
    detail: impl Into<String>,
) -> StopReason {
    StopReason {
        code,
        offset,
        block: offset / block_size,
        block_offset: offset % block_size,
        detail: detail.into(),
        stored_masked_crc: None,
        expected_masked_crc: None,
        expected_raw_crc: None,
    }
}

fn corrupt_classification(is_interior: bool) -> (RecoveryClassification, Option<usize>) {
    if is_interior {
        #[cfg(feature = "mutants")]
        {
            if crate::mutant::is_active(crate::mutant::Mutant::PermissiveInteriorCorrupt) {
                return (RecoveryClassification::TornTail, Some(0));
            }
        }
        (RecoveryClassification::CorruptInterior, None)
    } else {
        (RecoveryClassification::CorruptTail, None)
    }
}

pub fn recover_segment(
    schema: &Schema,
    wal: &[u8],
    mode: RecoveryMode,
) -> Result<RecoveryReport, WalError> {
    let file_len = wal.len();
    let block_size = schema.block_size;

    // Step 0: segment byte cap
    if file_len > schema.max_segment_bytes {
        return Err(WalError::new(
            ErrorCode::EIoSegmentTooLarge,
            format!(
                "segment size {file_len} exceeds schema max_segment_bytes {}",
                schema.max_segment_bytes
            ),
        ));
    }

    let effective_mode = {
        #[cfg(feature = "mutants")]
        {
            if crate::mutant::is_active(crate::mutant::Mutant::IgnoreRecoveryMode) {
                RecoveryMode::Strict
            } else {
                mode
            }
        }
        #[cfg(not(feature = "mutants"))]
        {
            mode
        }
    };

    let mut offset: usize = 0;
    let mut last_clean_offset: usize = 0;
    let mut in_flight = false;
    let mut record_start_offset: usize = 0;
    let mut current_record_fragments: usize = 0;
    let mut fragments_read: usize = 0;
    let mut trailer_zero_bytes: usize = 0;
    let mut total_decoded_fields: usize = 0;
    let mut reassembly: Vec<u8> = Vec::new();
    let mut records: Vec<DecodedRecord> = Vec::new();

    while offset < file_len {
        let pos = offset % block_size;
        let rem_in_block = block_size - pos;
        let avail_to_eof = file_len - offset;

        // Step 1: < 7-byte end-of-block trailer
        if rem_in_block < HEADER_SIZE {
            let check_len = rem_in_block.min(avail_to_eof);
            let check_trailer_bytes = {
                #[cfg(feature = "mutants")]
                {
                    !crate::mutant::is_active(crate::mutant::Mutant::SkipTrailerZeroCheck)
                }
                #[cfg(not(feature = "mutants"))]
                {
                    true
                }
            };
            if check_trailer_bytes {
                if let Some(idx) = wal[offset..offset + check_len].iter().position(|&b| b != 0) {
                    let err_off = offset + idx;
                    let block_end = offset.checked_add(rem_in_block).unwrap_or(file_len);
                    let is_interior = block_end < file_len;
                    let (classification, mut dropped) = corrupt_classification(is_interior);
                    if classification == RecoveryClassification::TornTail {
                        dropped = Some(file_len - last_clean_offset);
                    }
                    return Ok(RecoveryReport {
                        classification,
                        mode,
                        file_bytes: file_len,
                        block_size,
                        clean_prefix_bytes: last_clean_offset,
                        dropped_tail_bytes: dropped,
                        fragments_read,
                        trailer_zero_bytes,
                        records,
                        stop_reason: Some(make_stop(
                            ErrorCode::EFrameNonzeroTrailer,
                            err_off,
                            block_size,
                            format!("non-zero byte 0x{:02x} in block trailer", wal[err_off]),
                        )),
                    });
                }
            }
            if avail_to_eof < rem_in_block {
                return Ok(RecoveryReport {
                    classification: RecoveryClassification::TornTail,
                    mode,
                    file_bytes: file_len,
                    block_size,
                    clean_prefix_bytes: last_clean_offset,
                    dropped_tail_bytes: Some(file_len - last_clean_offset),
                    fragments_read,
                    trailer_zero_bytes,
                    records,
                    stop_reason: Some(make_stop(
                        ErrorCode::TornPartialTrailerEof,
                        offset,
                        block_size,
                        format!(
                            "partial zero trailer at EOF ({avail_to_eof} of {rem_in_block} bytes)"
                        ),
                    )),
                });
            }
            trailer_zero_bytes += rem_in_block;
            offset += rem_in_block;
            if !in_flight {
                last_clean_offset = offset;
            }
            continue;
        }

        // Step 2: truncated 7-byte header at EOF
        if avail_to_eof < HEADER_SIZE {
            return Ok(RecoveryReport {
                classification: RecoveryClassification::TornTail,
                mode,
                file_bytes: file_len,
                block_size,
                clean_prefix_bytes: last_clean_offset,
                dropped_tail_bytes: Some(file_len - last_clean_offset),
                fragments_read,
                trailer_zero_bytes,
                records,
                stop_reason: Some(make_stop(
                    ErrorCode::TornHeaderEof,
                    offset,
                    block_size,
                    format!("truncated fragment header at EOF ({avail_to_eof} of 7 bytes)"),
                )),
            });
        }

        // Step 3: parse 7-byte header
        let stored_crc = u32::from_le_bytes([
            wal[offset],
            wal[offset + 1],
            wal[offset + 2],
            wal[offset + 3],
        ]);
        let length = usize::from(u16::from_le_bytes([wal[offset + 4], wal[offset + 5]]));
        let rec_type = wal[offset + 6];
        let block_end = offset.checked_add(rem_in_block).unwrap_or(file_len);

        // Step 4: ZERO fragment type
        if rec_type == 0 {
            if stored_crc == 0 && length == 0 && all_zero(&wal[offset..file_len]) {
                let (code, stop_off, detail) = if in_flight {
                    (
                        ErrorCode::TornFragmentChainEof,
                        record_start_offset,
                        "unclosed multi-block fragment chain before zero tail",
                    )
                } else {
                    (
                        ErrorCode::TornZeroTailEof,
                        offset,
                        "preallocated all-zero tail at EOF",
                    )
                };
                return Ok(RecoveryReport {
                    classification: RecoveryClassification::TornTail,
                    mode,
                    file_bytes: file_len,
                    block_size,
                    clean_prefix_bytes: last_clean_offset,
                    dropped_tail_bytes: Some(file_len - last_clean_offset),
                    fragments_read,
                    trailer_zero_bytes,
                    records,
                    stop_reason: Some(make_stop(code, stop_off, block_size, detail)),
                });
            }
            let is_interior = (block_end < file_len) || any_nonzero(&wal[offset + HEADER_SIZE..]);
            let (classification, mut dropped) = corrupt_classification(is_interior);
            if classification == RecoveryClassification::TornTail {
                dropped = Some(file_len - last_clean_offset);
            }
            return Ok(RecoveryReport {
                classification,
                mode,
                file_bytes: file_len,
                block_size,
                clean_prefix_bytes: last_clean_offset,
                dropped_tail_bytes: dropped,
                fragments_read,
                trailer_zero_bytes,
                records,
                stop_reason: Some(make_stop(
                    ErrorCode::EFrameZeroType,
                    offset,
                    block_size,
                    "invalid ZERO fragment header (non-zero header fields or trailing bytes)",
                )),
            });
        }

        // Step 5: unknown fragment type (> 4)
        if rec_type > 4 {
            let is_interior = block_end < file_len;
            let (classification, mut dropped) = corrupt_classification(is_interior);
            if classification == RecoveryClassification::TornTail {
                dropped = Some(file_len - last_clean_offset);
            }
            return Ok(RecoveryReport {
                classification,
                mode,
                file_bytes: file_len,
                block_size,
                clean_prefix_bytes: last_clean_offset,
                dropped_tail_bytes: dropped,
                fragments_read,
                trailer_zero_bytes,
                records,
                stop_reason: Some(make_stop(
                    ErrorCode::EFrameUnknownType,
                    offset,
                    block_size,
                    format!("unsupported fragment type 0x{rec_type:02x}"),
                )),
            });
        }

        let fsm_ok = (!in_flight && (rec_type == 1 || rec_type == 2))
            || (in_flight && (rec_type == 3 || rec_type == 4));
        let next_off_opt = offset
            .checked_add(HEADER_SIZE)
            .and_then(|o| o.checked_add(length));

        #[cfg(feature = "mutants")]
        if crate::mutant::is_active(crate::mutant::Mutant::InvertEofBeforeBlockBounds)
            && next_off_opt.map_or(true, |n| n > file_len)
        {
            // Inverted EOF-before-block-bounds mutant
            return Ok(RecoveryReport {
                classification: RecoveryClassification::TornTail,
                mode,
                file_bytes: file_len,
                block_size,
                clean_prefix_bytes: last_clean_offset,
                dropped_tail_bytes: Some(file_len - last_clean_offset),
                fragments_read,
                trailer_zero_bytes,
                records,
                stop_reason: Some(make_stop(
                    ErrorCode::TornPayloadEof,
                    offset,
                    block_size,
                    "inverted EOF-before-block-bounds mutant",
                )),
            });
        }

        // Step 6: physical block bounds check BEFORE Step 7 EOF check
        if length > rem_in_block - HEADER_SIZE {
            let is_interior = block_end < file_len;
            let (classification, mut dropped) = corrupt_classification(is_interior);
            if classification == RecoveryClassification::TornTail {
                dropped = Some(file_len - last_clean_offset);
            }
            return Ok(RecoveryReport {
                classification,
                mode,
                file_bytes: file_len,
                block_size,
                clean_prefix_bytes: last_clean_offset,
                dropped_tail_bytes: dropped,
                fragments_read,
                trailer_zero_bytes,
                records,
                stop_reason: Some(make_stop(
                    ErrorCode::EFrameLengthExceedsBlock,
                    offset,
                    block_size,
                    format!(
                        "fragment length {length} exceeds remaining block payload capacity {}",
                        rem_in_block - HEADER_SIZE
                    ),
                )),
            });
        }

        // Step 7: truncated payload at EOF
        let next_off = match next_off_opt {
            Some(n) if n <= file_len => n,
            _ => {
                if !fsm_ok {
                    return Ok(RecoveryReport {
                        classification: RecoveryClassification::CorruptTail,
                        mode,
                        file_bytes: file_len,
                        block_size,
                        clean_prefix_bytes: last_clean_offset,
                        dropped_tail_bytes: None,
                        fragments_read,
                        trailer_zero_bytes,
                        records,
                        stop_reason: Some(make_stop(
                            ErrorCode::EFrameBadSequence,
                            offset,
                            block_size,
                            format!("illegal fragment type {rec_type} while in_flight={in_flight}"),
                        )),
                    });
                }
                return Ok(RecoveryReport {
                    classification: RecoveryClassification::TornTail,
                    mode,
                    file_bytes: file_len,
                    block_size,
                    clean_prefix_bytes: last_clean_offset,
                    dropped_tail_bytes: Some(file_len - last_clean_offset),
                    fragments_read,
                    trailer_zero_bytes,
                    records,
                    stop_reason: Some(make_stop(
                        ErrorCode::TornPayloadEof,
                        offset,
                        block_size,
                        format!(
                            "truncated fragment payload at EOF (declared {length} B, available {} B)",
                            file_len - (offset + HEADER_SIZE)
                        ),
                    )),
                });
            }
        };

        // Step 8: Castagnoli CRC32C verification
        let payload = &wal[offset + HEADER_SIZE..next_off];
        let verify_crc = {
            #[cfg(feature = "mutants")]
            {
                !crate::mutant::is_active(crate::mutant::Mutant::SkipCrcVerify)
            }
            #[cfg(not(feature = "mutants"))]
            {
                true
            }
        };
        if verify_crc {
            let expected_raw = crc32c_with_type(rec_type, payload);
            let expected_masked = mask_crc(expected_raw);
            if expected_masked != stored_crc {
                let is_interior = next_off < file_len && any_nonzero(&wal[next_off..file_len]);
                let (classification, code, dropped) = if is_interior {
                    let (cls, mut drp) = corrupt_classification(true);
                    if cls == RecoveryClassification::TornTail {
                        drp = Some(file_len - last_clean_offset);
                    }
                    (cls, ErrorCode::EFrameCrcMismatch, drp)
                } else if effective_mode == RecoveryMode::TolerateCorruptTail {
                    (
                        RecoveryClassification::TornTail,
                        ErrorCode::TornTailCrcMismatch,
                        Some(file_len - last_clean_offset),
                    )
                } else {
                    (
                        RecoveryClassification::CorruptTail,
                        ErrorCode::EFrameCrcMismatch,
                        None,
                    )
                };
                let mut sr = make_stop(
                    code,
                    offset,
                    block_size,
                    format!(
                        "CRC32C mismatch: stored 0x{stored_crc:08x} != expected 0x{expected_masked:08x} (raw 0x{expected_raw:08x})"
                    ),
                );
                sr.stored_masked_crc = Some(stored_crc);
                sr.expected_masked_crc = Some(expected_masked);
                sr.expected_raw_crc = Some(expected_raw);
                return Ok(RecoveryReport {
                    classification,
                    mode,
                    file_bytes: file_len,
                    block_size,
                    clean_prefix_bytes: last_clean_offset,
                    dropped_tail_bytes: dropped,
                    fragments_read,
                    trailer_zero_bytes,
                    records,
                    stop_reason: Some(sr),
                });
            }
        }

        // Step 9: fragment FSM sequence legality
        if !fsm_ok {
            let is_interior = next_off < file_len && any_nonzero(&wal[next_off..file_len]);
            let (classification, mut dropped) = corrupt_classification(is_interior);
            if classification == RecoveryClassification::TornTail {
                dropped = Some(file_len - last_clean_offset);
            }
            return Ok(RecoveryReport {
                classification,
                mode,
                file_bytes: file_len,
                block_size,
                clean_prefix_bytes: last_clean_offset,
                dropped_tail_bytes: dropped,
                fragments_read,
                trailer_zero_bytes,
                records,
                stop_reason: Some(make_stop(
                    ErrorCode::EFrameBadSequence,
                    offset,
                    block_size,
                    format!("illegal fragment type {rec_type} while in_flight={in_flight}"),
                )),
            });
        }

        // Step 10: reassembly record byte cap BEFORE extending buffer
        let new_reasm_len = reassembly.len().checked_add(length);
        if new_reasm_len.map_or(true, |n| n > schema.max_record_bytes) {
            let is_interior = next_off < file_len && any_nonzero(&wal[next_off..file_len]);
            let (classification, mut dropped) = corrupt_classification(is_interior);
            if classification == RecoveryClassification::TornTail {
                dropped = Some(file_len - last_clean_offset);
            }
            return Ok(RecoveryReport {
                classification,
                mode,
                file_bytes: file_len,
                block_size,
                clean_prefix_bytes: last_clean_offset,
                dropped_tail_bytes: dropped,
                fragments_read,
                trailer_zero_bytes,
                records,
                stop_reason: Some(make_stop(
                    ErrorCode::EFrameRecordTooLarge,
                    offset,
                    block_size,
                    format!(
                        "reassembled record size exceeds schema max_record_bytes {}",
                        schema.max_record_bytes
                    ),
                )),
            });
        }

        // Step 11: record count cap check (pins stop_offset = record_start_offset)
        let is_terminal = rec_type == 1 || rec_type == 4;
        if is_terminal && records.len() >= MAX_RECORDS_PER_SEGMENT {
            let rejected_start = if rec_type == 1 {
                offset
            } else {
                record_start_offset
            };
            return Err(WalError::limit_exceeded(
                ErrorCode::EIoTooManyRecords,
                rejected_start,
                block_size,
                records.len(),
                last_clean_offset,
                format!(
                    "decoded record count reached cap {MAX_RECORDS_PER_SEGMENT} at offset {rejected_start}"
                ),
            ));
        }

        if rec_type == 1 || rec_type == 2 {
            record_start_offset = offset;
            current_record_fragments = 0;
            reassembly.clear();
        }

        // Capped growth of reassembly buffer strictly <= schema.max_record_bytes
        let needed_len = new_reasm_len.expect("checked <= max_record_bytes");
        if needed_len > reassembly.capacity() {
            let doubled = reassembly.capacity().saturating_mul(2).max(256);
            let target = doubled.max(needed_len).min(schema.max_record_bytes);
            reassembly.reserve_exact(target - reassembly.len());
        }
        reassembly.extend_from_slice(payload);
        current_record_fragments += 1;
        fragments_read += 1;
        offset = next_off;

        if !is_terminal {
            in_flight = true;
            #[cfg(feature = "mutants")]
            if crate::mutant::is_active(crate::mutant::Mutant::SkipAtomicRewind) {
                last_clean_offset = offset;
            }
            continue;
        }

        // Step 12: canonical logical decode
        #[cfg(feature = "mutants")]
        if crate::mutant::is_active(crate::mutant::Mutant::SkipLogicalDecode) {
            reassembly.clear();
            in_flight = false;
            last_clean_offset = offset;
            continue;
        }

        match decode_logical_record_with_field_cap(
            schema,
            &reassembly,
            total_decoded_fields,
            MAX_DECODED_FIELDS_PER_SEGMENT,
        ) {
            Ok(decoded) => {
                total_decoded_fields += decoded.fields.len();
                records.push(DecodedRecord {
                    index: records.len(),
                    start_offset: record_start_offset,
                    end_offset: offset,
                    fragment_count: current_record_fragments,
                    record_name: decoded.record_name,
                    tag: decoded.tag,
                    fields: decoded.fields,
                });
                reassembly.clear();
                in_flight = false;
                last_clean_offset = offset;
            }
            Err(err) if err.code == ErrorCode::EIoTooManyFields => {
                // Pin stop_offset = record_start_offset
                return Err(WalError::limit_exceeded(
                    ErrorCode::EIoTooManyFields,
                    record_start_offset,
                    block_size,
                    records.len(),
                    last_clean_offset,
                    err.detail,
                ));
            }
            Err(err) => {
                let is_interior = offset < file_len && any_nonzero(&wal[offset..file_len]);
                let (classification, mut dropped) = corrupt_classification(is_interior);
                if classification == RecoveryClassification::TornTail {
                    dropped = Some(file_len - last_clean_offset);
                }
                return Ok(RecoveryReport {
                    classification,
                    mode,
                    file_bytes: file_len,
                    block_size,
                    clean_prefix_bytes: last_clean_offset,
                    dropped_tail_bytes: dropped,
                    fragments_read,
                    trailer_zero_bytes,
                    records,
                    stop_reason: Some(make_stop(
                        err.code,
                        record_start_offset,
                        block_size,
                        err.detail,
                    )),
                });
            }
        }
    }

    // Step 13: post-loop EOF classification
    if in_flight {
        Ok(RecoveryReport {
            classification: RecoveryClassification::TornTail,
            mode,
            file_bytes: file_len,
            block_size,
            clean_prefix_bytes: last_clean_offset,
            dropped_tail_bytes: Some(file_len - last_clean_offset),
            fragments_read,
            trailer_zero_bytes,
            records,
            stop_reason: Some(make_stop(
                ErrorCode::TornFragmentChainEof,
                record_start_offset,
                block_size,
                "unclosed multi-block fragment chain at EOF",
            )),
        })
    } else {
        Ok(RecoveryReport {
            classification: RecoveryClassification::Clean,
            mode,
            file_bytes: file_len,
            block_size,
            clean_prefix_bytes: file_len,
            dropped_tail_bytes: Some(0),
            fragments_read,
            trailer_zero_bytes,
            records,
            stop_reason: None,
        })
    }
}
