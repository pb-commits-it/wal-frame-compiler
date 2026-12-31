//! Deterministic SARIF 2.1.0 diagnostics, read-only `repair-dry-run` planner,
//! and lockstep streaming WAL segment diff engine.

use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};

use crate::error::{ErrorCode, WalError};
use crate::framing::{AnomalyKind, HEADER_SIZE};
use crate::json_io::write_json_str;
use crate::recovery::{
    DecodedRecord, RecoveryClassification, RecoveryMode, RecoveryReport, StopReason,
};
use crate::schema::Schema;
use crate::segment_set::{CompactionReport, SegmentSetInspection};
use crate::streaming::{
    BorrowedFrame, FrameStreamReader, StreamSummary, StreamingLimits, WalRecordStream,
};

pub const SARIF_SCHEMA_URI: &str = "https://json.schemastore.org/sarif-2.1.0.json";
pub const SARIF_VERSION: &str = "2.1.0";
pub const MAX_DIFF_ENTRIES: usize = 1_024;
/// Hard cap on retained findings emitted by `write_inspect_sarif` so hostile
/// 64 MiB inputs stay strictly bounded in memory and SARIF output size.
pub const MAX_SARIF_INSPECT_FINDINGS: usize = 4_096;

fn io_write_err(e: std::io::Error) -> WalError {
    WalError::new(ErrorCode::EIoWrite, format!("write error: {e}"))
}

// =========================================================================
// Privacy-Safe Deterministic RFC 3986 SARIF Artifact URI Encoding
// =========================================================================

/// Encodes a caller-supplied path for SARIF `artifactLocation.uri`.
///
/// - `"-"` maps to the fixed literal `"stdin"`.
/// - Never calls `fs::canonicalize` (preventing host directory leakage).
/// - Never rewrites `\` to `/` (`\` is an ordinary Unix filename byte and is
///   percent-encoded as `%5C`).
/// - Preserves RFC 3986 unreserved bytes (`A-Z a-z 0-9 - . _ ~`) and `/`;
///   percent-encodes every other byte using uppercase hexadecimal digits.
pub fn encode_sarif_artifact_uri(caller_path: &str) -> String {
    if caller_path == "-" {
        return "stdin".to_string();
    }
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(caller_path.len());
    for &b in caller_path.as_bytes() {
        let keep = matches!(
            b,
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/'
        );
        if keep {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

// =========================================================================
// Deterministic OASIS SARIF 2.1.0 Document Emitter
// =========================================================================

struct SarifFinding {
    rule_id: String,
    rule_short_desc: String,
    level: &'static str,
    message: String,
    artifact_uri: String,
    byte_offset: usize,
    byte_length: usize,
    block: Option<usize>,
    block_offset: Option<usize>,
    classification: Option<&'static str>,
    stored_masked_crc: Option<u32>,
    expected_masked_crc: Option<u32>,
    expected_raw_crc: Option<u32>,
    segment_seq: Option<u64>,
}

fn rule_description(rule_id: &str) -> &'static str {
    match rule_id {
        "E_FRAME_CRC_MISMATCH" => "Physical fragment Castagnoli CRC-32C mismatch",
        "E_FRAME_NONZERO_TRAILER" => "Non-zero byte in <7-byte end-of-block trailer",
        "E_FRAME_ZERO_TYPE" => "Invalid ZERO fragment header or trailing non-zero bytes",
        "E_FRAME_UNKNOWN_TYPE" => "Unsupported physical fragment type byte (> 4)",
        "E_FRAME_LENGTH_EXCEEDS_BLOCK" => {
            "Declared fragment payload length exceeds remaining block capacity"
        }
        "E_FRAME_BAD_SEQUENCE" => "Illegal multi-block fragment state-machine transition",
        "E_FRAME_RECORD_TOO_LARGE" => "Reassembled logical record exceeds schema max_record_bytes",
        "TORN_PARTIAL_TRAILER_EOF" => "Partial zero trailer truncated at EOF",
        "TORN_HEADER_EOF" => "Truncated 7-byte physical fragment header at EOF",
        "TORN_ZERO_TAIL_EOF" => "Preallocated all-zero tail at EOF",
        "TORN_PAYLOAD_EOF" => "Truncated physical fragment payload at EOF",
        "TORN_TAIL_CRC_MISMATCH" => "Tail fragment CRC mismatch tolerated as torn tail",
        "TORN_FRAGMENT_CHAIN_EOF" => "Unclosed multi-block fragment chain at EOF",
        "E_CODEC_TRUNCATED" => "Truncated canonical logical record payload",
        "E_CODEC_VERSION_MISMATCH" => "Logical record schema version mismatch",
        "E_CODEC_UNKNOWN_TAG" => "Unknown logical record tag",
        "E_CODEC_RESERVED_FLAGS" => "Non-zero reserved flags byte in logical record envelope",
        "E_CODEC_INVALID_BOOL" => "Non-canonical boolean byte (expected 0x00 or 0x01)",
        "E_CODEC_FIELD_TOO_LARGE" => "Declared variable-length field exceeds schema max bound",
        "E_CODEC_INVALID_UTF8" => "Invalid UTF-8 byte sequence in utf8 field",
        "E_CODEC_TRAILING_BYTES" => "Unconsumed trailing bytes in logical record",
        "E_IO_SEGMENT_TOO_LARGE" => "Segment size exceeds configured maximum cap",
        "E_IO_TOO_MANY_RECORDS" => "Decoded record count exceeds segment safety cap",
        "E_IO_TOO_MANY_FIELDS" => "Decoded field count exceeds segment safety cap",
        "E_IO_UNSAFE_INPUT_PATH" => {
            "Input path is a symlink, non-regular file, or changed identity"
        }
        "E_SEG_MANIFEST_CORRUPT" => {
            "WAL set MANIFEST.walset is missing, corrupt, or schema-mismatched"
        }
        "E_SEG_MANIFEST_MISMATCH" => {
            "Segment on disk disagrees with committed MANIFEST.walset entry"
        }
        "E_SEG_GAP" => "Missing LSN range between consecutive segments",
        "E_SEG_OVERLAP" => "Overlapping LSN range or duplicate sequence number across segments",
        "E_SEG_NON_FINAL_FAULT" => "Non-final sealed segment failed recovery verification",
        "E_SEG_FINAL_CORRUPT_TAIL" => "Final active segment failed closed with corrupt_tail",
        "E_SEG_FINAL_CORRUPT_INTERIOR" => {
            "Final active segment failed closed with corrupt_interior"
        }
        "E_SEG_CHANGED_SINCE_OPEN" => "Segment changed on disk after SegmentSet::open",
        "E_SEG_LSN_OVERFLOW" => "Checked u64 LSN or sequence arithmetic overflow",
        "DIFF_RECORD_TYPE_MISMATCH" => "Logical record type differs at the same record index",
        "DIFF_FIELD_MISMATCH" => "Decoded field value differs at the same record index",
        "DIFF_ONLY_LEFT" => "Record present only in the left WAL segment",
        "DIFF_ONLY_RIGHT" => "Record present only in the right WAL segment",
        "DIFF_FRAMING_ONLY" => "Identical logical record with different physical framing offsets",
        "DIFF_CLASSIFICATION_MISMATCH" => {
            "Left and right segments yielded different recovery classifications"
        }
        "DIFF_STOP_REASON_MISMATCH" => {
            "Left and right segments stopped for different fault codes or offsets"
        }
        "DIFF_PREFIX_LENGTH_MISMATCH" => {
            "Left and right segments have different clean_prefix_bytes"
        }
        _ => "WAL framing or recovery diagnostic finding",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SarifTruncation {
    max_findings: usize,
    total_findings: usize,
    omitted_findings: usize,
}

fn write_sarif_document<W: Write>(w: &mut W, findings: &[SarifFinding]) -> Result<(), WalError> {
    write_sarif_document_with_meta(w, findings, &BTreeMap::new(), None)
}

fn write_sarif_document_with_meta<W: Write>(
    w: &mut W,
    findings: &[SarifFinding],
    extra_rules: &BTreeMap<&'static str, &'static str>,
    truncation: Option<SarifTruncation>,
) -> Result<(), WalError> {
    // Lexicographically sorted deduplicated rules table across all observed findings
    let mut rules: BTreeMap<&str, &str> = BTreeMap::new();
    for (&rule_id, &desc) in extra_rules {
        rules.entry(rule_id).or_insert(desc);
    }
    for f in findings {
        rules
            .entry(f.rule_id.as_str())
            .or_insert(f.rule_short_desc.as_str());
    }

    w.write_all(b"{\"$schema\":").map_err(io_write_err)?;
    write_json_str(w, SARIF_SCHEMA_URI)?;
    w.write_all(b",\"version\":").map_err(io_write_err)?;
    write_json_str(w, SARIF_VERSION)?;
    w.write_all(b",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"wal-frame-compiler\",\"version\":")
        .map_err(io_write_err)?;
    write_json_str(w, env!("CARGO_PKG_VERSION"))?;
    w.write_all(b",\"rules\":[").map_err(io_write_err)?;

    for (idx, (rule_id, desc)) in rules.iter().enumerate() {
        if idx > 0 {
            w.write_all(b",").map_err(io_write_err)?;
        }
        w.write_all(b"{\"id\":").map_err(io_write_err)?;
        write_json_str(w, rule_id)?;
        w.write_all(b",\"shortDescription\":{\"text\":")
            .map_err(io_write_err)?;
        write_json_str(w, desc)?;
        w.write_all(b"}}").map_err(io_write_err)?;
    }

    w.write_all(b"]}},\"results\":[").map_err(io_write_err)?;
    for (idx, f) in findings.iter().enumerate() {
        if idx > 0 {
            w.write_all(b",").map_err(io_write_err)?;
        }
        w.write_all(b"{\"ruleId\":").map_err(io_write_err)?;
        write_json_str(w, &f.rule_id)?;
        w.write_all(b",\"level\":").map_err(io_write_err)?;
        write_json_str(w, f.level)?;
        w.write_all(b",\"message\":{\"text\":")
            .map_err(io_write_err)?;
        write_json_str(w, &f.message)?;
        w.write_all(b"},\"locations\":[{\"physicalLocation\":{\"artifactLocation\":{\"uri\":")
            .map_err(io_write_err)?;
        write_json_str(w, &f.artifact_uri)?;
        write!(
            w,
            "}},\"region\":{{\"byteOffset\":{},\"byteLength\":{}}}}}}}],\"properties\":{{",
            f.byte_offset, f.byte_length
        )
        .map_err(io_write_err)?;

        let mut first_prop = true;
        let mut sep = |w: &mut W| -> Result<(), WalError> {
            if !first_prop {
                w.write_all(b",").map_err(io_write_err)?;
            }
            first_prop = false;
            Ok(())
        };

        if let Some(blk) = f.block {
            sep(w)?;
            write!(w, "\"block\":{blk}").map_err(io_write_err)?;
        }
        if let Some(boff) = f.block_offset {
            sep(w)?;
            write!(w, "\"block_offset\":{boff}").map_err(io_write_err)?;
        }
        if let Some(cls) = f.classification {
            sep(w)?;
            w.write_all(b"\"classification\":").map_err(io_write_err)?;
            write_json_str(w, cls)?;
        }
        if let Some(c) = f.stored_masked_crc {
            sep(w)?;
            write!(w, "\"stored_masked_crc\":\"0x{c:08x}\"").map_err(io_write_err)?;
        }
        if let Some(c) = f.expected_masked_crc {
            sep(w)?;
            write!(w, "\"expected_masked_crc\":\"0x{c:08x}\"").map_err(io_write_err)?;
        }
        if let Some(c) = f.expected_raw_crc {
            sep(w)?;
            write!(w, "\"expected_raw_crc\":\"0x{c:08x}\"").map_err(io_write_err)?;
        }
        if let Some(seq) = f.segment_seq {
            sep(w)?;
            write!(w, "\"segment_seq\":{seq}").map_err(io_write_err)?;
        }
        w.write_all(b"}}").map_err(io_write_err)?;
    }

    w.write_all(b"]").map_err(io_write_err)?;
    if let Some(t) = truncation {
        if t.omitted_findings > 0 {
            let notice = format!(
                "SARIF findings capped at {}; omitted {} additional findings (total {})",
                t.max_findings, t.omitted_findings, t.total_findings
            );
            w.write_all(b",\"invocations\":[{\"executionSuccessful\":true,\"toolExecutionNotifications\":[{\"descriptor\":{\"id\":\"SARIF_FINDINGS_TRUNCATED\"},\"level\":\"warning\",\"message\":{\"text\":")
                .map_err(io_write_err)?;
            write_json_str(w, &notice)?;
            w.write_all(b"}}]}]").map_err(io_write_err)?;
            write!(
                w,
                ",\"properties\":{{\"truncated\":true,\"max_findings\":{},\"total_findings\":{},\"omitted_findings\":{}}}",
                t.max_findings, t.total_findings, t.omitted_findings
            )
            .map_err(io_write_err)?;
        }
    }
    w.write_all(b"}]}\n").map_err(io_write_err)
}

/// Streams physical block inspection via [`FrameStreamReader`] and emits
/// deterministic SARIF 2.1.0 findings capped at [`MAX_SARIF_INSPECT_FINDINGS`],
/// keeping memory strictly bounded even on hostile 64 MiB inputs while reporting
/// exact `total_findings` and `omitted_findings` in `run.properties` and
/// `run.invocations` when truncated.
pub fn write_inspect_sarif<W: Write, R: Read>(
    w: &mut W,
    reader: R,
    block_size: usize,
    max_segment_bytes: usize,
    artifact_path: &str,
) -> Result<(), WalError> {
    write_inspect_sarif_with_limit(
        w,
        reader,
        block_size,
        max_segment_bytes,
        artifact_path,
        MAX_SARIF_INSPECT_FINDINGS,
    )
}

/// Streams physical block inspection via [`FrameStreamReader`] with an explicit
/// finding cap `max_findings`.
pub fn write_inspect_sarif_with_limit<W: Write, R: Read>(
    w: &mut W,
    reader: R,
    block_size: usize,
    max_segment_bytes: usize,
    artifact_path: &str,
    max_findings: usize,
) -> Result<(), WalError> {
    let uri = encode_sarif_artifact_uri(artifact_path);
    let mut frames = FrameStreamReader::new(reader, block_size, max_segment_bytes)?;
    let mut findings: Vec<SarifFinding> = Vec::new();
    let mut seen_rules: BTreeMap<&'static str, &'static str> = BTreeMap::new();
    let mut total_findings: usize = 0;

    while let Some(frame) = frames.next_frame()? {
        match frame {
            BorrowedFrame::Fragment {
                offset,
                block,
                block_offset,
                length,
                stored_masked_crc,
                computed_masked_crc,
                computed_raw_crc,
                crc_ok,
                ..
            } => {
                if !crc_ok {
                    let rule_id = ErrorCode::EFrameCrcMismatch.as_str();
                    total_findings = total_findings.saturating_add(1);
                    seen_rules
                        .entry(rule_id)
                        .or_insert_with(|| rule_description(rule_id));
                    if findings.len() < max_findings {
                        findings.push(SarifFinding {
                            rule_id: rule_id.to_string(),
                            rule_short_desc: rule_description(rule_id).to_string(),
                            level: "error",
                            message: format!(
                                "CRC32C mismatch: stored 0x{stored_masked_crc:08x} != computed 0x{computed_masked_crc:08x} (raw 0x{computed_raw_crc:08x})"
                            ),
                            artifact_uri: uri.clone(),
                            byte_offset: offset,
                            byte_length: HEADER_SIZE + length,
                            block: Some(block),
                            block_offset: Some(block_offset),
                            classification: None,
                            stored_masked_crc: Some(stored_masked_crc),
                            expected_masked_crc: Some(computed_masked_crc),
                            expected_raw_crc: Some(computed_raw_crc),
                            segment_seq: None,
                        });
                    }
                }
            }
            BorrowedFrame::Trailer {
                offset,
                block,
                block_offset,
                length,
                all_zero,
                partial_eof,
                ..
            } => {
                if !all_zero {
                    let rule_id = ErrorCode::EFrameNonzeroTrailer.as_str();
                    total_findings = total_findings.saturating_add(1);
                    seen_rules
                        .entry(rule_id)
                        .or_insert_with(|| rule_description(rule_id));
                    if findings.len() < max_findings {
                        findings.push(SarifFinding {
                            rule_id: rule_id.to_string(),
                            rule_short_desc: rule_description(rule_id).to_string(),
                            level: "error",
                            message: format!("non-zero byte in {length}-byte block trailer"),
                            artifact_uri: uri.clone(),
                            byte_offset: offset,
                            byte_length: length,
                            block: Some(block),
                            block_offset: Some(block_offset),
                            classification: None,
                            stored_masked_crc: None,
                            expected_masked_crc: None,
                            expected_raw_crc: None,
                            segment_seq: None,
                        });
                    }
                } else if partial_eof {
                    let rule_id = ErrorCode::TornPartialTrailerEof.as_str();
                    total_findings = total_findings.saturating_add(1);
                    seen_rules
                        .entry(rule_id)
                        .or_insert_with(|| rule_description(rule_id));
                    if findings.len() < max_findings {
                        findings.push(SarifFinding {
                            rule_id: rule_id.to_string(),
                            rule_short_desc: rule_description(rule_id).to_string(),
                            level: "warning",
                            message: format!("partial zero trailer at EOF ({length} bytes)"),
                            artifact_uri: uri.clone(),
                            byte_offset: offset,
                            byte_length: length,
                            block: Some(block),
                            block_offset: Some(block_offset),
                            classification: None,
                            stored_masked_crc: None,
                            expected_masked_crc: None,
                            expected_raw_crc: None,
                            segment_seq: None,
                        });
                    }
                }
            }
            BorrowedFrame::TruncatedHeader {
                offset,
                block,
                block_offset,
                available_bytes,
            } => {
                let rule_id = ErrorCode::TornHeaderEof.as_str();
                total_findings = total_findings.saturating_add(1);
                seen_rules
                    .entry(rule_id)
                    .or_insert_with(|| rule_description(rule_id));
                if findings.len() < max_findings {
                    findings.push(SarifFinding {
                        rule_id: rule_id.to_string(),
                        rule_short_desc: rule_description(rule_id).to_string(),
                        level: "warning",
                        message: format!(
                            "truncated fragment header at EOF ({available_bytes} of 7 bytes)"
                        ),
                        artifact_uri: uri.clone(),
                        byte_offset: offset,
                        byte_length: available_bytes,
                        block: Some(block),
                        block_offset: Some(block_offset),
                        classification: None,
                        stored_masked_crc: None,
                        expected_masked_crc: None,
                        expected_raw_crc: None,
                        segment_seq: None,
                    });
                }
            }
            BorrowedFrame::TruncatedPayload {
                offset,
                block,
                block_offset,
                declared_length,
                available_bytes,
                ..
            } => {
                let rule_id = ErrorCode::TornPayloadEof.as_str();
                total_findings = total_findings.saturating_add(1);
                seen_rules
                    .entry(rule_id)
                    .or_insert_with(|| rule_description(rule_id));
                if findings.len() < max_findings {
                    findings.push(SarifFinding {
                        rule_id: rule_id.to_string(),
                        rule_short_desc: rule_description(rule_id).to_string(),
                        level: "warning",
                        message: format!(
                            "truncated fragment payload at EOF (declared {declared_length} B, available {available_bytes} B)"
                        ),
                        artifact_uri: uri.clone(),
                        byte_offset: offset,
                        byte_length: HEADER_SIZE + available_bytes,
                        block: Some(block),
                        block_offset: Some(block_offset),
                        classification: None,
                        stored_masked_crc: None,
                        expected_masked_crc: None,
                        expected_raw_crc: None,
                        segment_seq: None,
                    });
                }
            }
            BorrowedFrame::Anomaly {
                kind,
                offset,
                block,
                block_offset,
                raw_type,
                length,
                all_zero_rest_of_block,
            } => {
                let (rule_id, level) = match kind {
                    AnomalyKind::ZeroType => {
                        if all_zero_rest_of_block == Some(true) && length == 0 {
                            (ErrorCode::TornZeroTailEof.as_str(), "note")
                        } else {
                            (ErrorCode::EFrameZeroType.as_str(), "error")
                        }
                    }
                    AnomalyKind::UnknownType => (ErrorCode::EFrameUnknownType.as_str(), "error"),
                    AnomalyKind::LengthExceedsBlock => {
                        (ErrorCode::EFrameLengthExceedsBlock.as_str(), "error")
                    }
                };
                total_findings = total_findings.saturating_add(1);
                seen_rules
                    .entry(rule_id)
                    .or_insert_with(|| rule_description(rule_id));
                if findings.len() < max_findings {
                    let msg = match kind {
                        AnomalyKind::ZeroType => {
                            if all_zero_rest_of_block == Some(true) && length == 0 {
                                "all-zero region encountered in block".to_string()
                            } else {
                                format!("invalid ZERO fragment anomaly (length={length})")
                            }
                        }
                        AnomalyKind::UnknownType => {
                            format!("unsupported fragment type 0x{raw_type:02x}")
                        }
                        AnomalyKind::LengthExceedsBlock => {
                            format!("fragment length {length} exceeds remaining block capacity")
                        }
                    };
                    findings.push(SarifFinding {
                        rule_id: rule_id.to_string(),
                        rule_short_desc: rule_description(rule_id).to_string(),
                        level,
                        message: msg,
                        artifact_uri: uri.clone(),
                        byte_offset: offset,
                        byte_length: HEADER_SIZE,
                        block: Some(block),
                        block_offset: Some(block_offset),
                        classification: None,
                        stored_masked_crc: None,
                        expected_masked_crc: None,
                        expected_raw_crc: None,
                        segment_seq: None,
                    });
                }
            }
        }
    }

    let omitted = total_findings.saturating_sub(findings.len());
    let truncation = if omitted > 0 {
        Some(SarifTruncation {
            max_findings,
            total_findings,
            omitted_findings: omitted,
        })
    } else {
        None
    };

    write_sarif_document_with_meta(w, &findings, &seen_rules, truncation)
}

pub fn write_recovery_sarif<W: Write>(
    w: &mut W,
    report: &RecoveryReport,
    artifact_path: &str,
) -> Result<(), WalError> {
    let uri = encode_sarif_artifact_uri(artifact_path);
    let mut findings = Vec::new();
    if let Some(ref sr) = report.stop_reason {
        let level = match report.classification {
            RecoveryClassification::Clean => "note",
            RecoveryClassification::TornTail => "warning",
            RecoveryClassification::CorruptTail | RecoveryClassification::CorruptInterior => {
                "error"
            }
        };
        let rule_id = sr.code.as_str();
        let byte_len = report
            .file_bytes
            .saturating_sub(sr.offset)
            .min(HEADER_SIZE)
            .max(usize::from(sr.offset < report.file_bytes));
        findings.push(SarifFinding {
            rule_id: rule_id.to_string(),
            rule_short_desc: rule_description(rule_id).to_string(),
            level,
            message: sr.detail.clone(),
            artifact_uri: uri,
            byte_offset: sr.offset,
            byte_length: byte_len,
            block: Some(sr.block),
            block_offset: Some(sr.block_offset),
            classification: Some(report.classification.as_str()),
            stored_masked_crc: sr.stored_masked_crc,
            expected_masked_crc: sr.expected_masked_crc,
            expected_raw_crc: sr.expected_raw_crc,
            segment_seq: None,
        });
    }
    write_sarif_document(w, &findings)
}

pub fn write_error_sarif<W: Write>(
    w: &mut W,
    err: &WalError,
    artifact_path: &str,
) -> Result<(), WalError> {
    let uri = encode_sarif_artifact_uri(artifact_path);
    let rule_id = err.code.as_str();
    let (offset, block, block_offset, sm, em, er) = match err.stop_reason {
        Some(ref sr) => (
            sr.offset,
            Some(sr.block),
            Some(sr.block_offset),
            sr.stored_masked_crc,
            sr.expected_masked_crc,
            sr.expected_raw_crc,
        ),
        None => (0, None, None, None, None, None),
    };
    let finding = SarifFinding {
        rule_id: rule_id.to_string(),
        rule_short_desc: rule_description(rule_id).to_string(),
        level: "error",
        message: err.detail.clone(),
        artifact_uri: uri,
        byte_offset: offset,
        byte_length: 0,
        block,
        block_offset,
        classification: err.classification.map(RecoveryClassification::as_str),
        stored_masked_crc: sm,
        expected_masked_crc: em,
        expected_raw_crc: er,
        segment_seq: None,
    };
    write_sarif_document(w, &[finding])
}

// =========================================================================
// Complete Fail-Closed `repair-dry-run` Decision Table
// =========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepairAction {
    None,
    Truncate,
    Refuse,
}

impl RepairAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Truncate => "truncate",
            Self::Refuse => "refuse",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairPlan {
    pub action: RepairAction,
    pub exit_code: u8,
    pub classification: Option<RecoveryClassification>,
    pub mode: RecoveryMode,
    pub original_bytes: usize,
    pub clean_prefix_bytes: usize,
    pub repaired_bytes: Option<usize>,
    pub dropped_bytes: usize,
    pub records_preserved: usize,
    pub post_repair_verified: bool,
    pub stop_reason: Option<StopReason>,
    pub error_code: Option<ErrorCode>,
    pub detail: String,
}

impl RepairPlan {
    pub fn refused_for_error(mode: RecoveryMode, original_bytes: usize, err: &WalError) -> Self {
        Self {
            action: RepairAction::Refuse,
            exit_code: err.code.exit_code(),
            classification: err.classification,
            mode,
            original_bytes,
            clean_prefix_bytes: err.clean_prefix_bytes.unwrap_or(0),
            repaired_bytes: None,
            dropped_bytes: 0,
            records_preserved: err.records_recovered.unwrap_or(0),
            post_repair_verified: false,
            stop_reason: err.stop_reason.as_deref().cloned(),
            error_code: Some(err.code),
            detail: err.detail.clone(),
        }
    }
}

/// Evaluates a WAL segment strictly read-only and returns the exact deterministic
/// repair plan across both `Strict` and `TolerateCorruptTail` modes.
///
/// Decision table:
/// - `Clean` -> `RepairAction::None` (exit `0`), `post_repair_verified = true`.
/// - `TornTail` -> `RepairAction::Truncate` (exit `4`), verifies `0..clean_prefix_bytes`
///   strictly through `WalRecordStream` to confirm `post_repair_verified = true`.
/// - `CorruptTail` (in EITHER `Strict` OR `TolerateCorruptTail`) ->
///   `RepairAction::Refuse` (exit `10`).
/// - `CorruptInterior` (in ANY mode) -> `RepairAction::Refuse` (exit `11`).
/// - Resource cap / I/O error -> `RepairAction::Refuse` (exit `2`).
pub fn analyze_repair_dry_run(schema: &Schema, wal: &[u8], mode: RecoveryMode) -> RepairPlan {
    let limits = StreamingLimits::for_schema(schema);
    if wal.len() > limits.max_segment_bytes {
        let err = WalError::new(
            ErrorCode::EIoSegmentTooLarge,
            format!(
                "segment size {} exceeds schema max_segment_bytes {}",
                wal.len(),
                limits.max_segment_bytes
            ),
        );
        return RepairPlan::refused_for_error(mode, wal.len(), &err);
    }

    let mut stream = match WalRecordStream::new(Cursor::new(wal), schema, mode, limits) {
        Ok(s) => s,
        Err(err) => return RepairPlan::refused_for_error(mode, wal.len(), &err),
    };

    let mut terminal_err = None;
    loop {
        match stream.next_borrowed_record() {
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(err) => {
                terminal_err = Some(err);
                break;
            }
        }
    }

    if let Some(ref err) = terminal_err {
        if err.classification.is_none() {
            return RepairPlan::refused_for_error(mode, wal.len(), err);
        }
    }

    let Some(summary) = stream.summary().cloned() else {
        let err = terminal_err.unwrap_or_else(|| {
            WalError::new(
                ErrorCode::EIoRead,
                "stream terminated without recovery summary",
            )
        });
        return RepairPlan::refused_for_error(mode, wal.len(), &err);
    };

    match summary.classification {
        RecoveryClassification::Clean => RepairPlan {
            action: RepairAction::None,
            exit_code: 0,
            classification: Some(RecoveryClassification::Clean),
            mode,
            original_bytes: summary.file_bytes,
            clean_prefix_bytes: summary.clean_prefix_bytes,
            repaired_bytes: Some(summary.file_bytes),
            dropped_bytes: 0,
            records_preserved: summary.records_recovered,
            post_repair_verified: true,
            stop_reason: None,
            error_code: None,
            detail: "segment is already clean; no repair needed".to_string(),
        },
        RecoveryClassification::TornTail => {
            let prefix = &wal[..summary.clean_prefix_bytes];
            let post_verified =
                verify_prefix_strict_clean(schema, prefix, summary.records_recovered);
            let dropped = summary
                .file_bytes
                .saturating_sub(summary.clean_prefix_bytes);
            RepairPlan {
                action: RepairAction::Truncate,
                exit_code: 4,
                classification: Some(RecoveryClassification::TornTail),
                mode,
                original_bytes: summary.file_bytes,
                clean_prefix_bytes: summary.clean_prefix_bytes,
                repaired_bytes: Some(summary.clean_prefix_bytes),
                dropped_bytes: dropped,
                records_preserved: summary.records_recovered,
                post_repair_verified: post_verified,
                stop_reason: summary.stop_reason,
                error_code: None,
                detail: format!(
                    "safe truncation to {} bytes would drop {dropped} torn tail bytes and preserve {} records",
                    summary.clean_prefix_bytes, summary.records_recovered
                ),
            }
        }
        RecoveryClassification::CorruptTail | RecoveryClassification::CorruptInterior => {
            #[cfg(feature = "mutants")]
            if crate::mutant::is_active(crate::mutant::Mutant::SkipRepairRefuseCorrupt) {
                let dropped = summary
                    .file_bytes
                    .saturating_sub(summary.clean_prefix_bytes);
                return RepairPlan {
                    action: RepairAction::Truncate,
                    exit_code: 4,
                    classification: Some(summary.classification),
                    mode,
                    original_bytes: summary.file_bytes,
                    clean_prefix_bytes: summary.clean_prefix_bytes,
                    repaired_bytes: Some(summary.clean_prefix_bytes),
                    dropped_bytes: dropped,
                    records_preserved: summary.records_recovered,
                    post_repair_verified: true,
                    stop_reason: summary.stop_reason,
                    error_code: None,
                    detail: "mutant: erroneously suggesting truncate on corrupt segment"
                        .to_string(),
                };
            }

            let exit_code = summary.classification.exit_code();
            let code = summary.stop_reason.as_ref().map(|s| s.code);
            let detail = match summary.stop_reason {
                Some(ref sr) => format!(
                    "refusing repair on {} ({}): {}",
                    summary.classification.as_str(),
                    sr.code,
                    sr.detail
                ),
                None => format!("refusing repair on {}", summary.classification.as_str()),
            };
            RepairPlan {
                action: RepairAction::Refuse,
                exit_code,
                classification: Some(summary.classification),
                mode,
                original_bytes: summary.file_bytes,
                clean_prefix_bytes: summary.clean_prefix_bytes,
                repaired_bytes: None,
                dropped_bytes: 0,
                records_preserved: summary.records_recovered,
                post_repair_verified: false,
                stop_reason: summary.stop_reason,
                error_code: code,
                detail,
            }
        }
    }
}

fn verify_prefix_strict_clean(schema: &Schema, prefix: &[u8], expected_records: usize) -> bool {
    let limits = StreamingLimits::for_schema(schema);
    let Ok(mut stream) =
        WalRecordStream::new(Cursor::new(prefix), schema, RecoveryMode::Strict, limits)
    else {
        return false;
    };
    loop {
        match stream.next_borrowed_record() {
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(_) => return false,
        }
    }
    stream.summary().is_some_and(|s| {
        s.classification == RecoveryClassification::Clean
            && s.clean_prefix_bytes == prefix.len()
            && s.records_recovered == expected_records
    })
}

pub fn write_repair_plan_json<W: Write>(w: &mut W, plan: &RepairPlan) -> Result<(), WalError> {
    write!(
        w,
        "{{\"action\":\"{}\",\"exit_code\":{},\"classification\":",
        plan.action.as_str(),
        plan.exit_code
    )
    .map_err(io_write_err)?;
    match plan.classification {
        Some(c) => write_json_str(w, c.as_str())?,
        None => w.write_all(b"null").map_err(io_write_err)?,
    }
    write!(
        w,
        ",\"mode\":\"{}\",\"original_bytes\":{},\"clean_prefix_bytes\":{},\"repaired_bytes\":",
        plan.mode.as_str(),
        plan.original_bytes,
        plan.clean_prefix_bytes
    )
    .map_err(io_write_err)?;
    match plan.repaired_bytes {
        Some(n) => write!(w, "{n}").map_err(io_write_err)?,
        None => w.write_all(b"null").map_err(io_write_err)?,
    }
    write!(
        w,
        ",\"dropped_bytes\":{},\"records_preserved\":{},\"post_repair_verified\":{},\"error_code\":",
        plan.dropped_bytes, plan.records_preserved, plan.post_repair_verified
    )
    .map_err(io_write_err)?;
    match plan.error_code {
        Some(c) => write_json_str(w, c.as_str())?,
        None => w.write_all(b"null").map_err(io_write_err)?,
    }
    w.write_all(b",\"detail\":").map_err(io_write_err)?;
    write_json_str(w, &plan.detail)?;
    w.write_all(b",\"stop_reason\":").map_err(io_write_err)?;
    write_stop_reason_opt_json(w, plan.stop_reason.as_ref())?;
    w.write_all(b"}\n").map_err(io_write_err)
}

pub fn write_repair_plan_sarif<W: Write>(
    w: &mut W,
    plan: &RepairPlan,
    artifact_path: &str,
) -> Result<(), WalError> {
    let uri = encode_sarif_artifact_uri(artifact_path);
    let mut findings = Vec::new();
    if let Some(ref sr) = plan.stop_reason {
        let level = match plan.action {
            RepairAction::None => "note",
            RepairAction::Truncate => "warning",
            RepairAction::Refuse => "error",
        };
        let rule_id = sr.code.as_str();
        let byte_len = plan
            .original_bytes
            .saturating_sub(sr.offset)
            .min(HEADER_SIZE)
            .max(usize::from(sr.offset < plan.original_bytes));
        findings.push(SarifFinding {
            rule_id: rule_id.to_string(),
            rule_short_desc: rule_description(rule_id).to_string(),
            level,
            message: plan.detail.clone(),
            artifact_uri: uri,
            byte_offset: sr.offset,
            byte_length: byte_len,
            block: Some(sr.block),
            block_offset: Some(sr.block_offset),
            classification: plan.classification.map(RecoveryClassification::as_str),
            stored_masked_crc: sr.stored_masked_crc,
            expected_masked_crc: sr.expected_masked_crc,
            expected_raw_crc: sr.expected_raw_crc,
            segment_seq: None,
        });
    } else if let Some(code) = plan.error_code {
        let rule_id = code.as_str();
        findings.push(SarifFinding {
            rule_id: rule_id.to_string(),
            rule_short_desc: rule_description(rule_id).to_string(),
            level: "error",
            message: plan.detail.clone(),
            artifact_uri: uri,
            byte_offset: 0,
            byte_length: 0,
            block: None,
            block_offset: None,
            classification: plan.classification.map(RecoveryClassification::as_str),
            stored_masked_crc: None,
            expected_masked_crc: None,
            expected_raw_crc: None,
            segment_seq: None,
        });
    }
    write_sarif_document(w, &findings)
}

// =========================================================================
// Lockstep Streaming WAL Diff Engine (Including Corrupt Inputs)
// =========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffKind {
    RecordTypeMismatch,
    FieldMismatch,
    OnlyLeft,
    OnlyRight,
    FramingOnlyDiff,
    ClassificationMismatch,
    StopReasonMismatch,
    PrefixLengthMismatch,
}

impl DiffKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RecordTypeMismatch => "DIFF_RECORD_TYPE_MISMATCH",
            Self::FieldMismatch => "DIFF_FIELD_MISMATCH",
            Self::OnlyLeft => "DIFF_ONLY_LEFT",
            Self::OnlyRight => "DIFF_ONLY_RIGHT",
            Self::FramingOnlyDiff => "DIFF_FRAMING_ONLY",
            Self::ClassificationMismatch => "DIFF_CLASSIFICATION_MISMATCH",
            Self::StopReasonMismatch => "DIFF_STOP_REASON_MISMATCH",
            Self::PrefixLengthMismatch => "DIFF_PREFIX_LENGTH_MISMATCH",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffEntry {
    pub kind: DiffKind,
    pub record_index: Option<usize>,
    pub left_offset: Option<usize>,
    pub right_offset: Option<usize>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffReport {
    pub equal: bool,
    pub logical_only: bool,
    pub mode: RecoveryMode,
    pub left_summary: StreamSummary,
    pub right_summary: StreamSummary,
    pub records_compared: usize,
    pub total_differences: usize,
    pub truncated_differences: usize,
    pub differences: Vec<DiffEntry>,
}

fn push_diff(
    differences: &mut Vec<DiffEntry>,
    total_differences: &mut usize,
    truncated_differences: &mut usize,
    entry: DiffEntry,
) {
    *total_differences += 1;
    if differences.len() < MAX_DIFF_ENTRIES {
        differences.push(entry);
    } else {
        *truncated_differences += 1;
    }
}

fn next_record_catching_corruption<R: Read>(
    stream: &mut WalRecordStream<'_, R>,
    done: &mut bool,
) -> Result<Option<DecodedRecord>, WalError> {
    if *done {
        return Ok(None);
    }
    match stream.next_borrowed_record() {
        Ok(Some(rec)) => Ok(Some(rec.into_owned())),
        Ok(None) => {
            *done = true;
            Ok(None)
        }
        Err(err) if err.classification.is_some() => {
            *done = true;
            Ok(None)
        }
        Err(err) => Err(err),
    }
}

/// Streams `left` and `right` WAL segments concurrently in bounded memory
/// (`O(block_size + max_record_bytes)` per side), comparing all recovered
/// prefix records as well as terminal classification, stop reason, and clean
/// prefix length.
pub fn diff_segments<R1: Read, R2: Read>(
    schema: &Schema,
    left: R1,
    right: R2,
    mode: RecoveryMode,
    logical_only: bool,
) -> Result<DiffReport, WalError> {
    let limits = StreamingLimits::for_schema(schema);
    let mut left_stream = WalRecordStream::new(left, schema, mode, limits)?;
    let mut right_stream = WalRecordStream::new(right, schema, mode, limits)?;

    let mut left_done = false;
    let mut right_done = false;
    let mut records_compared = 0usize;
    let mut total_differences = 0usize;
    let mut truncated_differences = 0usize;
    let mut differences = Vec::new();
    let mut rec_idx = 0usize;

    loop {
        let l_rec = next_record_catching_corruption(&mut left_stream, &mut left_done)?;
        let r_rec = next_record_catching_corruption(&mut right_stream, &mut right_done)?;

        match (l_rec, r_rec) {
            (Some(l), Some(r)) => {
                records_compared += 1;
                if l.tag != r.tag || l.record_name != r.record_name {
                    push_diff(
                        &mut differences,
                        &mut total_differences,
                        &mut truncated_differences,
                        DiffEntry {
                            kind: DiffKind::RecordTypeMismatch,
                            record_index: Some(rec_idx),
                            left_offset: Some(l.start_offset),
                            right_offset: Some(r.start_offset),
                            detail: format!(
                                "record #{rec_idx}: left '{}' (@{}) != right '{}' (@{})",
                                l.record_name, l.tag, r.record_name, r.tag
                            ),
                        },
                    );
                } else if l.fields != r.fields {
                    let first_field = l
                        .fields
                        .iter()
                        .zip(r.fields.iter())
                        .find(|(lf, rf)| lf != rf)
                        .map_or("unknown", |((name, _), _)| name.as_str());
                    push_diff(
                        &mut differences,
                        &mut total_differences,
                        &mut truncated_differences,
                        DiffEntry {
                            kind: DiffKind::FieldMismatch,
                            record_index: Some(rec_idx),
                            left_offset: Some(l.start_offset),
                            right_offset: Some(r.start_offset),
                            detail: format!(
                                "record #{rec_idx} ('{}'): field '{first_field}' differs",
                                l.record_name
                            ),
                        },
                    );
                } else if !logical_only
                    && (l.start_offset != r.start_offset
                        || l.end_offset != r.end_offset
                        || l.fragment_count != r.fragment_count)
                {
                    push_diff(
                        &mut differences,
                        &mut total_differences,
                        &mut truncated_differences,
                        DiffEntry {
                            kind: DiffKind::FramingOnlyDiff,
                            record_index: Some(rec_idx),
                            left_offset: Some(l.start_offset),
                            right_offset: Some(r.start_offset),
                            detail: format!(
                                "record #{rec_idx} ('{}'): framing differs (left {}..{} {} frags vs right {}..{} {} frags)",
                                l.record_name,
                                l.start_offset,
                                l.end_offset,
                                l.fragment_count,
                                r.start_offset,
                                r.end_offset,
                                r.fragment_count
                            ),
                        },
                    );
                }
                rec_idx += 1;
            }
            (Some(l), None) => {
                push_diff(
                    &mut differences,
                    &mut total_differences,
                    &mut truncated_differences,
                    DiffEntry {
                        kind: DiffKind::OnlyLeft,
                        record_index: Some(rec_idx),
                        left_offset: Some(l.start_offset),
                        right_offset: None,
                        detail: format!(
                            "record #{rec_idx} ('{}') exists only in left segment",
                            l.record_name
                        ),
                    },
                );
                rec_idx += 1;
            }
            (None, Some(r)) => {
                push_diff(
                    &mut differences,
                    &mut total_differences,
                    &mut truncated_differences,
                    DiffEntry {
                        kind: DiffKind::OnlyRight,
                        record_index: Some(rec_idx),
                        left_offset: None,
                        right_offset: Some(r.start_offset),
                        detail: format!(
                            "record #{rec_idx} ('{}') exists only in right segment",
                            r.record_name
                        ),
                    },
                );
                rec_idx += 1;
            }
            (None, None) => break,
        }
    }

    let left_summary = left_stream
        .summary()
        .cloned()
        .ok_or_else(|| WalError::new(ErrorCode::EIoRead, "left stream ended without summary"))?;
    let right_summary = right_stream
        .summary()
        .cloned()
        .ok_or_else(|| WalError::new(ErrorCode::EIoRead, "right stream ended without summary"))?;

    if left_summary.classification != right_summary.classification {
        push_diff(
            &mut differences,
            &mut total_differences,
            &mut truncated_differences,
            DiffEntry {
                kind: DiffKind::ClassificationMismatch,
                record_index: None,
                left_offset: left_summary.stop_reason.as_ref().map(|s| s.offset),
                right_offset: right_summary.stop_reason.as_ref().map(|s| s.offset),
                detail: format!(
                    "classification differs: left={} vs right={}",
                    left_summary.classification.as_str(),
                    right_summary.classification.as_str()
                ),
            },
        );
    }

    let l_code = left_summary.stop_reason.as_ref().map(|s| s.code);
    let r_code = right_summary.stop_reason.as_ref().map(|s| s.code);
    let l_off = left_summary.stop_reason.as_ref().map(|s| s.offset);
    let r_off = right_summary.stop_reason.as_ref().map(|s| s.offset);
    if l_code != r_code || (!logical_only && l_off != r_off) {
        push_diff(
            &mut differences,
            &mut total_differences,
            &mut truncated_differences,
            DiffEntry {
                kind: DiffKind::StopReasonMismatch,
                record_index: None,
                left_offset: l_off,
                right_offset: r_off,
                detail: format!(
                    "stop reason differs: left=({:?}, {:?}) vs right=({:?}, {:?})",
                    l_code.map(ErrorCode::as_str),
                    l_off,
                    r_code.map(ErrorCode::as_str),
                    r_off
                ),
            },
        );
    }

    if !logical_only && left_summary.clean_prefix_bytes != right_summary.clean_prefix_bytes {
        push_diff(
            &mut differences,
            &mut total_differences,
            &mut truncated_differences,
            DiffEntry {
                kind: DiffKind::PrefixLengthMismatch,
                record_index: None,
                left_offset: Some(left_summary.clean_prefix_bytes),
                right_offset: Some(right_summary.clean_prefix_bytes),
                detail: format!(
                    "clean_prefix_bytes differs: left={} vs right={}",
                    left_summary.clean_prefix_bytes, right_summary.clean_prefix_bytes
                ),
            },
        );
    }

    Ok(DiffReport {
        equal: total_differences == 0,
        logical_only,
        mode,
        left_summary,
        right_summary,
        records_compared,
        total_differences,
        truncated_differences,
        differences,
    })
}

fn write_stop_reason_opt_json<W: Write>(
    w: &mut W,
    sr_opt: Option<&StopReason>,
) -> Result<(), WalError> {
    match sr_opt {
        None => w.write_all(b"null").map_err(io_write_err),
        Some(sr) => {
            write!(
                w,
                "{{\"code\":\"{}\",\"offset\":{},\"block\":{},\"block_offset\":{},\"detail\":",
                sr.code.as_str(),
                sr.offset,
                sr.block,
                sr.block_offset
            )
            .map_err(io_write_err)?;
            write_json_str(w, &sr.detail)?;
            if let Some(c) = sr.stored_masked_crc {
                write!(w, ",\"stored_masked_crc\":\"0x{c:08x}\"").map_err(io_write_err)?;
            }
            if let Some(c) = sr.expected_masked_crc {
                write!(w, ",\"expected_masked_crc\":\"0x{c:08x}\"").map_err(io_write_err)?;
            }
            if let Some(c) = sr.expected_raw_crc {
                write!(w, ",\"expected_raw_crc\":\"0x{c:08x}\"").map_err(io_write_err)?;
            }
            w.write_all(b"}").map_err(io_write_err)
        }
    }
}

fn write_stream_summary_json<W: Write>(w: &mut W, s: &StreamSummary) -> Result<(), WalError> {
    write!(
        w,
        "{{\"classification\":\"{}\",\"file_bytes\":{},\"clean_prefix_bytes\":{},\"records_recovered\":{},\"fragments_read\":{},\"trailer_zero_bytes\":{},\"stop_reason\":",
        s.classification.as_str(),
        s.file_bytes,
        s.clean_prefix_bytes,
        s.records_recovered,
        s.fragments_read,
        s.trailer_zero_bytes
    )
    .map_err(io_write_err)?;
    write_stop_reason_opt_json(w, s.stop_reason.as_ref())?;
    w.write_all(b"}").map_err(io_write_err)
}

pub fn write_diff_report_json<W: Write>(w: &mut W, report: &DiffReport) -> Result<(), WalError> {
    write!(
        w,
        "{{\"equal\":{},\"logical_only\":{},\"mode\":\"{}\",\"records_compared\":{},\"total_differences\":{},\"truncated_differences\":{},\"left\":",
        report.equal,
        report.logical_only,
        report.mode.as_str(),
        report.records_compared,
        report.total_differences,
        report.truncated_differences
    )
    .map_err(io_write_err)?;
    write_stream_summary_json(w, &report.left_summary)?;
    w.write_all(b",\"right\":").map_err(io_write_err)?;
    write_stream_summary_json(w, &report.right_summary)?;
    w.write_all(b",\"differences\":[").map_err(io_write_err)?;
    for (idx, d) in report.differences.iter().enumerate() {
        if idx > 0 {
            w.write_all(b",").map_err(io_write_err)?;
        }
        write!(w, "{{\"kind\":\"{}\",\"record_index\":", d.kind.as_str()).map_err(io_write_err)?;
        match d.record_index {
            Some(n) => write!(w, "{n}").map_err(io_write_err)?,
            None => w.write_all(b"null").map_err(io_write_err)?,
        }
        w.write_all(b",\"left_offset\":").map_err(io_write_err)?;
        match d.left_offset {
            Some(n) => write!(w, "{n}").map_err(io_write_err)?,
            None => w.write_all(b"null").map_err(io_write_err)?,
        }
        w.write_all(b",\"right_offset\":").map_err(io_write_err)?;
        match d.right_offset {
            Some(n) => write!(w, "{n}").map_err(io_write_err)?,
            None => w.write_all(b"null").map_err(io_write_err)?,
        }
        w.write_all(b",\"detail\":").map_err(io_write_err)?;
        write_json_str(w, &d.detail)?;
        w.write_all(b"}").map_err(io_write_err)?;
    }
    w.write_all(b"]}\n").map_err(io_write_err)
}

pub fn write_diff_report_sarif<W: Write>(
    w: &mut W,
    report: &DiffReport,
    left_path: &str,
    right_path: &str,
) -> Result<(), WalError> {
    let left_uri = encode_sarif_artifact_uri(left_path);
    let right_uri = encode_sarif_artifact_uri(right_path);
    let bs = report.left_summary.block_size.max(1);

    let mut findings = Vec::with_capacity(report.differences.len());
    for d in &report.differences {
        let (uri, off) = match (d.kind, d.left_offset, d.right_offset) {
            (DiffKind::OnlyRight, _, Some(ro)) => (right_uri.clone(), ro),
            (_, Some(lo), _) => (left_uri.clone(), lo),
            (_, None, Some(ro)) => (right_uri.clone(), ro),
            (_, None, None) => (left_uri.clone(), 0),
        };
        let rule_id = d.kind.as_str();
        let level = match d.kind {
            DiffKind::FramingOnlyDiff => "note",
            _ => "warning",
        };
        findings.push(SarifFinding {
            rule_id: rule_id.to_string(),
            rule_short_desc: rule_description(rule_id).to_string(),
            level,
            message: d.detail.clone(),
            artifact_uri: uri,
            byte_offset: off,
            byte_length: 1,
            block: Some(off / bs),
            block_offset: Some(off % bs),
            classification: None,
            stored_masked_crc: None,
            expected_masked_crc: None,
            expected_raw_crc: None,
            segment_seq: None,
        });
    }

    let truncation = if report.truncated_differences > 0 {
        Some(SarifTruncation {
            max_findings: MAX_DIFF_ENTRIES,
            total_findings: report.total_differences,
            omitted_findings: report.truncated_differences,
        })
    } else {
        None
    };

    write_sarif_document_with_meta(w, &findings, &BTreeMap::new(), truncation)
}

// =========================================================================
// Multi-Segment Set Inspection & Compaction Emitters
// =========================================================================

pub fn write_segment_set_json<W: Write>(
    w: &mut W,
    insp: &SegmentSetInspection,
) -> Result<(), WalError> {
    write!(
        w,
        "{{\"manifest_present\":{},\"manifest_valid\":{},\"lock_present\":{},\"set_id\":",
        insp.manifest_present, insp.manifest_valid, insp.lock_present
    )
    .map_err(io_write_err)?;
    match insp.set_id {
        Some(v) => write!(w, "{v}").map_err(io_write_err)?,
        None => w.write_all(b"null").map_err(io_write_err)?,
    }
    w.write_all(b",\"epoch\":").map_err(io_write_err)?;
    match insp.epoch {
        Some(v) => write!(w, "{v}").map_err(io_write_err)?,
        None => w.write_all(b"null").map_err(io_write_err)?,
    }
    w.write_all(b",\"next_lsn\":").map_err(io_write_err)?;
    match insp.next_lsn {
        Some(v) => write!(w, "{v}").map_err(io_write_err)?,
        None => w.write_all(b"null").map_err(io_write_err)?,
    }
    w.write_all(b",\"next_seq\":").map_err(io_write_err)?;
    match insp.next_seq {
        Some(v) => write!(w, "{v}").map_err(io_write_err)?,
        None => w.write_all(b"null").map_err(io_write_err)?,
    }
    w.write_all(b",\"segments\":[").map_err(io_write_err)?;
    for (idx, seg) in insp.segments.iter().enumerate() {
        if idx > 0 {
            w.write_all(b",").map_err(io_write_err)?;
        }
        write!(w, "{{\"seq\":{},\"filename\":", seg.seq).map_err(io_write_err)?;
        write_json_str(w, &seg.filename)?;
        write!(
            w,
            ",\"state\":\"{}\",\"base_lsn\":{},\"expected_record_count\":{},\"expected_file_bytes\":{},\"expected_crc32c\":\"0x{:08x}\",\"on_disk_bytes\":",
            seg.state.as_str(),
            seg.base_lsn,
            seg.expected_record_count,
            seg.expected_file_bytes,
            seg.expected_crc32c
        )
        .map_err(io_write_err)?;
        match seg.on_disk_bytes {
            Some(v) => write!(w, "{v}").map_err(io_write_err)?,
            None => w.write_all(b"null").map_err(io_write_err)?,
        }
        write!(
            w,
            ",\"uncommitted_tail_bytes\":{},\"actual_crc32c\":",
            seg.uncommitted_tail_bytes
        )
        .map_err(io_write_err)?;
        match seg.actual_crc32c {
            Some(c) => write!(w, "\"0x{c:08x}\"").map_err(io_write_err)?,
            None => w.write_all(b"null").map_err(io_write_err)?,
        }
        w.write_all(b",\"summary\":").map_err(io_write_err)?;
        match seg.summary {
            Some(ref s) => write_stream_summary_json(w, s)?,
            None => w.write_all(b"null").map_err(io_write_err)?,
        }
        w.write_all(b"}").map_err(io_write_err)?;
    }

    w.write_all(b"],\"orphan_files\":[").map_err(io_write_err)?;
    for (idx, name) in insp.orphan_files.iter().enumerate() {
        if idx > 0 {
            w.write_all(b",").map_err(io_write_err)?;
        }
        write_json_str(w, name)?;
    }

    w.write_all(b"],\"quarantined_files\":[")
        .map_err(io_write_err)?;
    for (idx, name) in insp.quarantined_files.iter().enumerate() {
        if idx > 0 {
            w.write_all(b",").map_err(io_write_err)?;
        }
        write_json_str(w, name)?;
    }

    w.write_all(b"],\"findings\":[").map_err(io_write_err)?;
    for (idx, f) in insp.findings.iter().enumerate() {
        if idx > 0 {
            w.write_all(b",").map_err(io_write_err)?;
        }
        write!(w, "{{\"code\":\"{}\",\"segment_seq\":", f.code.as_str()).map_err(io_write_err)?;
        match f.segment_seq {
            Some(seq) => write!(w, "{seq}").map_err(io_write_err)?,
            None => w.write_all(b"null").map_err(io_write_err)?,
        }
        w.write_all(b",\"filename\":").map_err(io_write_err)?;
        match f.filename {
            Some(ref name) => write_json_str(w, name)?,
            None => w.write_all(b"null").map_err(io_write_err)?,
        }
        write!(
            w,
            ",\"offset\":{},\"block\":{},\"block_offset\":{},\"detail\":",
            f.offset, f.block, f.block_offset
        )
        .map_err(io_write_err)?;
        write_json_str(w, &f.detail)?;
        w.write_all(b"}").map_err(io_write_err)?;
    }

    w.write_all(b"]}\n").map_err(io_write_err)
}

pub fn write_segment_set_sarif<W: Write>(
    w: &mut W,
    insp: &SegmentSetInspection,
) -> Result<(), WalError> {
    let mut findings = Vec::with_capacity(insp.findings.len());
    for f in &insp.findings {
        let rule_id = f.code.as_str();
        let artifact_rel = f.filename.as_deref().unwrap_or("MANIFEST.walset");
        findings.push(SarifFinding {
            rule_id: rule_id.to_string(),
            rule_short_desc: rule_description(rule_id).to_string(),
            level: "error",
            message: f.detail.clone(),
            artifact_uri: encode_sarif_artifact_uri(artifact_rel),
            byte_offset: f.offset,
            byte_length: 1,
            block: Some(f.block),
            block_offset: Some(f.block_offset),
            classification: None,
            stored_masked_crc: f.stored_masked_crc,
            expected_masked_crc: f.expected_masked_crc,
            expected_raw_crc: f.expected_raw_crc,
            segment_seq: f.segment_seq,
        });
    }
    write_sarif_document(w, &findings)
}

pub fn write_compaction_report_json<W: Write>(
    w: &mut W,
    report: &CompactionReport,
) -> Result<(), WalError> {
    write!(
        w,
        "{{\"dry_run\":{},\"applied\":{},\"mode\":\"{}\",\"compact_before_lsn\":{},\"new_epoch\":{},\"next_lsn\":{},\"new_first_lsn\":",
        report.dry_run,
        report.applied,
        report.plan.mode.as_str(),
        report.plan.compact_before_lsn,
        report.new_epoch,
        report.next_lsn
    )
    .map_err(io_write_err)?;
    match report.new_first_lsn {
        Some(v) => write!(w, "{v}").map_err(io_write_err)?,
        None => w.write_all(b"null").map_err(io_write_err)?,
    }
    write!(
        w,
        ",\"records_removed\":{},\"records_kept\":{},\"bytes_reclaimed_estimate\":{},\"obsolete_segments\":[",
        report.plan.records_removed,
        report.plan.records_kept,
        report.plan.bytes_reclaimed_estimate
    )
    .map_err(io_write_err)?;
    for (idx, name) in report.plan.obsolete_segments.iter().enumerate() {
        if idx > 0 {
            w.write_all(b",").map_err(io_write_err)?;
        }
        write_json_str(w, name)?;
    }
    w.write_all(b"],\"rewritten_segment\":")
        .map_err(io_write_err)?;
    match report.plan.rewritten_segment {
        Some(ref name) => write_json_str(w, name)?,
        None => w.write_all(b"null").map_err(io_write_err)?,
    }
    w.write_all(b",\"created_boundary_file\":")
        .map_err(io_write_err)?;
    match report.created_boundary_file {
        Some(ref name) => write_json_str(w, name)?,
        None => w.write_all(b"null").map_err(io_write_err)?,
    }
    w.write_all(b",\"removed_files\":[").map_err(io_write_err)?;
    for (idx, name) in report.removed_files.iter().enumerate() {
        if idx > 0 {
            w.write_all(b",").map_err(io_write_err)?;
        }
        write_json_str(w, name)?;
    }
    w.write_all(b"],\"quarantined_files\":[")
        .map_err(io_write_err)?;
    for (idx, name) in report.quarantined_files.iter().enumerate() {
        if idx > 0 {
            w.write_all(b",").map_err(io_write_err)?;
        }
        write_json_str(w, name)?;
    }
    w.write_all(b"]}\n").map_err(io_write_err)
}
