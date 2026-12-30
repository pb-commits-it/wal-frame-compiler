//! Zero-copy streaming WAL frame reader and fail-closed bounded-memory record iterator.
//!
//! # Memory Model
//!
//! Both [`FrameStreamReader`] and [`WalRecordStream`] read through a single fixed-capacity
//! block window (`block_size <= 64 KiB`). [`WalRecordStream`] additionally maintains one
//! reusable logical reassembly buffer capped strictly at `limits.max_record_bytes`
//! (`<= 16 MiB`). Memory usage is independent of total segment length.
//!
//! # Fail-Closed Iteration & Atomicity
//!
//! [`WalRecordStream`] and [`OwnedWalRecordIter`] surface any `CorruptTail`,
//! `CorruptInterior`, resource-cap, or I/O fault as a terminal `Err(WalError)`, immediately
//! poison the stream, and yield zero further records on subsequent calls.
//!
//! Streaming yields each valid prefix record as soon as its terminal fragment completes,
//! before later bytes in the segment are read. Callers requiring all-or-nothing atomic
//! delivery before applying side effects MUST either:
//! 1. Stage applied records into a rollbackable transaction and abort if iteration returns
//!    `Err`, or
//! 2. Perform a bounded two-pass streaming scan: Pass 1 drains the stream via
//!    [`WalRecordStream::next_borrowed_record`] with zero side effects to confirm
//!    `Clean` or `TornTail`, and Pass 2 streams the verified records to the consumer.

use std::io::{self, Read};

use crate::codec::{DecodedLogical, FieldValue};
use crate::crc32c::{crc32c_with_type, mask_crc};
use crate::error::{ErrorCode, WalError};
use crate::framing::{
    is_valid_block_size, AnomalyKind, FragmentType, FrameInspection, HEADER_SIZE,
    MAX_SEGMENT_HARD_CAP,
};
use crate::recovery::{
    DecodedRecord, RecoveryClassification, RecoveryMode, StopReason,
    MAX_DECODED_FIELDS_PER_SEGMENT, MAX_RECORDS_PER_SEGMENT,
};
use crate::schema::{FieldType, Schema, MAX_MAX_RECORD_BYTES, MIN_MAX_RECORD_BYTES};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BorrowedFieldValue<'a> {
    Bool(bool),
    U8(u8),
    U16(u16),
    U32(u32),
    U64(u64),
    I64(i64),
    Bytes(&'a [u8]),
    Utf8(&'a str),
}

impl BorrowedFieldValue<'_> {
    pub fn into_owned(&self) -> FieldValue {
        match self {
            Self::Bool(b) => FieldValue::Bool(*b),
            Self::U8(v) => FieldValue::U8(*v),
            Self::U16(v) => FieldValue::U16(*v),
            Self::U32(v) => FieldValue::U32(*v),
            Self::U64(v) => FieldValue::U64(*v),
            Self::I64(v) => FieldValue::I64(*v),
            Self::Bytes(b) => {
                let mut v = Vec::new();
                v.reserve_exact(b.len());
                v.extend_from_slice(b);
                FieldValue::Bytes(v)
            }
            Self::Utf8(s) => {
                let mut owned = String::new();
                owned.reserve_exact(s.len());
                owned.push_str(s);
                FieldValue::Utf8(owned)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BorrowedLogical<'a> {
    pub record_name: &'a str,
    pub tag: u8,
    pub fields: Vec<(&'a str, BorrowedFieldValue<'a>)>,
}

impl BorrowedLogical<'_> {
    pub fn into_owned(&self) -> DecodedLogical {
        let mut record_name = String::new();
        record_name.reserve_exact(self.record_name.len());
        record_name.push_str(self.record_name);

        let mut fields = Vec::new();
        fields.reserve_exact(self.fields.len());
        for (name, val) in &self.fields {
            let mut fname = String::new();
            fname.reserve_exact(name.len());
            fname.push_str(name);
            fields.push((fname, val.into_owned()));
        }

        DecodedLogical {
            record_name,
            tag: self.tag,
            fields,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BorrowedRecord<'a> {
    pub index: usize,
    pub start_offset: usize,
    pub end_offset: usize,
    pub fragment_count: usize,
    pub record_name: &'a str,
    pub tag: u8,
    pub fields: Vec<(&'a str, BorrowedFieldValue<'a>)>,
}

impl BorrowedRecord<'_> {
    pub fn into_owned(&self) -> DecodedRecord {
        let mut record_name = String::new();
        record_name.reserve_exact(self.record_name.len());
        record_name.push_str(self.record_name);

        let mut fields = Vec::new();
        fields.reserve_exact(self.fields.len());
        for (name, val) in &self.fields {
            let mut fname = String::new();
            fname.reserve_exact(name.len());
            fname.push_str(name);
            fields.push((fname, val.into_owned()));
        }

        DecodedRecord {
            index: self.index,
            start_offset: self.start_offset,
            end_offset: self.end_offset,
            fragment_count: self.fragment_count,
            record_name,
            tag: self.tag,
            fields,
        }
    }
}

/// Zero-copy canonical logical decoder matching `decode_logical_record` precedence
/// steps 1..=7 without copying `Bytes` or `Utf8` payloads out of `bytes`.
pub fn decode_logical_borrowed<'a>(
    schema: &'a Schema,
    bytes: &'a [u8],
) -> Result<BorrowedLogical<'a>, WalError> {
    decode_logical_borrowed_with_field_cap(schema, bytes, 0, usize::MAX)
}

pub(crate) fn decode_logical_borrowed_with_field_cap<'a>(
    schema: &'a Schema,
    bytes: &'a [u8],
    total_decoded_fields: usize,
    max_decoded_fields: usize,
) -> Result<BorrowedLogical<'a>, WalError> {
    // Step 1: len < 4
    let hdr = bytes.get(0..4).ok_or_else(|| {
        WalError::new(
            ErrorCode::ECodecTruncated,
            format!(
                "logical record shorter than 4-byte envelope ({} B)",
                bytes.len()
            ),
        )
    })?;

    // Step 2: schema_version != schema.version
    let ver = u16::from_le_bytes([hdr[0], hdr[1]]);
    if ver != schema.version {
        return Err(WalError::new(
            ErrorCode::ECodecVersionMismatch,
            format!(
                "schema version mismatch: expected {}, got {ver}",
                schema.version
            ),
        ));
    }

    // Step 3: record_tag unknown
    let tag = hdr[2];
    let rdef = schema.record_by_tag(tag).ok_or_else(|| {
        WalError::new(
            ErrorCode::ECodecUnknownTag,
            format!("unknown record tag {tag}"),
        )
    })?;

    // Step 4: flags != 0x00
    let flags = hdr[3];
    if flags != 0 {
        return Err(WalError::new(
            ErrorCode::ECodecReservedFlags,
            format!("non-zero reserved flags byte 0x{flags:02x}"),
        ));
    }

    // Step 5: pre-allocation decoded-field cap check
    let check_field_cap = {
        #[cfg(feature = "mutants")]
        {
            !crate::mutant::is_active(crate::mutant::Mutant::SkipDecodedFieldCap)
        }
        #[cfg(not(feature = "mutants"))]
        {
            true
        }
    };
    if check_field_cap
        && total_decoded_fields
            .checked_add(rdef.fields.len())
            .is_none_or(|n| n > max_decoded_fields)
    {
        return Err(WalError::new(
            ErrorCode::EIoTooManyFields,
            format!(
                "decoded fields would exceed cap {max_decoded_fields} (current {total_decoded_fields} + {})",
                rdef.fields.len()
            ),
        ));
    }

    // Step 6: exact-capacity trusted schema field descriptor Vec allocation (<= 64) and zero-copy decode
    let mut fields: Vec<(&'a str, BorrowedFieldValue<'a>)> = Vec::new();
    fields.reserve_exact(rdef.fields.len());
    let mut cursor: usize = 4;

    for fdef in &rdef.fields {
        let val = match fdef.ty {
            FieldType::Bool => {
                let b = *bytes.get(cursor).ok_or_else(|| {
                    WalError::new(ErrorCode::ECodecTruncated, "truncated bool field")
                })?;
                cursor = cursor
                    .checked_add(1)
                    .ok_or_else(|| WalError::new(ErrorCode::ECodecTruncated, "cursor overflow"))?;
                match b {
                    0 => BorrowedFieldValue::Bool(false),
                    1 => BorrowedFieldValue::Bool(true),
                    other => {
                        return Err(WalError::new(
                            ErrorCode::ECodecInvalidBool,
                            format!("invalid bool byte 0x{other:02x} for field '{}'", fdef.name),
                        ));
                    }
                }
            }
            FieldType::U8 => {
                let v = *bytes.get(cursor).ok_or_else(|| {
                    WalError::new(ErrorCode::ECodecTruncated, "truncated u8 field")
                })?;
                cursor = cursor
                    .checked_add(1)
                    .ok_or_else(|| WalError::new(ErrorCode::ECodecTruncated, "cursor overflow"))?;
                BorrowedFieldValue::U8(v)
            }
            FieldType::U16 => {
                let end = cursor
                    .checked_add(2)
                    .ok_or_else(|| WalError::new(ErrorCode::ECodecTruncated, "cursor overflow"))?;
                let sl = bytes.get(cursor..end).ok_or_else(|| {
                    WalError::new(ErrorCode::ECodecTruncated, "truncated u16 field")
                })?;
                cursor = end;
                BorrowedFieldValue::U16(u16::from_le_bytes([sl[0], sl[1]]))
            }
            FieldType::U32 => {
                let end = cursor
                    .checked_add(4)
                    .ok_or_else(|| WalError::new(ErrorCode::ECodecTruncated, "cursor overflow"))?;
                let sl = bytes.get(cursor..end).ok_or_else(|| {
                    WalError::new(ErrorCode::ECodecTruncated, "truncated u32 field")
                })?;
                cursor = end;
                BorrowedFieldValue::U32(u32::from_le_bytes([sl[0], sl[1], sl[2], sl[3]]))
            }
            FieldType::U64 => {
                let end = cursor
                    .checked_add(8)
                    .ok_or_else(|| WalError::new(ErrorCode::ECodecTruncated, "cursor overflow"))?;
                let sl = bytes.get(cursor..end).ok_or_else(|| {
                    WalError::new(ErrorCode::ECodecTruncated, "truncated u64 field")
                })?;
                cursor = end;
                BorrowedFieldValue::U64(u64::from_le_bytes([
                    sl[0], sl[1], sl[2], sl[3], sl[4], sl[5], sl[6], sl[7],
                ]))
            }
            FieldType::I64 => {
                let end = cursor
                    .checked_add(8)
                    .ok_or_else(|| WalError::new(ErrorCode::ECodecTruncated, "cursor overflow"))?;
                let sl = bytes.get(cursor..end).ok_or_else(|| {
                    WalError::new(ErrorCode::ECodecTruncated, "truncated i64 field")
                })?;
                cursor = end;
                BorrowedFieldValue::I64(i64::from_le_bytes([
                    sl[0], sl[1], sl[2], sl[3], sl[4], sl[5], sl[6], sl[7],
                ]))
            }
            FieldType::Bytes { max } | FieldType::Utf8 { max } => {
                let len_end = cursor
                    .checked_add(4)
                    .ok_or_else(|| WalError::new(ErrorCode::ECodecTruncated, "cursor overflow"))?;
                let len_sl = bytes.get(cursor..len_end).ok_or_else(|| {
                    WalError::new(ErrorCode::ECodecTruncated, "truncated varlen prefix")
                })?;
                let len_u32 = u32::from_le_bytes([len_sl[0], len_sl[1], len_sl[2], len_sl[3]]);
                let declared_len = usize::try_from(len_u32).map_err(|_| {
                    WalError::new(
                        ErrorCode::ECodecFieldTooLarge,
                        format!("field '{}' length {len_u32} exceeds usize", fdef.name),
                    )
                })?;

                #[cfg(feature = "mutants")]
                {
                    if crate::mutant::is_active(crate::mutant::Mutant::UntrustedPrealloc) {
                        let prealloc = Vec::<u8>::with_capacity(declared_len);
                        let _ = std::hint::black_box(prealloc);
                    }
                }

                if declared_len > max {
                    return Err(WalError::new(
                        ErrorCode::ECodecFieldTooLarge,
                        format!(
                            "field '{}' declared length {declared_len} exceeds max {max}",
                            fdef.name
                        ),
                    ));
                }
                let val_end = len_end
                    .checked_add(declared_len)
                    .ok_or_else(|| WalError::new(ErrorCode::ECodecTruncated, "length overflow"))?;
                let val_sl = bytes.get(len_end..val_end).ok_or_else(|| {
                    WalError::new(
                        ErrorCode::ECodecTruncated,
                        format!(
                            "field '{}' declared {declared_len} bytes exceeds remaining",
                            fdef.name
                        ),
                    )
                })?;
                cursor = val_end;

                match fdef.ty {
                    FieldType::Bytes { .. } => BorrowedFieldValue::Bytes(val_sl),
                    FieldType::Utf8 { .. } => {
                        let s = std::str::from_utf8(val_sl).map_err(|_| {
                            WalError::new(
                                ErrorCode::ECodecInvalidUtf8,
                                format!("invalid UTF-8 in field '{}'", fdef.name),
                            )
                        })?;
                        BorrowedFieldValue::Utf8(s)
                    }
                    _ => unreachable!(),
                }
            }
        };

        fields.push((fdef.name.as_str(), val));
    }

    // Step 7: unconsumed trailing bytes
    if cursor < bytes.len() {
        return Err(WalError::new(
            ErrorCode::ECodecTrailingBytes,
            format!(
                "{} unconsumed trailing bytes in record '{}'",
                bytes.len() - cursor,
                rdef.name
            ),
        ));
    }

    Ok(BorrowedLogical {
        record_name: rdef.name.as_str(),
        tag: rdef.tag,
        fields,
    })
}

/// Bounded resource limits for streaming recovery.
///
/// No separate fragment-count cap is imposed: every physical fragment occupies at least
/// `HEADER_SIZE` (7) bytes on the wire and empty `MIDDLE` fragments add 0 bytes to
/// reassembly, so total work and memory remain strictly linear in `max_segment_bytes`
/// and `max_record_bytes` with 100% parity with `recover_segment`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamingLimits {
    pub max_segment_bytes: usize,
    pub max_record_bytes: usize,
    pub max_records: usize,
    pub max_decoded_fields: usize,
}

impl StreamingLimits {
    pub fn for_schema(schema: &Schema) -> Self {
        Self {
            max_segment_bytes: schema.max_segment_bytes,
            max_record_bytes: schema.max_record_bytes,
            max_records: MAX_RECORDS_PER_SEGMENT,
            max_decoded_fields: MAX_DECODED_FIELDS_PER_SEGMENT,
        }
    }

    pub fn validate(&self, schema: &Schema) -> Result<(), WalError> {
        let seg_cap = schema.max_segment_bytes.min(MAX_SEGMENT_HARD_CAP);
        if self.max_segment_bytes == 0 || self.max_segment_bytes > seg_cap {
            return Err(WalError::new(
                ErrorCode::ECliInvalidArg,
                format!(
                    "streaming max_segment_bytes {} out of range 1..={seg_cap}",
                    self.max_segment_bytes
                ),
            ));
        }
        let rec_cap = schema.max_record_bytes.min(MAX_MAX_RECORD_BYTES);
        if self.max_record_bytes < MIN_MAX_RECORD_BYTES || self.max_record_bytes > rec_cap {
            return Err(WalError::new(
                ErrorCode::ECliInvalidArg,
                format!(
                    "streaming max_record_bytes {} out of range {MIN_MAX_RECORD_BYTES}..={rec_cap}",
                    self.max_record_bytes
                ),
            ));
        }
        if self.max_records == 0 || self.max_records > MAX_RECORDS_PER_SEGMENT {
            return Err(WalError::new(
                ErrorCode::ECliInvalidArg,
                format!(
                    "streaming max_records {} out of range 1..={MAX_RECORDS_PER_SEGMENT}",
                    self.max_records
                ),
            ));
        }
        if self.max_decoded_fields > MAX_DECODED_FIELDS_PER_SEGMENT {
            return Err(WalError::new(
                ErrorCode::ECliInvalidArg,
                format!(
                    "streaming max_decoded_fields {} exceeds cap {MAX_DECODED_FIELDS_PER_SEGMENT}",
                    self.max_decoded_fields
                ),
            ));
        }
        Ok(())
    }
}

fn read_retry<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<usize, WalError> {
    loop {
        match reader.read(buf) {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(WalError::new(
                    ErrorCode::EIoRead,
                    format!("stream read error: {e}"),
                ));
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BorrowedFrame<'a> {
    Fragment {
        offset: usize,
        block: usize,
        block_offset: usize,
        fragment_type: FragmentType,
        raw_type: u8,
        length: usize,
        stored_masked_crc: u32,
        computed_masked_crc: u32,
        computed_raw_crc: u32,
        crc_ok: bool,
        payload: &'a [u8],
    },
    Trailer {
        offset: usize,
        block: usize,
        block_offset: usize,
        length: usize,
        all_zero: bool,
        partial_eof: bool,
        bytes: &'a [u8],
    },
    TruncatedHeader {
        offset: usize,
        block: usize,
        block_offset: usize,
        available_bytes: usize,
    },
    TruncatedPayload {
        offset: usize,
        block: usize,
        block_offset: usize,
        raw_type: u8,
        declared_length: usize,
        available_bytes: usize,
    },
    Anomaly {
        kind: AnomalyKind,
        offset: usize,
        block: usize,
        block_offset: usize,
        raw_type: u8,
        length: usize,
        all_zero_rest_of_block: Option<bool>,
    },
}

impl BorrowedFrame<'_> {
    pub fn to_inspection(&self) -> FrameInspection {
        match self {
            &Self::Fragment {
                offset,
                block,
                block_offset,
                fragment_type,
                raw_type,
                length,
                stored_masked_crc,
                computed_masked_crc,
                computed_raw_crc,
                crc_ok,
                ..
            } => FrameInspection::Fragment {
                offset,
                block,
                block_offset,
                fragment_type,
                raw_type,
                length,
                stored_masked_crc,
                computed_masked_crc,
                computed_raw_crc,
                crc_ok,
            },
            &Self::Trailer {
                offset,
                block,
                block_offset,
                length,
                all_zero,
                partial_eof,
                ..
            } => FrameInspection::Trailer {
                offset,
                block,
                block_offset,
                length,
                all_zero,
                partial_eof,
            },
            &Self::TruncatedHeader {
                offset,
                block,
                block_offset,
                available_bytes,
            } => FrameInspection::TruncatedHeader {
                offset,
                block,
                block_offset,
                available_bytes,
            },
            &Self::TruncatedPayload {
                offset,
                block,
                block_offset,
                raw_type,
                declared_length,
                available_bytes,
            } => FrameInspection::TruncatedPayload {
                offset,
                block,
                block_offset,
                raw_type,
                declared_length,
                available_bytes,
            },
            Self::Anomaly {
                kind,
                offset,
                block,
                block_offset,
                raw_type,
                length,
                all_zero_rest_of_block,
            } => FrameInspection::Anomaly {
                kind: kind.clone(),
                offset: *offset,
                block: *block,
                block_offset: *block_offset,
                raw_type: *raw_type,
                length: *length,
                all_zero_rest_of_block: *all_zero_rest_of_block,
            },
        }
    }
}

/// Zero-copy physical frame streamer over a single reusable `block_size` window.
pub struct FrameStreamReader<R: Read> {
    reader: R,
    block_size: usize,
    max_segment_bytes: usize,
    block_buf: Vec<u8>,
    block_index: usize,
    has_loaded_block: bool,
    block_pos: usize,
    block_len: usize,
    total_bytes: usize,
    eof: bool,
    finished: bool,
}

impl<R: Read> FrameStreamReader<R> {
    pub fn new(reader: R, block_size: usize, max_segment_bytes: usize) -> Result<Self, WalError> {
        if !is_valid_block_size(block_size) {
            return Err(WalError::new(
                ErrorCode::ECliInvalidArg,
                format!("block_size {block_size} must be a power of two in 32..=65536"),
            ));
        }
        if max_segment_bytes > MAX_SEGMENT_HARD_CAP {
            return Err(WalError::new(
                ErrorCode::ECliInvalidArg,
                format!(
                    "max_segment_bytes {max_segment_bytes} exceeds hard cap {MAX_SEGMENT_HARD_CAP}"
                ),
            ));
        }
        let mut block_buf = Vec::new();
        block_buf.reserve_exact(block_size);
        block_buf.resize(block_size, 0u8);

        Ok(Self {
            reader,
            block_size,
            max_segment_bytes,
            block_buf,
            block_index: 0,
            has_loaded_block: false,
            block_pos: 0,
            block_len: 0,
            total_bytes: 0,
            eof: false,
            finished: false,
        })
    }

    pub fn block_size(&self) -> usize {
        self.block_size
    }

    pub fn total_bytes_read(&self) -> usize {
        self.total_bytes
    }

    pub fn buffer_capacity(&self) -> usize {
        self.block_buf.capacity()
    }

    pub fn into_inner(self) -> R {
        self.reader
    }

    fn fill_next_block(&mut self) -> Result<bool, WalError> {
        if self.eof {
            self.finished = true;
            return Ok(false);
        }

        let remaining_allowed = self.max_segment_bytes.saturating_sub(self.total_bytes);
        let read_limit = remaining_allowed.saturating_add(1).min(self.block_size);
        let mut filled = 0usize;

        while filled < read_limit {
            let n = match read_retry(&mut self.reader, &mut self.block_buf[filled..read_limit]) {
                Ok(n) => n,
                Err(e) => {
                    self.finished = true;
                    return Err(e);
                }
            };
            if n == 0 {
                self.eof = true;
                break;
            }
            filled += n;
            if filled > remaining_allowed {
                self.finished = true;
                return Err(WalError::new(
                    ErrorCode::EIoSegmentTooLarge,
                    format!(
                        "segment exceeds max_segment_bytes cap {}",
                        self.max_segment_bytes
                    ),
                ));
            }
        }

        if filled == 0 {
            self.finished = true;
            return Ok(false);
        }

        if self.has_loaded_block {
            self.block_index = self.block_index.checked_add(1).ok_or_else(|| {
                self.finished = true;
                WalError::new(ErrorCode::EIoSegmentTooLarge, "block index overflow")
            })?;
        } else {
            self.has_loaded_block = true;
        }
        self.block_pos = 0;
        self.block_len = filled;
        self.total_bytes += filled;
        Ok(true)
    }

    fn ensure_block_ready(&mut self) -> Result<bool, WalError> {
        if self.finished {
            return Ok(false);
        }
        if self.block_pos >= self.block_len {
            return self.fill_next_block();
        }
        Ok(true)
    }

    /// Reads the next physical frame, trailer, truncation event, or anomaly,
    /// borrowing fragment payloads directly from the internal block window.
    pub fn next_frame(&mut self) -> Result<Option<BorrowedFrame<'_>>, WalError> {
        if !self.ensure_block_ready()? {
            return Ok(None);
        }

        let block = self.block_index;
        let block_offset = self.block_pos;
        let offset = block
            .checked_mul(self.block_size)
            .and_then(|base| base.checked_add(block_offset))
            .ok_or_else(|| {
                self.finished = true;
                WalError::new(ErrorCode::EIoSegmentTooLarge, "stream offset overflow")
            })?;
        let rem_in_block = self.block_size - block_offset;
        let avail_in_block = self.block_len - block_offset;

        if rem_in_block < HEADER_SIZE {
            let len = rem_in_block.min(avail_in_block);
            let bytes = &self.block_buf[block_offset..block_offset + len];
            let all_zero = bytes.iter().all(|&b| b == 0);
            let partial_eof = avail_in_block < rem_in_block;
            self.block_pos = self.block_len;
            return Ok(Some(BorrowedFrame::Trailer {
                offset,
                block,
                block_offset,
                length: len,
                all_zero,
                partial_eof,
                bytes,
            }));
        }

        if avail_in_block < HEADER_SIZE {
            self.block_pos = self.block_len;
            self.finished = true;
            return Ok(Some(BorrowedFrame::TruncatedHeader {
                offset,
                block,
                block_offset,
                available_bytes: avail_in_block,
            }));
        }

        let hdr = &self.block_buf[block_offset..block_offset + HEADER_SIZE];
        let stored_masked_crc = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        let length = usize::from(u16::from_le_bytes([hdr[4], hdr[5]]));
        let raw_type = hdr[6];

        if raw_type == 0 {
            let all_zero_rest = self.block_buf[block_offset..self.block_len]
                .iter()
                .all(|&b| b == 0);
            self.block_pos = self.block_len;
            return Ok(Some(BorrowedFrame::Anomaly {
                kind: AnomalyKind::ZeroType,
                offset,
                block,
                block_offset,
                raw_type,
                length,
                all_zero_rest_of_block: Some(all_zero_rest),
            }));
        }

        if raw_type > 4 {
            self.block_pos = self.block_len;
            return Ok(Some(BorrowedFrame::Anomaly {
                kind: AnomalyKind::UnknownType,
                offset,
                block,
                block_offset,
                raw_type,
                length,
                all_zero_rest_of_block: None,
            }));
        }

        if length > rem_in_block - HEADER_SIZE {
            self.block_pos = self.block_len;
            return Ok(Some(BorrowedFrame::Anomaly {
                kind: AnomalyKind::LengthExceedsBlock,
                offset,
                block,
                block_offset,
                raw_type,
                length,
                all_zero_rest_of_block: None,
            }));
        }

        let payload_start = block_offset + HEADER_SIZE;
        let payload_end = payload_start.checked_add(length);
        if payload_end.is_none_or(|end| end > self.block_len) {
            self.block_pos = self.block_len;
            self.finished = true;
            return Ok(Some(BorrowedFrame::TruncatedPayload {
                offset,
                block,
                block_offset,
                raw_type,
                declared_length: length,
                available_bytes: self.block_len - payload_start,
            }));
        }

        let end = payload_end.expect("checked <= self.block_len");
        let payload = &self.block_buf[payload_start..end];
        let computed_raw_crc = crc32c_with_type(raw_type, payload);
        let computed_masked_crc = mask_crc(computed_raw_crc);
        let fragment_type = FragmentType::from_u8(raw_type).expect("raw_type in 1..=4");
        self.block_pos = end;

        Ok(Some(BorrowedFrame::Fragment {
            offset,
            block,
            block_offset,
            fragment_type,
            raw_type,
            length,
            stored_masked_crc,
            computed_masked_crc,
            computed_raw_crc,
            crc_ok: computed_masked_crc == stored_masked_crc,
            payload,
        }))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamSummary {
    pub classification: RecoveryClassification,
    pub mode: RecoveryMode,
    pub file_bytes: usize,
    pub block_size: usize,
    pub clean_prefix_bytes: usize,
    pub dropped_tail_bytes: Option<usize>,
    pub fragments_read: usize,
    pub trailer_zero_bytes: usize,
    pub records_recovered: usize,
    pub stop_reason: Option<StopReason>,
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

struct StreamCore<'s, R: Read> {
    reader: R,
    schema: &'s Schema,
    mode: RecoveryMode,
    limits: StreamingLimits,
    read_buf: Vec<u8>,
    initial_offset: usize,
    has_loaded_block: bool,
    block_origin: usize,
    block_pos: usize,
    block_len: usize,
    total_bytes: usize,
    eof: bool,
    offset: usize,
    last_clean_offset: usize,
    in_flight: bool,
    record_start_offset: usize,
    current_record_fragments: usize,
    fragments_read: usize,
    trailer_zero_bytes: usize,
    records_recovered: usize,
    total_decoded_fields: usize,
    summary: Option<StreamSummary>,
    finished: bool,
    poisoned: bool,
}

/// Fail-closed bounded-memory streaming WAL recovery reader.
///
/// See module-level documentation for memory guarantees and streaming atomicity semantics.
pub struct WalRecordStream<'s, R: Read> {
    core: StreamCore<'s, R>,
    reassembly: Vec<u8>,
}

impl<'s, R: Read> WalRecordStream<'s, R> {
    pub fn new(
        reader: R,
        schema: &'s Schema,
        mode: RecoveryMode,
        limits: StreamingLimits,
    ) -> Result<Self, WalError> {
        Self::from_offset(reader, schema, mode, limits, 0)
    }

    /// Creates a streaming reader starting at an already-seeked byte offset `initial_offset`
    /// (which may be mid-block at any valid record start offset).
    pub fn from_offset(
        reader: R,
        schema: &'s Schema,
        mode: RecoveryMode,
        limits: StreamingLimits,
        initial_offset: usize,
    ) -> Result<Self, WalError> {
        limits.validate(schema)?;
        if initial_offset > limits.max_segment_bytes {
            return Err(WalError::new(
                ErrorCode::EIoSegmentTooLarge,
                format!(
                    "initial offset {initial_offset} exceeds max_segment_bytes {}",
                    limits.max_segment_bytes
                ),
            ));
        }

        let block_size = schema.block_size;
        let mut read_buf = Vec::new();
        read_buf.reserve_exact(block_size);
        read_buf.resize(block_size, 0u8);

        let initial_block_off = initial_offset % block_size;
        let initial_block_origin = initial_offset - initial_block_off;

        Ok(Self {
            core: StreamCore {
                reader,
                schema,
                mode,
                limits,
                read_buf,
                initial_offset,
                has_loaded_block: false,
                block_origin: initial_block_origin,
                block_pos: initial_block_off,
                block_len: initial_block_off,
                total_bytes: initial_offset,
                eof: false,
                offset: initial_offset,
                last_clean_offset: initial_offset,
                in_flight: false,
                record_start_offset: initial_offset,
                current_record_fragments: 0,
                fragments_read: 0,
                trailer_zero_bytes: 0,
                records_recovered: 0,
                total_decoded_fields: 0,
                summary: None,
                finished: false,
                poisoned: false,
            },
            reassembly: Vec::new(),
        })
    }

    /// Returns `(read_buf.capacity(), reassembly.capacity())`.
    pub fn buffer_capacities(&self) -> (usize, usize) {
        (self.core.read_buf.capacity(), self.reassembly.capacity())
    }

    pub fn summary(&self) -> Option<&StreamSummary> {
        self.core.summary.as_ref()
    }

    pub fn is_poisoned(&self) -> bool {
        self.core.poisoned
    }

    pub fn into_inner(self) -> R {
        self.core.reader
    }

    pub fn into_owned_iter(self) -> OwnedWalRecordIter<'s, R> {
        OwnedWalRecordIter { stream: self }
    }

    /// Streams the next logical record borrowing `Bytes` and `Utf8` fields directly from
    /// the reusable internal reassembly buffer.
    ///
    /// Returns:
    /// - `Ok(Some(record))` for each cleanly recovered record.
    /// - `Ok(None)` once the stream reaches `Clean` or `TornTail` EOF (or on subsequent
    ///   calls after any terminal condition).
    /// - `Err(wal_err)` on `CorruptTail`, `CorruptInterior`, resource cap, or I/O faults,
    ///   poisoning the stream so zero further records can be yielded.
    pub fn next_borrowed_record(&mut self) -> Result<Option<BorrowedRecord<'_>>, WalError> {
        if self.core.finished {
            return Ok(None);
        }
        if !self.core.in_flight {
            self.reassembly.clear();
        }

        let Some((record_start_offset, fragment_count)) =
            self.core.advance_to_logical_payload(&mut self.reassembly)?
        else {
            return Ok(None);
        };

        // Step 12: zero-copy canonical logical decode with disjoint borrows
        let schema = self.core.schema;
        let decoded = match decode_logical_borrowed_with_field_cap(
            schema,
            &self.reassembly,
            self.core.total_decoded_fields,
            self.core.limits.max_decoded_fields,
        ) {
            Ok(d) => d,
            Err(err) => {
                self.core
                    .handle_logical_decode_error(err, record_start_offset)?;
                return Ok(None);
            }
        };

        let index = self.core.records_recovered;
        self.core.total_decoded_fields += decoded.fields.len();
        self.core.records_recovered += 1;
        self.core.in_flight = false;
        self.core.last_clean_offset = self.core.offset;

        Ok(Some(BorrowedRecord {
            index,
            start_offset: record_start_offset,
            end_offset: self.core.offset,
            fragment_count,
            record_name: decoded.record_name,
            tag: decoded.tag,
            fields: decoded.fields,
        }))
    }
}

impl<R: Read> StreamCore<'_, R> {
    fn effective_mode(&self) -> RecoveryMode {
        #[cfg(feature = "mutants")]
        {
            if crate::mutant::is_active(crate::mutant::Mutant::IgnoreRecoveryMode) {
                return RecoveryMode::Strict;
            }
        }
        self.mode
    }

    fn poison_with_error(&mut self, err: WalError) -> WalError {
        self.poisoned = true;
        self.finished = true;
        err
    }

    fn fill_next_block(&mut self) -> Result<bool, WalError> {
        if self.eof {
            return Ok(false);
        }

        let block_size = self.schema.block_size;
        let start_pos = if !self.has_loaded_block {
            self.initial_offset % block_size
        } else {
            0
        };
        let want_in_block = block_size - start_pos;
        let remaining_allowed = self
            .limits
            .max_segment_bytes
            .saturating_sub(self.total_bytes);
        let read_limit = remaining_allowed.saturating_add(1).min(want_in_block);

        let mut filled = 0usize;
        while filled < read_limit {
            let dst = &mut self.read_buf[start_pos + filled..start_pos + read_limit];
            let n = match read_retry(&mut self.reader, dst) {
                Ok(n) => n,
                Err(e) => return Err(self.poison_with_error(e)),
            };
            if n == 0 {
                self.eof = true;
                break;
            }
            filled += n;
            if filled > remaining_allowed {
                let err = WalError::new(
                    ErrorCode::EIoSegmentTooLarge,
                    format!(
                        "segment exceeds max_segment_bytes {}",
                        self.limits.max_segment_bytes
                    ),
                );
                return Err(self.poison_with_error(err));
            }
        }

        if filled == 0 {
            return Ok(false);
        }

        if self.has_loaded_block {
            self.block_origin = match self.block_origin.checked_add(block_size) {
                Some(v) => v,
                None => {
                    return Err(self.poison_with_error(WalError::new(
                        ErrorCode::EIoSegmentTooLarge,
                        "stream block offset overflow",
                    )));
                }
            };
        } else {
            self.has_loaded_block = true;
        }
        self.block_pos = start_pos;
        self.block_len = start_pos + filled;
        self.total_bytes += filled;
        Ok(true)
    }

    /// Drains any unread bytes from the underlying reader through `self.read_buf`
    /// (zero extra allocations), enforcing `total_bytes <= limits.max_segment_bytes`,
    /// and returns `(final_file_bytes, any_nonzero_in_drained_bytes)`.
    fn drain_and_scan_remaining(&mut self) -> Result<(usize, bool), WalError> {
        let block_size = self.schema.block_size;
        let mut any_nonzero = false;

        while !self.eof {
            let remaining_allowed = self
                .limits
                .max_segment_bytes
                .saturating_sub(self.total_bytes);
            let read_limit = remaining_allowed.saturating_add(1).min(block_size);
            let n = match read_retry(&mut self.reader, &mut self.read_buf[..read_limit]) {
                Ok(n) => n,
                Err(e) => return Err(self.poison_with_error(e)),
            };
            if n == 0 {
                self.eof = true;
                break;
            }
            if n > remaining_allowed {
                let err = WalError::new(
                    ErrorCode::EIoSegmentTooLarge,
                    format!(
                        "segment exceeds max_segment_bytes {}",
                        self.limits.max_segment_bytes
                    ),
                );
                return Err(self.poison_with_error(err));
            }
            self.total_bytes += n;
            if !any_nonzero && self.read_buf[..n].iter().any(|&b| b != 0) {
                any_nonzero = true;
            }
        }

        Ok((self.total_bytes, any_nonzero))
    }

    fn finalize_terminal(
        &mut self,
        classification: RecoveryClassification,
        file_bytes: usize,
        clean_prefix_bytes: usize,
        dropped_tail_bytes: Option<usize>,
        stop_reason: Option<StopReason>,
    ) -> Result<(), WalError> {
        let summary = StreamSummary {
            classification,
            mode: self.mode,
            file_bytes,
            block_size: self.schema.block_size,
            clean_prefix_bytes,
            dropped_tail_bytes,
            fragments_read: self.fragments_read,
            trailer_zero_bytes: self.trailer_zero_bytes,
            records_recovered: self.records_recovered,
            stop_reason: stop_reason.clone(),
        };
        self.summary = Some(summary);
        self.finished = true;

        match classification {
            RecoveryClassification::Clean | RecoveryClassification::TornTail => Ok(()),
            RecoveryClassification::CorruptTail | RecoveryClassification::CorruptInterior => {
                #[cfg(feature = "mutants")]
                if crate::mutant::is_active(crate::mutant::Mutant::SkipStreamingCorruptionError) {
                    return Ok(());
                }
                self.poisoned = true;
                let sr = stop_reason.expect("corrupt classification must include StopReason");
                Err(WalError::corruption(
                    classification,
                    sr,
                    self.records_recovered,
                    clean_prefix_bytes,
                ))
            }
        }
    }

    /// Advances the framing state machine until either a complete logical record payload is
    /// assembled in `reassembly` (returning `Ok(Some((start_offset, fragment_count)))`),
    /// clean/torn EOF is reached (returning `Ok(None)`), or a corruption/cap/I/O fault occurs.
    fn advance_to_logical_payload(
        &mut self,
        reassembly: &mut Vec<u8>,
    ) -> Result<Option<(usize, usize)>, WalError> {
        let block_size = self.schema.block_size;
        let effective_mode = self.effective_mode();

        loop {
            if self.block_pos >= self.block_len && !self.fill_next_block()? {
                // Step 13: post-loop EOF classification
                let file_len = self.total_bytes;
                if self.in_flight {
                    let sr = make_stop(
                        ErrorCode::TornFragmentChainEof,
                        self.record_start_offset,
                        block_size,
                        "unclosed multi-block fragment chain at EOF",
                    );
                    self.finalize_terminal(
                        RecoveryClassification::TornTail,
                        file_len,
                        self.last_clean_offset,
                        Some(file_len - self.last_clean_offset),
                        Some(sr),
                    )?;
                } else {
                    self.finalize_terminal(
                        RecoveryClassification::Clean,
                        file_len,
                        file_len,
                        Some(0),
                        None,
                    )?;
                }
                return Ok(None);
            }

            let pos = self.block_pos;
            let rem_in_block = block_size - pos;
            let avail_in_block = self.block_len - pos;

            // Step 1: < 7-byte end-of-block trailer
            if rem_in_block < HEADER_SIZE {
                let check_len = rem_in_block.min(avail_in_block);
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
                    if let Some(idx) = self.read_buf[pos..pos + check_len]
                        .iter()
                        .position(|&b| b != 0)
                    {
                        let bad_byte = self.read_buf[pos + idx];
                        let err_off = self.offset + idx;
                        let block_end = self.offset.saturating_add(rem_in_block);
                        let (file_len, _) = self.drain_and_scan_remaining()?;
                        let is_interior = block_end < file_len;
                        let (classification, mut dropped) = corrupt_classification(is_interior);
                        if classification == RecoveryClassification::TornTail {
                            dropped = Some(file_len - self.last_clean_offset);
                        }
                        let sr = make_stop(
                            ErrorCode::EFrameNonzeroTrailer,
                            err_off,
                            block_size,
                            format!("non-zero byte 0x{bad_byte:02x} in block trailer"),
                        );
                        self.finalize_terminal(
                            classification,
                            file_len,
                            self.last_clean_offset,
                            dropped,
                            Some(sr),
                        )?;
                        return Ok(None);
                    }
                }
                if avail_in_block < rem_in_block {
                    let file_len = self.total_bytes;
                    let sr = make_stop(
                        ErrorCode::TornPartialTrailerEof,
                        self.offset,
                        block_size,
                        format!(
                            "partial zero trailer at EOF ({avail_in_block} of {rem_in_block} bytes)"
                        ),
                    );
                    self.finalize_terminal(
                        RecoveryClassification::TornTail,
                        file_len,
                        self.last_clean_offset,
                        Some(file_len - self.last_clean_offset),
                        Some(sr),
                    )?;
                    return Ok(None);
                }
                self.trailer_zero_bytes += rem_in_block;
                self.block_pos += rem_in_block;
                self.offset += rem_in_block;
                if !self.in_flight {
                    self.last_clean_offset = self.offset;
                }
                continue;
            }

            // Step 2: truncated 7-byte header at EOF
            if avail_in_block < HEADER_SIZE {
                let file_len = self.total_bytes;
                let sr = make_stop(
                    ErrorCode::TornHeaderEof,
                    self.offset,
                    block_size,
                    format!("truncated fragment header at EOF ({avail_in_block} of 7 bytes)"),
                );
                self.finalize_terminal(
                    RecoveryClassification::TornTail,
                    file_len,
                    self.last_clean_offset,
                    Some(file_len - self.last_clean_offset),
                    Some(sr),
                )?;
                return Ok(None);
            }

            // Step 3: parse 7-byte header
            let stored_crc = u32::from_le_bytes([
                self.read_buf[pos],
                self.read_buf[pos + 1],
                self.read_buf[pos + 2],
                self.read_buf[pos + 3],
            ]);
            let length = usize::from(u16::from_le_bytes([
                self.read_buf[pos + 4],
                self.read_buf[pos + 5],
            ]));
            let rec_type = self.read_buf[pos + 6];
            let block_end = self.offset.saturating_add(rem_in_block);

            // Step 4: ZERO fragment type
            if rec_type == 0 {
                let any_nz_block = self.read_buf[pos + HEADER_SIZE..self.block_len]
                    .iter()
                    .any(|&b| b != 0);
                let (file_len, any_nz_after) = self.drain_and_scan_remaining()?;
                let any_nz_tail = any_nz_block || any_nz_after;
                if stored_crc == 0 && length == 0 && !any_nz_tail {
                    let (code, stop_off, detail) = if self.in_flight {
                        (
                            ErrorCode::TornFragmentChainEof,
                            self.record_start_offset,
                            "unclosed multi-block fragment chain before zero tail",
                        )
                    } else {
                        (
                            ErrorCode::TornZeroTailEof,
                            self.offset,
                            "preallocated all-zero tail at EOF",
                        )
                    };
                    let sr = make_stop(code, stop_off, block_size, detail);
                    self.finalize_terminal(
                        RecoveryClassification::TornTail,
                        file_len,
                        self.last_clean_offset,
                        Some(file_len - self.last_clean_offset),
                        Some(sr),
                    )?;
                    return Ok(None);
                }
                let is_interior = (block_end < file_len) || any_nz_tail;
                let (classification, mut dropped) = corrupt_classification(is_interior);
                if classification == RecoveryClassification::TornTail {
                    dropped = Some(file_len - self.last_clean_offset);
                }
                let sr = make_stop(
                    ErrorCode::EFrameZeroType,
                    self.offset,
                    block_size,
                    "invalid ZERO fragment header (non-zero header fields or trailing bytes)",
                );
                self.finalize_terminal(
                    classification,
                    file_len,
                    self.last_clean_offset,
                    dropped,
                    Some(sr),
                )?;
                return Ok(None);
            }

            // Step 5: unknown fragment type (> 4)
            if rec_type > 4 {
                let (file_len, _) = self.drain_and_scan_remaining()?;
                let is_interior = block_end < file_len;
                let (classification, mut dropped) = corrupt_classification(is_interior);
                if classification == RecoveryClassification::TornTail {
                    dropped = Some(file_len - self.last_clean_offset);
                }
                let sr = make_stop(
                    ErrorCode::EFrameUnknownType,
                    self.offset,
                    block_size,
                    format!("unsupported fragment type 0x{rec_type:02x}"),
                );
                self.finalize_terminal(
                    classification,
                    file_len,
                    self.last_clean_offset,
                    dropped,
                    Some(sr),
                )?;
                return Ok(None);
            }

            let fsm_ok = (!self.in_flight && (rec_type == 1 || rec_type == 2))
                || (self.in_flight && (rec_type == 3 || rec_type == 4));
            let next_off_opt = self
                .offset
                .checked_add(HEADER_SIZE)
                .and_then(|o| o.checked_add(length));

            #[cfg(feature = "mutants")]
            if crate::mutant::is_active(crate::mutant::Mutant::InvertEofBeforeBlockBounds) {
                let exceeds_loaded = next_off_opt.is_none_or(|n| n > self.total_bytes);
                if exceeds_loaded {
                    let (file_len, _) = self.drain_and_scan_remaining()?;
                    if next_off_opt.is_none_or(|n| n > file_len) {
                        let sr = make_stop(
                            ErrorCode::TornPayloadEof,
                            self.offset,
                            block_size,
                            "inverted EOF-before-block-bounds mutant",
                        );
                        self.finalize_terminal(
                            RecoveryClassification::TornTail,
                            file_len,
                            self.last_clean_offset,
                            Some(file_len - self.last_clean_offset),
                            Some(sr),
                        )?;
                        return Ok(None);
                    }
                }
            }

            // Step 6: physical block bounds check BEFORE Step 7 EOF check
            if length > rem_in_block - HEADER_SIZE {
                let (file_len, _) = self.drain_and_scan_remaining()?;
                let is_interior = block_end < file_len;
                let (classification, mut dropped) = corrupt_classification(is_interior);
                if classification == RecoveryClassification::TornTail {
                    dropped = Some(file_len - self.last_clean_offset);
                }
                let sr = make_stop(
                    ErrorCode::EFrameLengthExceedsBlock,
                    self.offset,
                    block_size,
                    format!(
                        "fragment length {length} exceeds remaining block payload capacity {}",
                        rem_in_block - HEADER_SIZE
                    ),
                );
                self.finalize_terminal(
                    classification,
                    file_len,
                    self.last_clean_offset,
                    dropped,
                    Some(sr),
                )?;
                return Ok(None);
            }

            // Step 7: truncated payload at EOF
            let payload_start_pos = pos + HEADER_SIZE;
            let payload_end_pos = payload_start_pos + length;
            if payload_end_pos > self.block_len {
                let file_len = self.total_bytes;
                if !fsm_ok {
                    let sr = make_stop(
                        ErrorCode::EFrameBadSequence,
                        self.offset,
                        block_size,
                        format!(
                            "illegal fragment type {rec_type} while in_flight={}",
                            self.in_flight
                        ),
                    );
                    self.finalize_terminal(
                        RecoveryClassification::CorruptTail,
                        file_len,
                        self.last_clean_offset,
                        None,
                        Some(sr),
                    )?;
                    return Ok(None);
                }
                let sr = make_stop(
                    ErrorCode::TornPayloadEof,
                    self.offset,
                    block_size,
                    format!(
                        "truncated fragment payload at EOF (declared {length} B, available {} B)",
                        self.block_len - payload_start_pos
                    ),
                );
                self.finalize_terminal(
                    RecoveryClassification::TornTail,
                    file_len,
                    self.last_clean_offset,
                    Some(file_len - self.last_clean_offset),
                    Some(sr),
                )?;
                return Ok(None);
            }

            let next_off = next_off_opt.expect("checked within current block");

            // Step 8: Castagnoli CRC32C verification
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
                let payload = &self.read_buf[payload_start_pos..payload_end_pos];
                let expected_raw = crc32c_with_type(rec_type, payload);
                let expected_masked = mask_crc(expected_raw);
                if expected_masked != stored_crc {
                    let any_nz_block = self.read_buf[payload_end_pos..self.block_len]
                        .iter()
                        .any(|&b| b != 0);
                    let (file_len, any_nz_after) = self.drain_and_scan_remaining()?;
                    let is_interior = next_off < file_len && (any_nz_block || any_nz_after);
                    let (classification, code, dropped) = if is_interior {
                        let (cls, mut drp) = corrupt_classification(true);
                        if cls == RecoveryClassification::TornTail {
                            drp = Some(file_len - self.last_clean_offset);
                        }
                        (cls, ErrorCode::EFrameCrcMismatch, drp)
                    } else if effective_mode == RecoveryMode::TolerateCorruptTail {
                        (
                            RecoveryClassification::TornTail,
                            ErrorCode::TornTailCrcMismatch,
                            Some(file_len - self.last_clean_offset),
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
                        self.offset,
                        block_size,
                        format!(
                            "CRC32C mismatch: stored 0x{stored_crc:08x} != expected 0x{expected_masked:08x} (raw 0x{expected_raw:08x})"
                        ),
                    );
                    sr.stored_masked_crc = Some(stored_crc);
                    sr.expected_masked_crc = Some(expected_masked);
                    sr.expected_raw_crc = Some(expected_raw);
                    self.finalize_terminal(
                        classification,
                        file_len,
                        self.last_clean_offset,
                        dropped,
                        Some(sr),
                    )?;
                    return Ok(None);
                }
            }

            // Step 9: fragment FSM sequence legality
            if !fsm_ok {
                let any_nz_block = self.read_buf[payload_end_pos..self.block_len]
                    .iter()
                    .any(|&b| b != 0);
                let (file_len, any_nz_after) = self.drain_and_scan_remaining()?;
                let is_interior = next_off < file_len && (any_nz_block || any_nz_after);
                let (classification, mut dropped) = corrupt_classification(is_interior);
                if classification == RecoveryClassification::TornTail {
                    dropped = Some(file_len - self.last_clean_offset);
                }
                let sr = make_stop(
                    ErrorCode::EFrameBadSequence,
                    self.offset,
                    block_size,
                    format!(
                        "illegal fragment type {rec_type} while in_flight={}",
                        self.in_flight
                    ),
                );
                self.finalize_terminal(
                    classification,
                    file_len,
                    self.last_clean_offset,
                    dropped,
                    Some(sr),
                )?;
                return Ok(None);
            }

            // Step 10: reassembly record byte cap BEFORE extending buffer
            let base_reasm_len = if rec_type == 1 || rec_type == 2 {
                0
            } else {
                reassembly.len()
            };
            let new_reasm_len = base_reasm_len.checked_add(length);
            if new_reasm_len.is_none_or(|n| n > self.limits.max_record_bytes) {
                let any_nz_block = self.read_buf[payload_end_pos..self.block_len]
                    .iter()
                    .any(|&b| b != 0);
                let (file_len, any_nz_after) = self.drain_and_scan_remaining()?;
                let is_interior = next_off < file_len && (any_nz_block || any_nz_after);
                let (classification, mut dropped) = corrupt_classification(is_interior);
                if classification == RecoveryClassification::TornTail {
                    dropped = Some(file_len - self.last_clean_offset);
                }
                let sr = make_stop(
                    ErrorCode::EFrameRecordTooLarge,
                    self.offset,
                    block_size,
                    format!(
                        "reassembled record size exceeds schema max_record_bytes {}",
                        self.limits.max_record_bytes
                    ),
                );
                self.finalize_terminal(
                    classification,
                    file_len,
                    self.last_clean_offset,
                    dropped,
                    Some(sr),
                )?;
                return Ok(None);
            }

            // Step 11: record count cap check (pins stop_offset = record_start_offset)
            let is_terminal = rec_type == 1 || rec_type == 4;
            if is_terminal && self.records_recovered >= self.limits.max_records {
                let rejected_start = if rec_type == 1 {
                    self.offset
                } else {
                    self.record_start_offset
                };
                let err = WalError::limit_exceeded(
                    ErrorCode::EIoTooManyRecords,
                    rejected_start,
                    block_size,
                    self.records_recovered,
                    self.last_clean_offset,
                    format!(
                        "decoded record count reached cap {} at offset {rejected_start}",
                        self.limits.max_records
                    ),
                );
                return Err(self.poison_with_error(err));
            }

            if rec_type == 1 || rec_type == 2 {
                self.record_start_offset = self.offset;
                self.current_record_fragments = 0;
                reassembly.clear();
            }

            let needed_len = new_reasm_len.expect("checked <= max_record_bytes");
            if needed_len > reassembly.capacity() {
                let doubled = reassembly.capacity().saturating_mul(2).max(256);
                let target = doubled.max(needed_len).min(self.limits.max_record_bytes);
                reassembly.reserve_exact(target - reassembly.len());
            }
            reassembly.extend_from_slice(&self.read_buf[payload_start_pos..payload_end_pos]);
            self.current_record_fragments += 1;
            self.fragments_read += 1;
            self.block_pos = payload_end_pos;
            self.offset = next_off;

            if !is_terminal {
                self.in_flight = true;
                #[cfg(feature = "mutants")]
                if crate::mutant::is_active(crate::mutant::Mutant::SkipAtomicRewind) {
                    self.last_clean_offset = self.offset;
                }
                continue;
            }

            #[cfg(feature = "mutants")]
            if crate::mutant::is_active(crate::mutant::Mutant::SkipLogicalDecode) {
                reassembly.clear();
                self.in_flight = false;
                self.last_clean_offset = self.offset;
                continue;
            }

            return Ok(Some((
                self.record_start_offset,
                self.current_record_fragments,
            )));
        }
    }

    fn handle_logical_decode_error(
        &mut self,
        err: WalError,
        record_start_offset: usize,
    ) -> Result<(), WalError> {
        let block_size = self.schema.block_size;
        if err.code == ErrorCode::EIoTooManyFields {
            let cap_err = WalError::limit_exceeded(
                ErrorCode::EIoTooManyFields,
                record_start_offset,
                block_size,
                self.records_recovered,
                self.last_clean_offset,
                err.detail,
            );
            return Err(self.poison_with_error(cap_err));
        }

        let any_nz_block = self.read_buf[self.block_pos..self.block_len]
            .iter()
            .any(|&b| b != 0);
        let (file_len, any_nz_after) = self.drain_and_scan_remaining()?;
        let is_interior = self.offset < file_len && (any_nz_block || any_nz_after);
        let (classification, mut dropped) = corrupt_classification(is_interior);
        if classification == RecoveryClassification::TornTail {
            dropped = Some(file_len - self.last_clean_offset);
        }
        let sr = make_stop(err.code, record_start_offset, block_size, err.detail);
        self.finalize_terminal(
            classification,
            file_len,
            self.last_clean_offset,
            dropped,
            Some(sr),
        )
    }
}

/// Ergonomic owned-record streaming iterator over a [`WalRecordStream`].
///
/// Yields `Some(Ok(record))` for recovered prefix records and a terminal `Some(Err(err))`
/// on `CorruptTail`, `CorruptInterior`, resource cap, or I/O faults (then `None` thereafter).
/// Callers requiring atomic all-or-nothing delivery must stage writes in a rollbackable
/// transaction or perform a two-pass scan.
pub struct OwnedWalRecordIter<'s, R: Read> {
    stream: WalRecordStream<'s, R>,
}

impl<R: Read> OwnedWalRecordIter<'_, R> {
    pub fn summary(&self) -> Option<&StreamSummary> {
        self.stream.summary()
    }

    pub fn is_poisoned(&self) -> bool {
        self.stream.is_poisoned()
    }

    pub fn buffer_capacities(&self) -> (usize, usize) {
        self.stream.buffer_capacities()
    }

    pub fn into_inner(self) -> R {
        self.stream.into_inner()
    }
}

impl<R: Read> Iterator for OwnedWalRecordIter<'_, R> {
    type Item = Result<DecodedRecord, WalError>;

    fn next(&mut self) -> Option<Self::Item> {
        match self.stream.next_borrowed_record() {
            Ok(Some(rec)) => Some(Ok(rec.into_owned())),
            Ok(None) => None,
            Err(err) => Some(Err(err)),
        }
    }
}
