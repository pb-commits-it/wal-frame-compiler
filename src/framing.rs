//! RocksDB legacy fixed-block physical fragment encoder and schema-independent
//! forensic segment inspector.
//!
//! Block-end rules:
//! - Lazy end-of-stream padding: emit `1..6` bytes of `0x00` trailer ONLY
//!   immediately before writing a subsequent fragment (never eagerly at EOF).
//! - Exact `leftover == 7`: emit a `0`-byte payload `FIRST` fragment
//!   (`64 51 d0 e9 00 00 02`), followed by `MIDDLE*` / `LAST` in the next block.

use crate::crc32c::{crc32c_with_type, mask_crc};
use crate::error::{ErrorCode, WalError};
use crate::schema::{Schema, MAX_BLOCK_SIZE, MIN_BLOCK_SIZE};

pub const HEADER_SIZE: usize = 7;
pub const MAX_SEGMENT_HARD_CAP: usize = 67_108_864;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FragmentType {
    Zero = 0,
    Full = 1,
    First = 2,
    Middle = 3,
    Last = 4,
}

impl FragmentType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Zero => "ZERO",
            Self::Full => "FULL",
            Self::First => "FIRST",
            Self::Middle => "MIDDLE",
            Self::Last => "LAST",
        }
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Zero),
            1 => Some(Self::Full),
            2 => Some(Self::First),
            3 => Some(Self::Middle),
            4 => Some(Self::Last),
            _ => None,
        }
    }
}

pub fn is_valid_block_size(block_size: usize) -> bool {
    (MIN_BLOCK_SIZE..=MAX_BLOCK_SIZE).contains(&block_size) && block_size.is_power_of_two()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalEncoder {
    block_size: usize,
    max_segment_bytes: usize,
    buf: Vec<u8>,
}

impl WalEncoder {
    pub fn new(block_size: usize, max_segment_bytes: usize) -> Result<Self, WalError> {
        if !is_valid_block_size(block_size) {
            return Err(WalError::new(
                ErrorCode::ESchemaInvalidBlockSize,
                format!("block_size {block_size} must be a power of two in 32..=65536"),
            ));
        }
        if !(block_size..=MAX_SEGMENT_HARD_CAP).contains(&max_segment_bytes) {
            return Err(WalError::new(
                ErrorCode::ESchemaInvalidMaxSegment,
                format!(
                    "max_segment_bytes {max_segment_bytes} out of range {block_size}..={MAX_SEGMENT_HARD_CAP}"
                ),
            ));
        }
        Ok(Self {
            block_size,
            max_segment_bytes,
            buf: Vec::new(),
        })
    }

    pub fn from_schema(schema: &Schema) -> Self {
        Self {
            block_size: schema.block_size,
            max_segment_bytes: schema.max_segment_bytes,
            buf: Vec::new(),
        }
    }

    /// Reconstructs a `WalEncoder` initialized from a manifest-verified committed segment prefix.
    pub fn from_verified_prefix(schema: &Schema, prefix: Vec<u8>) -> Result<Self, WalError> {
        if prefix.len() > schema.max_segment_bytes {
            return Err(WalError::new(
                ErrorCode::EIoSegmentTooLarge,
                format!(
                    "verified prefix size {} exceeds schema max_segment_bytes {}",
                    prefix.len(),
                    schema.max_segment_bytes
                ),
            ));
        }
        Ok(Self {
            block_size: schema.block_size,
            max_segment_bytes: schema.max_segment_bytes,
            buf: prefix,
        })
    }

    /// Returns the exact framed wire byte delta required to append a logical record of
    /// `payload_len` bytes at the encoder's current position, or `None` on overflow.
    pub fn projected_framed_bytes(&self, payload_len: usize) -> Option<usize> {
        self.compute_framed_bytes(payload_len)
    }

    fn should_pad(leftover: usize) -> bool {
        #[cfg(feature = "mutants")]
        {
            if crate::mutant::is_active(crate::mutant::Mutant::PadAtLeftoverSeven) {
                return leftover <= HEADER_SIZE;
            }
        }
        leftover < HEADER_SIZE
    }

    fn compute_framed_bytes(&self, payload_len: usize) -> Option<usize> {
        let mut pos = self.buf.len() % self.block_size;
        let leftover = self.block_size.checked_sub(pos)?;
        let mut added: usize = 0;

        if Self::should_pad(leftover) {
            added = added.checked_add(leftover)?;
            pos = 0;
        }

        let mut cursor = 0usize;
        loop {
            let rem = self.block_size.checked_sub(pos)?;
            let avail = rem.checked_sub(HEADER_SIZE)?;
            let remaining = payload_len.checked_sub(cursor)?;
            let take = remaining.min(avail);
            let frag_total = HEADER_SIZE.checked_add(take)?;
            added = added.checked_add(frag_total)?;
            pos = pos.checked_add(frag_total)?;
            if pos == self.block_size {
                pos = 0;
            }
            cursor = cursor.checked_add(take)?;
            if cursor == payload_len {
                break;
            }
        }
        Some(added)
    }

    pub fn push_logical_record(&mut self, payload: &[u8]) -> Result<(), WalError> {
        let needed = self.compute_framed_bytes(payload.len()).ok_or_else(|| {
            WalError::new(
                ErrorCode::EInputSegmentFull,
                "segment size arithmetic overflow",
            )
        })?;
        let new_total = self.buf.len().checked_add(needed).ok_or_else(|| {
            WalError::new(
                ErrorCode::EInputSegmentFull,
                "segment size arithmetic overflow",
            )
        })?;

        let enforce_cap = {
            #[cfg(feature = "mutants")]
            {
                !crate::mutant::is_active(crate::mutant::Mutant::SkipEncodeSegmentCapAndStream)
            }
            #[cfg(not(feature = "mutants"))]
            {
                true
            }
        };

        if enforce_cap && new_total > self.max_segment_bytes {
            return Err(WalError::new(
                ErrorCode::EInputSegmentFull,
                format!(
                    "framed segment size {new_total} would exceed max_segment_bytes {}",
                    self.max_segment_bytes
                ),
            ));
        }

        // Capped growth to avoid doubling past max_segment_bytes
        if new_total > self.buf.capacity() {
            let target_cap = if enforce_cap {
                let doubled = self.buf.capacity().saturating_mul(2).max(4096);
                doubled.max(new_total).min(self.max_segment_bytes)
            } else {
                new_total
            };
            let additional = target_cap.saturating_sub(self.buf.len());
            self.buf.reserve_exact(additional);
        }

        let mut pos = self.buf.len() % self.block_size;
        let leftover = self.block_size - pos;
        if Self::should_pad(leftover) {
            self.buf.resize(self.buf.len() + leftover, 0u8);
            pos = 0;
        }

        let mut cursor = 0usize;
        let mut first = true;
        loop {
            let rem = self.block_size - pos;
            let avail = rem - HEADER_SIZE;
            let remaining = payload.len() - cursor;
            let take = remaining.min(avail);
            let last = cursor + take == payload.len();
            let rec_type = match (first, last) {
                (true, true) => FragmentType::Full,
                (true, false) => FragmentType::First,
                (false, false) => FragmentType::Middle,
                (false, true) => FragmentType::Last,
            };

            let frag_slice = &payload[cursor..cursor + take];
            let raw_crc = crc32c_with_type(rec_type as u8, frag_slice);
            let masked_crc = mask_crc(raw_crc);
            let len_u16 = u16::try_from(take).expect("block_size - 7 <= 65529 <= u16::MAX");

            self.buf.extend_from_slice(&masked_crc.to_le_bytes());
            self.buf.extend_from_slice(&len_u16.to_le_bytes());
            self.buf.push(rec_type as u8);
            self.buf.extend_from_slice(frag_slice);

            pos += HEADER_SIZE + take;
            if pos == self.block_size {
                pos = 0;
            }
            cursor += take;
            first = false;
            if last {
                break;
            }
        }

        Ok(())
    }

    pub fn finish(self) -> Vec<u8> {
        self.buf
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn block_size(&self) -> usize {
        self.block_size
    }

    pub fn max_segment_bytes(&self) -> usize {
        self.max_segment_bytes
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnomalyKind {
    ZeroType,
    UnknownType,
    LengthExceedsBlock,
}

impl AnomalyKind {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::ZeroType => "zero_type",
            Self::UnknownType => "unknown_type",
            Self::LengthExceedsBlock => "length_exceeds_block",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameInspection {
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
    },
    Trailer {
        offset: usize,
        block: usize,
        block_offset: usize,
        length: usize,
        all_zero: bool,
        partial_eof: bool,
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

pub fn inspect_segment(wal: &[u8], block_size: usize) -> Result<Vec<FrameInspection>, WalError> {
    let mut entries = Vec::new();
    inspect_segment_stream(wal, block_size, |entry| {
        entries.push(entry);
        Ok(())
    })?;
    Ok(entries)
}

pub fn inspect_segment_stream<F>(
    wal: &[u8],
    block_size: usize,
    mut on_entry: F,
) -> Result<(), WalError>
where
    F: FnMut(FrameInspection) -> Result<(), WalError>,
{
    if !is_valid_block_size(block_size) {
        return Err(WalError::new(
            ErrorCode::ECliInvalidArg,
            format!("--block-size {block_size} must be a power of two in 32..=65536"),
        ));
    }
    if wal.len() > MAX_SEGMENT_HARD_CAP {
        return Err(WalError::new(
            ErrorCode::EIoSegmentTooLarge,
            format!(
                "segment size {} exceeds hard cap {MAX_SEGMENT_HARD_CAP}",
                wal.len()
            ),
        ));
    }

    let file_len = wal.len();
    let mut offset = 0usize;

    while offset < file_len {
        let block = offset / block_size;
        let block_offset = offset % block_size;
        let rem_in_block = block_size - block_offset;
        let avail = file_len - offset;
        let next_block_start = block
            .checked_add(1)
            .and_then(|b| b.checked_mul(block_size))
            .unwrap_or(file_len)
            .min(file_len);

        if rem_in_block < HEADER_SIZE {
            let len = rem_in_block.min(avail);
            let slice = &wal[offset..offset + len];
            let all_zero = slice.iter().all(|&b| b == 0);
            let partial_eof = avail < rem_in_block;
            on_entry(FrameInspection::Trailer {
                offset,
                block,
                block_offset,
                length: len,
                all_zero,
                partial_eof,
            })?;
            offset = next_block_start;
            continue;
        }

        if avail < HEADER_SIZE {
            on_entry(FrameInspection::TruncatedHeader {
                offset,
                block,
                block_offset,
                available_bytes: avail,
            })?;
            break;
        }

        let stored_masked_crc = u32::from_le_bytes([
            wal[offset],
            wal[offset + 1],
            wal[offset + 2],
            wal[offset + 3],
        ]);
        let length = usize::from(u16::from_le_bytes([wal[offset + 4], wal[offset + 5]]));
        let raw_type = wal[offset + 6];

        if raw_type == 0 {
            let all_zero_rest = wal[offset..next_block_start].iter().all(|&b| b == 0);
            on_entry(FrameInspection::Anomaly {
                kind: AnomalyKind::ZeroType,
                offset,
                block,
                block_offset,
                raw_type,
                length,
                all_zero_rest_of_block: Some(all_zero_rest),
            })?;
            offset = next_block_start;
            continue;
        }

        if raw_type > 4 {
            on_entry(FrameInspection::Anomaly {
                kind: AnomalyKind::UnknownType,
                offset,
                block,
                block_offset,
                raw_type,
                length,
                all_zero_rest_of_block: None,
            })?;
            offset = next_block_start;
            continue;
        }

        if length > rem_in_block - HEADER_SIZE {
            on_entry(FrameInspection::Anomaly {
                kind: AnomalyKind::LengthExceedsBlock,
                offset,
                block,
                block_offset,
                raw_type,
                length,
                all_zero_rest_of_block: None,
            })?;
            offset = next_block_start;
            continue;
        }

        let payload_start = offset + HEADER_SIZE;
        let next_off = payload_start.checked_add(length);
        if next_off.is_none_or(|end| end > file_len) {
            on_entry(FrameInspection::TruncatedPayload {
                offset,
                block,
                block_offset,
                raw_type,
                declared_length: length,
                available_bytes: file_len - payload_start,
            })?;
            break;
        }

        let end = next_off.expect("checked <= file_len");
        let payload = &wal[payload_start..end];
        let computed_raw_crc = crc32c_with_type(raw_type, payload);
        let computed_masked_crc = mask_crc(computed_raw_crc);
        let fragment_type = FragmentType::from_u8(raw_type).expect("raw_type in 1..=4");

        on_entry(FrameInspection::Fragment {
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
        })?;
        offset = end;
    }

    Ok(())
}
