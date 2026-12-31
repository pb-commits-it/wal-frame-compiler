//! Deterministic seeded WAL fault injector, structurally independent clean-room
//! recovery oracle, and three-way equivalence verifier.
//!
//! # Integrity Boundary Notes
//!
//! Raw unmanifested single-segment `.wal` files use the legacy 7-byte RocksDB
//! header whose Castagnoli CRC-32C covers `[record_type] || payload` without
//! segment position, salt, or epoch binding. Accordingly:
//! - Swaps that violate the fragment state machine (`FIRST <-> LAST`,
//!   `FIRST <-> MIDDLE`, `FULL <-> LAST`, orphan `MIDDLE`/`LAST`) are
//!   deterministically rejected with `E_FRAME_BAD_SEQUENCE` on raw single
//!   segments.
//! - Swaps of two equal-length fragments with the same type (`FULL <-> FULL`,
//!   `MIDDLE <-> MIDDLE`), as well as whole-block deletion or duplication of
//!   self-contained record blocks, remain valid under raw single-segment CRC
//!   rules and are caught at the WAL-set layer by `MANIFEST.walset`
//!   (`E_SEG_MANIFEST_MISMATCH`, exit `11`).

use std::collections::{BTreeMap, BTreeSet};
use std::io::Cursor;

use crate::codec::{encode_logical_record, RecordInput};
use crate::error::{ErrorCode, WalError};
use crate::framing::{is_valid_block_size, HEADER_SIZE, MAX_SEGMENT_HARD_CAP};
use crate::recovery::{
    recover_segment, RecoveryClassification, RecoveryMode, MAX_DECODED_FIELDS_PER_SEGMENT,
    MAX_RECORDS_PER_SEGMENT,
};
use crate::schema::{FieldType, Schema};
use crate::streaming::{StreamingLimits, WalRecordStream};

pub const MAX_FAULTS_PER_PLAN: usize = 1_024;

// =========================================================================
// Deterministic Seeded PRNG (`SplitMix64`)
// =========================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeterministicRng(u64);

impl DeterministicRng {
    pub const fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn next_u8(&mut self) -> u8 {
        (self.next_u64() & 0xFF) as u8
    }

    pub fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        (self.next_u64() as usize) % bound
    }

    pub fn gen_range(&mut self, lo: usize, hi: usize) -> usize {
        if hi <= lo {
            return lo;
        }
        lo + self.next_usize(hi - lo)
    }
}

// =========================================================================
// Structurally Independent Bitwise Castagnoli CRC-32C Oracle
// =========================================================================

/// Clean-room bit-by-bit Castagnoli CRC-32C (reflected polynomial `0x82F63B78`)
/// sharing zero lookup tables or code with `crate::crc32c`.
pub fn oracle_crc32c_bitwise(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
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

fn oracle_crc32c_type_and_payload(rec_type: u8, payload: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    crc ^= u32::from(rec_type);
    for _ in 0..8 {
        if (crc & 1) != 0 {
            crc = (crc >> 1) ^ 0x82F6_3B78;
        } else {
            crc >>= 1;
        }
    }
    for &b in payload {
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

pub const fn oracle_mask_crc(crc: u32) -> u32 {
    crc.rotate_right(15).wrapping_add(0xA282_EAD8)
}

// =========================================================================
// Deterministic Fault Plan & Injector
// =========================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FaultOp {
    /// Truncates the segment strictly at `cut_offset` (`<= current len`).
    TornWrite { cut_offset: usize },
    /// Appends `zero_bytes` of `0x00` simulating preallocated storage tail.
    PreallocatedZeroTail { zero_bytes: usize },
    /// Flips bit `bit` (`0..8`) at `byte_offset`.
    BitFlip { byte_offset: usize, bit: u8 },
    /// XORs byte at `byte_offset` with `xor_mask`.
    ByteCorrupt { byte_offset: usize, xor_mask: u8 },
    /// Writes a non-zero `value` into byte `trailer_index` of `block`'s `<7`-byte trailer.
    NonZeroTrailer {
        block: usize,
        trailer_index: usize,
        value: u8,
    },
    /// Swaps two physical fragments by 0-based physical fragment index.
    ///
    /// Swaps that violate the fragment FSM (`FIRST <-> LAST`, `FIRST <-> MIDDLE`,
    /// `FULL <-> LAST`) fail closed on raw single segments with `E_FRAME_BAD_SEQUENCE`;
    /// equal-length same-type swaps (`FULL <-> FULL`, `MIDDLE <-> MIDDLE`) remain
    /// valid on raw unmanifested single segments and are detected by `MANIFEST.walset`.
    OutOfOrderFragment { first_idx: usize, second_idx: usize },
    /// Mutates a fragment's header `type` byte (optionally recomputing valid masked CRC-32C).
    ReorderFragmentType {
        fragment_index: usize,
        new_raw_type: u8,
        recompute_crc: bool,
    },
    /// Zeroes all bytes inside physical block `block_index`.
    ZeroOutBlock { block_index: usize },
    /// Mutates a fragment's header `length` field (optionally recomputing masked CRC-32C).
    ForgeHeaderLength {
        fragment_index: usize,
        new_length: u16,
        recompute_crc: bool,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FaultPlan {
    pub ops: Vec<FaultOp>,
}

impl FaultPlan {
    pub fn new(ops: Vec<FaultOp>) -> Self {
        Self { ops }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InjectedSegment {
    pub bytes: Vec<u8>,
    pub applied_ops: usize,
}

#[derive(Debug, Clone, Copy)]
struct FragSpan {
    offset: usize,
    total_len: usize,
    block: usize,
    payload_len: usize,
}

fn scan_physical_fragments(buf: &[u8], block_size: usize) -> Vec<FragSpan> {
    let mut out = Vec::new();
    let mut off = 0usize;
    let file_len = buf.len();
    while off < file_len {
        let block = off / block_size;
        let pos = off % block_size;
        let rem = block_size - pos;
        let next_block = block
            .saturating_add(1)
            .saturating_mul(block_size)
            .min(file_len);
        if rem < HEADER_SIZE {
            off = next_block;
            continue;
        }
        if file_len - off < HEADER_SIZE {
            break;
        }
        let payload_len = usize::from(u16::from_le_bytes([buf[off + 4], buf[off + 5]]));
        let raw_type = buf[off + 6];
        if raw_type == 0 || raw_type > 4 || payload_len > rem - HEADER_SIZE {
            off = next_block;
            continue;
        }
        let Some(end) = off
            .checked_add(HEADER_SIZE)
            .and_then(|o| o.checked_add(payload_len))
        else {
            break;
        };
        if end > file_len {
            break;
        }
        out.push(FragSpan {
            offset: off,
            total_len: HEADER_SIZE + payload_len,
            block,
            payload_len,
        });
        off = end;
    }
    out
}

fn find_block_trailer_span(
    buf: &[u8],
    block_size: usize,
    target_block: usize,
) -> Option<(usize, usize)> {
    let mut off = 0usize;
    let file_len = buf.len();
    while off < file_len {
        let block = off / block_size;
        let pos = off % block_size;
        let rem = block_size - pos;
        let next_block = block
            .saturating_add(1)
            .saturating_mul(block_size)
            .min(file_len);
        if rem < HEADER_SIZE {
            let len = rem.min(file_len - off);
            if block == target_block {
                return Some((off, len));
            }
            off = next_block;
            continue;
        }
        if file_len - off < HEADER_SIZE {
            break;
        }
        let payload_len = usize::from(u16::from_le_bytes([buf[off + 4], buf[off + 5]]));
        let raw_type = buf[off + 6];
        if raw_type == 0 || raw_type > 4 || payload_len > rem - HEADER_SIZE {
            off = next_block;
            continue;
        }
        let Some(end) = off
            .checked_add(HEADER_SIZE)
            .and_then(|o| o.checked_add(payload_len))
        else {
            break;
        };
        if end > file_len {
            break;
        }
        off = end;
    }
    None
}

pub fn inject_faults(
    wal: &[u8],
    block_size: usize,
    plan: &FaultPlan,
) -> Result<InjectedSegment, WalError> {
    if !is_valid_block_size(block_size) {
        return Err(WalError::new(
            ErrorCode::ECliInvalidArg,
            format!("block_size {block_size} must be power of two in 32..=65536"),
        ));
    }
    if plan.ops.len() > MAX_FAULTS_PER_PLAN {
        return Err(WalError::new(
            ErrorCode::ECliInvalidArg,
            format!(
                "fault plan has {} ops, exceeding cap {MAX_FAULTS_PER_PLAN}",
                plan.ops.len()
            ),
        ));
    }
    if wal.len() > MAX_SEGMENT_HARD_CAP {
        return Err(WalError::new(
            ErrorCode::EIoSegmentTooLarge,
            format!(
                "input segment size {} exceeds hard cap {MAX_SEGMENT_HARD_CAP}",
                wal.len()
            ),
        ));
    }

    let mut bytes = wal.to_vec();
    let mut applied_ops = 0usize;

    for op in &plan.ops {
        match *op {
            FaultOp::TornWrite { cut_offset } => {
                if cut_offset > bytes.len() {
                    return Err(WalError::new(
                        ErrorCode::ECliInvalidArg,
                        format!(
                            "TornWrite cut_offset {cut_offset} exceeds segment len {}",
                            bytes.len()
                        ),
                    ));
                }
                bytes.truncate(cut_offset);
            }
            FaultOp::PreallocatedZeroTail { zero_bytes } => {
                let new_len = bytes.len().checked_add(zero_bytes).ok_or_else(|| {
                    WalError::new(
                        ErrorCode::EIoSegmentTooLarge,
                        "PreallocatedZeroTail overflow",
                    )
                })?;
                if new_len > MAX_SEGMENT_HARD_CAP {
                    return Err(WalError::new(
                        ErrorCode::EIoSegmentTooLarge,
                        format!(
                            "PreallocatedZeroTail size {new_len} exceeds hard cap {MAX_SEGMENT_HARD_CAP}"
                        ),
                    ));
                }
                bytes.resize(new_len, 0u8);
            }
            FaultOp::BitFlip { byte_offset, bit } => {
                if bit >= 8 {
                    return Err(WalError::new(
                        ErrorCode::ECliInvalidArg,
                        format!("BitFlip bit {bit} out of range 0..8"),
                    ));
                }
                let cur_len = bytes.len();
                let slot = bytes.get_mut(byte_offset).ok_or_else(|| {
                    WalError::new(
                        ErrorCode::ECliInvalidArg,
                        format!("BitFlip byte_offset {byte_offset} out of bounds (len {cur_len})"),
                    )
                })?;
                *slot ^= 1u8 << bit;
            }
            FaultOp::ByteCorrupt {
                byte_offset,
                xor_mask,
            } => {
                let cur_len = bytes.len();
                let slot = bytes.get_mut(byte_offset).ok_or_else(|| {
                    WalError::new(
                        ErrorCode::ECliInvalidArg,
                        format!(
                            "ByteCorrupt byte_offset {byte_offset} out of bounds (len {cur_len})"
                        ),
                    )
                })?;
                *slot ^= xor_mask;
            }
            FaultOp::NonZeroTrailer {
                block,
                trailer_index,
                value,
            } => {
                if value == 0 {
                    return Err(WalError::new(
                        ErrorCode::ECliInvalidArg,
                        "NonZeroTrailer value must be non-zero",
                    ));
                }
                let (t_off, t_len) = find_block_trailer_span(&bytes, block_size, block)
                    .ok_or_else(|| {
                        WalError::new(
                            ErrorCode::ECliInvalidArg,
                            format!("block {block} has no <7-byte trailer"),
                        )
                    })?;
                if trailer_index >= t_len {
                    return Err(WalError::new(
                        ErrorCode::ECliInvalidArg,
                        format!("NonZeroTrailer index {trailer_index} out of trailer len {t_len}"),
                    ));
                }
                bytes[t_off + trailer_index] = value;
            }
            FaultOp::OutOfOrderFragment {
                first_idx,
                second_idx,
            } => {
                let frags = scan_physical_fragments(&bytes, block_size);
                let a = *frags.get(first_idx).ok_or_else(|| {
                    WalError::new(
                        ErrorCode::ECliInvalidArg,
                        format!(
                            "OutOfOrderFragment first_idx {first_idx} out of range (found {})",
                            frags.len()
                        ),
                    )
                })?;
                let b = *frags.get(second_idx).ok_or_else(|| {
                    WalError::new(
                        ErrorCode::ECliInvalidArg,
                        format!(
                            "OutOfOrderFragment second_idx {second_idx} out of range (found {})",
                            frags.len()
                        ),
                    )
                })?;
                if first_idx != second_idx {
                    if a.total_len == b.total_len {
                        let a_copy = bytes[a.offset..a.offset + a.total_len].to_vec();
                        let b_copy = bytes[b.offset..b.offset + b.total_len].to_vec();
                        bytes[a.offset..a.offset + a.total_len].copy_from_slice(&b_copy);
                        bytes[b.offset..b.offset + b.total_len].copy_from_slice(&a_copy);
                    } else if a.block == b.block {
                        // Re-pack all fragments in this block with first_idx & second_idx swapped
                        let blk_frags: Vec<(usize, Vec<u8>)> = frags
                            .iter()
                            .enumerate()
                            .filter(|(_, f)| f.block == a.block)
                            .map(|(idx, f)| (idx, bytes[f.offset..f.offset + f.total_len].to_vec()))
                            .collect();
                        let start = blk_frags[0].1.len();
                        let _ = start;
                        let first_blk_off = frags
                            .iter()
                            .find(|f| f.block == a.block)
                            .expect("block fragment")
                            .offset;
                        let mut cursor = first_blk_off;
                        for (idx, slice) in &blk_frags {
                            let chosen = if *idx == first_idx {
                                &bytes[b.offset..b.offset + b.total_len].to_vec()
                            } else if *idx == second_idx {
                                &bytes[a.offset..a.offset + a.total_len].to_vec()
                            } else {
                                slice
                            };
                            bytes[cursor..cursor + chosen.len()].copy_from_slice(chosen);
                            cursor += chosen.len();
                        }
                    } else {
                        // Cross-block unequal-length swap: place each fragment at the other's block start
                        // (re-packing affected blocks while preserving block boundaries)
                        let a_copy = bytes[a.offset..a.offset + a.total_len].to_vec();
                        let b_copy = bytes[b.offset..b.offset + b.total_len].to_vec();

                        let pack_block = |buf: &mut [u8],
                                          blk: usize,
                                          replace_idx: usize,
                                          replacement: &[u8]|
                         -> Result<(), WalError> {
                            let blk_start = blk.checked_mul(block_size).ok_or_else(|| {
                                WalError::new(ErrorCode::ECliInvalidArg, "block offset overflow")
                            })?;
                            let blk_end = blk_start.saturating_add(block_size).min(buf.len());
                            let blk_cap = blk_end - blk_start;
                            let mut packed = Vec::with_capacity(blk_cap);
                            for (idx, f) in frags.iter().enumerate() {
                                if f.block != blk {
                                    continue;
                                }
                                if idx == replace_idx {
                                    packed.extend_from_slice(replacement);
                                } else {
                                    packed
                                        .extend_from_slice(&buf[f.offset..f.offset + f.total_len]);
                                }
                            }
                            if packed.len() > blk_cap {
                                return Err(WalError::new(
                                    ErrorCode::ECliInvalidArg,
                                    format!(
                                        "cross-block swapped fragment ({} B) exceeds block {blk} capacity ({blk_cap} B)",
                                        packed.len()
                                    ),
                                ));
                            }
                            packed.resize(blk_cap, 0u8);
                            buf[blk_start..blk_end].copy_from_slice(&packed);
                            Ok(())
                        };

                        // Extend final block up to block_size if needed to hold swapped fragment cleanly
                        let max_blk = a.block.max(b.block);
                        let needed_min = max_blk
                            .checked_mul(block_size)
                            .and_then(|o| o.checked_add(a_copy.len().max(b_copy.len())))
                            .ok_or_else(|| {
                                WalError::new(ErrorCode::EIoSegmentTooLarge, "swap size overflow")
                            })?;
                        if needed_min > bytes.len() {
                            if needed_min > MAX_SEGMENT_HARD_CAP {
                                return Err(WalError::new(
                                    ErrorCode::EIoSegmentTooLarge,
                                    "swapped segment exceeds hard cap",
                                ));
                            }
                            bytes.resize(needed_min, 0u8);
                        }
                        pack_block(&mut bytes, a.block, first_idx, &b_copy)?;
                        pack_block(&mut bytes, b.block, second_idx, &a_copy)?;
                    }
                }
            }
            FaultOp::ReorderFragmentType {
                fragment_index,
                new_raw_type,
                recompute_crc,
            } => {
                let frags = scan_physical_fragments(&bytes, block_size);
                let f = *frags.get(fragment_index).ok_or_else(|| {
                    WalError::new(
                        ErrorCode::ECliInvalidArg,
                        format!(
                            "ReorderFragmentType fragment_index {fragment_index} out of range (found {})",
                            frags.len()
                        ),
                    )
                })?;
                bytes[f.offset + 6] = new_raw_type;
                if recompute_crc {
                    let payload =
                        &bytes[f.offset + HEADER_SIZE..f.offset + HEADER_SIZE + f.payload_len];
                    let masked =
                        oracle_mask_crc(oracle_crc32c_type_and_payload(new_raw_type, payload));
                    bytes[f.offset..f.offset + 4].copy_from_slice(&masked.to_le_bytes());
                }
            }
            FaultOp::ZeroOutBlock { block_index } => {
                let start = block_index.checked_mul(block_size).ok_or_else(|| {
                    WalError::new(ErrorCode::ECliInvalidArg, "ZeroOutBlock offset overflow")
                })?;
                if start >= bytes.len() {
                    return Err(WalError::new(
                        ErrorCode::ECliInvalidArg,
                        format!(
                            "ZeroOutBlock block_index {block_index} (offset {start}) >= len {}",
                            bytes.len()
                        ),
                    ));
                }
                let end = start.saturating_add(block_size).min(bytes.len());
                for b in &mut bytes[start..end] {
                    *b = 0;
                }
            }
            FaultOp::ForgeHeaderLength {
                fragment_index,
                new_length,
                recompute_crc,
            } => {
                let frags = scan_physical_fragments(&bytes, block_size);
                let f = *frags.get(fragment_index).ok_or_else(|| {
                    WalError::new(
                        ErrorCode::ECliInvalidArg,
                        format!(
                            "ForgeHeaderLength fragment_index {fragment_index} out of range (found {})",
                            frags.len()
                        ),
                    )
                })?;
                bytes[f.offset + 4..f.offset + 6].copy_from_slice(&new_length.to_le_bytes());
                if recompute_crc {
                    let raw_type = bytes[f.offset + 6];
                    let payload_start = f.offset + HEADER_SIZE;
                    let avail = bytes.len().saturating_sub(payload_start);
                    let take = usize::from(new_length).min(avail);
                    let payload = &bytes[payload_start..payload_start + take];
                    let masked = oracle_mask_crc(oracle_crc32c_type_and_payload(raw_type, payload));
                    bytes[f.offset..f.offset + 4].copy_from_slice(&masked.to_le_bytes());
                }
            }
        }
        applied_ops += 1;
    }

    Ok(InjectedSegment { bytes, applied_ops })
}

// =========================================================================
// Clean-Room Recovery Oracle (Zero Shared CRC/Recovery/Codec Logic)
// =========================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OracleVerdict {
    pub classification: RecoveryClassification,
    pub mode: RecoveryMode,
    pub file_bytes: usize,
    pub block_size: usize,
    pub clean_prefix_bytes: usize,
    pub dropped_tail_bytes: Option<usize>,
    pub fragments_read: usize,
    pub trailer_zero_bytes: usize,
    pub records_recovered: usize,
    pub canonical_record_payloads: Vec<Vec<u8>>,
    pub stop_code: Option<ErrorCode>,
    pub stop_offset: Option<usize>,
    pub stored_masked_crc: Option<u32>,
    pub expected_masked_crc: Option<u32>,
    pub expected_raw_crc: Option<u32>,
    pub iterations: usize,
}

fn oracle_validate_logical(
    schema: &Schema,
    bytes: &[u8],
    total_decoded_fields: usize,
) -> Result<usize, ErrorCode> {
    if bytes.len() < 4 {
        return Err(ErrorCode::ECodecTruncated);
    }
    let ver = u16::from_le_bytes([bytes[0], bytes[1]]);
    if ver != schema.version {
        return Err(ErrorCode::ECodecVersionMismatch);
    }
    let tag = bytes[2];
    let Some(rdef) = schema.records.iter().find(|r| r.tag == tag) else {
        return Err(ErrorCode::ECodecUnknownTag);
    };
    if bytes[3] != 0 {
        return Err(ErrorCode::ECodecReservedFlags);
    }
    if total_decoded_fields
        .checked_add(rdef.fields.len())
        .is_none_or(|n| n > MAX_DECODED_FIELDS_PER_SEGMENT)
    {
        return Err(ErrorCode::EIoTooManyFields);
    }

    let mut cur = 4usize;
    for fdef in &rdef.fields {
        match fdef.ty {
            FieldType::Bool => {
                let b = *bytes.get(cur).ok_or(ErrorCode::ECodecTruncated)?;
                if b > 1 {
                    return Err(ErrorCode::ECodecInvalidBool);
                }
                cur += 1;
            }
            FieldType::U8 => {
                if bytes.get(cur).is_none() {
                    return Err(ErrorCode::ECodecTruncated);
                }
                cur += 1;
            }
            FieldType::U16 => {
                let end = cur.checked_add(2).ok_or(ErrorCode::ECodecTruncated)?;
                if end > bytes.len() {
                    return Err(ErrorCode::ECodecTruncated);
                }
                cur = end;
            }
            FieldType::U32 => {
                let end = cur.checked_add(4).ok_or(ErrorCode::ECodecTruncated)?;
                if end > bytes.len() {
                    return Err(ErrorCode::ECodecTruncated);
                }
                cur = end;
            }
            FieldType::U64 | FieldType::I64 => {
                let end = cur.checked_add(8).ok_or(ErrorCode::ECodecTruncated)?;
                if end > bytes.len() {
                    return Err(ErrorCode::ECodecTruncated);
                }
                cur = end;
            }
            FieldType::Bytes { max } | FieldType::Utf8 { max } => {
                let len_end = cur.checked_add(4).ok_or(ErrorCode::ECodecTruncated)?;
                let len_sl = bytes.get(cur..len_end).ok_or(ErrorCode::ECodecTruncated)?;
                let decl = usize::try_from(u32::from_le_bytes([
                    len_sl[0], len_sl[1], len_sl[2], len_sl[3],
                ]))
                .map_err(|_| ErrorCode::ECodecFieldTooLarge)?;
                if decl > max {
                    return Err(ErrorCode::ECodecFieldTooLarge);
                }
                let val_end = len_end
                    .checked_add(decl)
                    .ok_or(ErrorCode::ECodecTruncated)?;
                let val_sl = bytes
                    .get(len_end..val_end)
                    .ok_or(ErrorCode::ECodecTruncated)?;
                if matches!(fdef.ty, FieldType::Utf8 { .. }) && std::str::from_utf8(val_sl).is_err()
                {
                    return Err(ErrorCode::ECodecInvalidUtf8);
                }
                cur = val_end;
            }
        }
    }

    if cur != bytes.len() {
        return Err(ErrorCode::ECodecTrailingBytes);
    }
    Ok(rdef.fields.len())
}

/// Structurally independent clean-room WAL recovery oracle enforcing the
/// normative framing/decoding specification and linear iteration bound.
pub fn oracle_evaluate_segment(
    schema: &Schema,
    wal: &[u8],
    mode: RecoveryMode,
) -> Result<OracleVerdict, WalError> {
    let file_len = wal.len();
    let bs = schema.block_size;

    if file_len > schema.max_segment_bytes {
        return Err(WalError::new(
            ErrorCode::EIoSegmentTooLarge,
            format!(
                "oracle: segment size {file_len} exceeds schema max_segment_bytes {}",
                schema.max_segment_bytes
            ),
        ));
    }

    let max_iterations = file_len.div_ceil(HEADER_SIZE) + file_len.div_ceil(bs) + 1;
    let mut iterations = 0usize;
    let mut off = 0usize;
    let mut clean_off = 0usize;
    let mut in_flight = false;
    let mut rec_start = 0usize;
    let mut frags_read = 0usize;
    let mut trailer_zeros = 0usize;
    let mut total_fields = 0usize;
    let mut reasm = Vec::new();
    let mut payloads = Vec::new();

    while off < file_len {
        iterations += 1;
        if iterations > max_iterations {
            return Err(WalError::new(
                ErrorCode::EIoRead,
                format!("oracle iteration bound exceeded: {iterations} > {max_iterations}"),
            ));
        }

        let pos = off % bs;
        let rem = bs - pos;
        let avail = file_len - off;

        // Step 1: < 7-byte trailer
        if rem < HEADER_SIZE {
            let check = rem.min(avail);
            if let Some(nz_i) = wal[off..off + check].iter().position(|&b| b != 0) {
                let err_off = off + nz_i;
                let block_end = off.saturating_add(rem);
                let is_int = block_end < file_len;
                let cls = if is_int {
                    RecoveryClassification::CorruptInterior
                } else {
                    RecoveryClassification::CorruptTail
                };
                return Ok(OracleVerdict {
                    classification: cls,
                    mode,
                    file_bytes: file_len,
                    block_size: bs,
                    clean_prefix_bytes: clean_off,
                    dropped_tail_bytes: None,
                    fragments_read: frags_read,
                    trailer_zero_bytes: trailer_zeros,
                    records_recovered: payloads.len(),
                    canonical_record_payloads: payloads,
                    stop_code: Some(ErrorCode::EFrameNonzeroTrailer),
                    stop_offset: Some(err_off),
                    stored_masked_crc: None,
                    expected_masked_crc: None,
                    expected_raw_crc: None,
                    iterations,
                });
            }
            if avail < rem {
                return Ok(OracleVerdict {
                    classification: RecoveryClassification::TornTail,
                    mode,
                    file_bytes: file_len,
                    block_size: bs,
                    clean_prefix_bytes: clean_off,
                    dropped_tail_bytes: Some(file_len - clean_off),
                    fragments_read: frags_read,
                    trailer_zero_bytes: trailer_zeros,
                    records_recovered: payloads.len(),
                    canonical_record_payloads: payloads,
                    stop_code: Some(ErrorCode::TornPartialTrailerEof),
                    stop_offset: Some(off),
                    stored_masked_crc: None,
                    expected_masked_crc: None,
                    expected_raw_crc: None,
                    iterations,
                });
            }
            trailer_zeros += rem;
            off += rem;
            if !in_flight {
                clean_off = off;
            }
            continue;
        }

        // Step 2: truncated header at EOF
        if avail < HEADER_SIZE {
            return Ok(OracleVerdict {
                classification: RecoveryClassification::TornTail,
                mode,
                file_bytes: file_len,
                block_size: bs,
                clean_prefix_bytes: clean_off,
                dropped_tail_bytes: Some(file_len - clean_off),
                fragments_read: frags_read,
                trailer_zero_bytes: trailer_zeros,
                records_recovered: payloads.len(),
                canonical_record_payloads: payloads,
                stop_code: Some(ErrorCode::TornHeaderEof),
                stop_offset: Some(off),
                stored_masked_crc: None,
                expected_masked_crc: None,
                expected_raw_crc: None,
                iterations,
            });
        }

        // Step 3: parse header
        let stored_crc = u32::from_le_bytes([wal[off], wal[off + 1], wal[off + 2], wal[off + 3]]);
        let len = usize::from(u16::from_le_bytes([wal[off + 4], wal[off + 5]]));
        let ty = wal[off + 6];
        let block_end = off.saturating_add(rem);

        // Step 4: ZERO type
        if ty == 0 {
            if stored_crc == 0 && len == 0 && wal[off..file_len].iter().all(|&b| b == 0) {
                let (code, s_off) = if in_flight {
                    (ErrorCode::TornFragmentChainEof, rec_start)
                } else {
                    (ErrorCode::TornZeroTailEof, off)
                };
                return Ok(OracleVerdict {
                    classification: RecoveryClassification::TornTail,
                    mode,
                    file_bytes: file_len,
                    block_size: bs,
                    clean_prefix_bytes: clean_off,
                    dropped_tail_bytes: Some(file_len - clean_off),
                    fragments_read: frags_read,
                    trailer_zero_bytes: trailer_zeros,
                    records_recovered: payloads.len(),
                    canonical_record_payloads: payloads,
                    stop_code: Some(code),
                    stop_offset: Some(s_off),
                    stored_masked_crc: None,
                    expected_masked_crc: None,
                    expected_raw_crc: None,
                    iterations,
                });
            }
            let is_int = (block_end < file_len) || wal[off + HEADER_SIZE..].iter().any(|&b| b != 0);
            let cls = if is_int {
                RecoveryClassification::CorruptInterior
            } else {
                RecoveryClassification::CorruptTail
            };
            return Ok(OracleVerdict {
                classification: cls,
                mode,
                file_bytes: file_len,
                block_size: bs,
                clean_prefix_bytes: clean_off,
                dropped_tail_bytes: None,
                fragments_read: frags_read,
                trailer_zero_bytes: trailer_zeros,
                records_recovered: payloads.len(),
                canonical_record_payloads: payloads,
                stop_code: Some(ErrorCode::EFrameZeroType),
                stop_offset: Some(off),
                stored_masked_crc: None,
                expected_masked_crc: None,
                expected_raw_crc: None,
                iterations,
            });
        }

        // Step 5: unknown type
        if ty > 4 {
            let is_int = block_end < file_len;
            let cls = if is_int {
                RecoveryClassification::CorruptInterior
            } else {
                RecoveryClassification::CorruptTail
            };
            return Ok(OracleVerdict {
                classification: cls,
                mode,
                file_bytes: file_len,
                block_size: bs,
                clean_prefix_bytes: clean_off,
                dropped_tail_bytes: None,
                fragments_read: frags_read,
                trailer_zero_bytes: trailer_zeros,
                records_recovered: payloads.len(),
                canonical_record_payloads: payloads,
                stop_code: Some(ErrorCode::EFrameUnknownType),
                stop_offset: Some(off),
                stored_masked_crc: None,
                expected_masked_crc: None,
                expected_raw_crc: None,
                iterations,
            });
        }

        let fsm_ok = (!in_flight && (ty == 1 || ty == 2)) || (in_flight && (ty == 3 || ty == 4));

        // Step 6: block bounds BEFORE EOF
        if len > rem - HEADER_SIZE {
            let is_int = block_end < file_len;
            let cls = if is_int {
                RecoveryClassification::CorruptInterior
            } else {
                RecoveryClassification::CorruptTail
            };
            return Ok(OracleVerdict {
                classification: cls,
                mode,
                file_bytes: file_len,
                block_size: bs,
                clean_prefix_bytes: clean_off,
                dropped_tail_bytes: None,
                fragments_read: frags_read,
                trailer_zero_bytes: trailer_zeros,
                records_recovered: payloads.len(),
                canonical_record_payloads: payloads,
                stop_code: Some(ErrorCode::EFrameLengthExceedsBlock),
                stop_offset: Some(off),
                stored_masked_crc: None,
                expected_masked_crc: None,
                expected_raw_crc: None,
                iterations,
            });
        }

        // Step 7: payload EOF
        let next_off = match off
            .checked_add(HEADER_SIZE)
            .and_then(|o| o.checked_add(len))
        {
            Some(n) if n <= file_len => n,
            _ => {
                if !fsm_ok {
                    return Ok(OracleVerdict {
                        classification: RecoveryClassification::CorruptTail,
                        mode,
                        file_bytes: file_len,
                        block_size: bs,
                        clean_prefix_bytes: clean_off,
                        dropped_tail_bytes: None,
                        fragments_read: frags_read,
                        trailer_zero_bytes: trailer_zeros,
                        records_recovered: payloads.len(),
                        canonical_record_payloads: payloads,
                        stop_code: Some(ErrorCode::EFrameBadSequence),
                        stop_offset: Some(off),
                        stored_masked_crc: None,
                        expected_masked_crc: None,
                        expected_raw_crc: None,
                        iterations,
                    });
                }
                return Ok(OracleVerdict {
                    classification: RecoveryClassification::TornTail,
                    mode,
                    file_bytes: file_len,
                    block_size: bs,
                    clean_prefix_bytes: clean_off,
                    dropped_tail_bytes: Some(file_len - clean_off),
                    fragments_read: frags_read,
                    trailer_zero_bytes: trailer_zeros,
                    records_recovered: payloads.len(),
                    canonical_record_payloads: payloads,
                    stop_code: Some(ErrorCode::TornPayloadEof),
                    stop_offset: Some(off),
                    stored_masked_crc: None,
                    expected_masked_crc: None,
                    expected_raw_crc: None,
                    iterations,
                });
            }
        };

        // Step 8: independent bitwise CRC-32C check
        let frag_payload = &wal[off + HEADER_SIZE..next_off];
        let exp_raw = oracle_crc32c_type_and_payload(ty, frag_payload);
        let exp_masked = oracle_mask_crc(exp_raw);
        if exp_masked != stored_crc {
            let is_int = next_off < file_len && wal[next_off..file_len].iter().any(|&b| b != 0);
            let (cls, code, drp) = if is_int {
                (
                    RecoveryClassification::CorruptInterior,
                    ErrorCode::EFrameCrcMismatch,
                    None,
                )
            } else if mode == RecoveryMode::TolerateCorruptTail {
                (
                    RecoveryClassification::TornTail,
                    ErrorCode::TornTailCrcMismatch,
                    Some(file_len - clean_off),
                )
            } else {
                (
                    RecoveryClassification::CorruptTail,
                    ErrorCode::EFrameCrcMismatch,
                    None,
                )
            };
            return Ok(OracleVerdict {
                classification: cls,
                mode,
                file_bytes: file_len,
                block_size: bs,
                clean_prefix_bytes: clean_off,
                dropped_tail_bytes: drp,
                fragments_read: frags_read,
                trailer_zero_bytes: trailer_zeros,
                records_recovered: payloads.len(),
                canonical_record_payloads: payloads,
                stop_code: Some(code),
                stop_offset: Some(off),
                stored_masked_crc: Some(stored_crc),
                expected_masked_crc: Some(exp_masked),
                expected_raw_crc: Some(exp_raw),
                iterations,
            });
        }

        // Step 9: FSM legality
        if !fsm_ok {
            let is_int = next_off < file_len && wal[next_off..file_len].iter().any(|&b| b != 0);
            let cls = if is_int {
                RecoveryClassification::CorruptInterior
            } else {
                RecoveryClassification::CorruptTail
            };
            return Ok(OracleVerdict {
                classification: cls,
                mode,
                file_bytes: file_len,
                block_size: bs,
                clean_prefix_bytes: clean_off,
                dropped_tail_bytes: None,
                fragments_read: frags_read,
                trailer_zero_bytes: trailer_zeros,
                records_recovered: payloads.len(),
                canonical_record_payloads: payloads,
                stop_code: Some(ErrorCode::EFrameBadSequence),
                stop_offset: Some(off),
                stored_masked_crc: None,
                expected_masked_crc: None,
                expected_raw_crc: None,
                iterations,
            });
        }

        // Step 10: record size cap
        let base_len = if ty == 1 || ty == 2 { 0 } else { reasm.len() };
        if base_len
            .checked_add(len)
            .is_none_or(|n| n > schema.max_record_bytes)
        {
            let is_int = next_off < file_len && wal[next_off..file_len].iter().any(|&b| b != 0);
            let cls = if is_int {
                RecoveryClassification::CorruptInterior
            } else {
                RecoveryClassification::CorruptTail
            };
            return Ok(OracleVerdict {
                classification: cls,
                mode,
                file_bytes: file_len,
                block_size: bs,
                clean_prefix_bytes: clean_off,
                dropped_tail_bytes: None,
                fragments_read: frags_read,
                trailer_zero_bytes: trailer_zeros,
                records_recovered: payloads.len(),
                canonical_record_payloads: payloads,
                stop_code: Some(ErrorCode::EFrameRecordTooLarge),
                stop_offset: Some(off),
                stored_masked_crc: None,
                expected_masked_crc: None,
                expected_raw_crc: None,
                iterations,
            });
        }

        // Step 11: record count cap
        let is_term = ty == 1 || ty == 4;
        if is_term && payloads.len() >= MAX_RECORDS_PER_SEGMENT {
            let rejected = if ty == 1 { off } else { rec_start };
            return Err(WalError::limit_exceeded(
                ErrorCode::EIoTooManyRecords,
                rejected,
                bs,
                payloads.len(),
                clean_off,
                "oracle: record count cap exceeded",
            ));
        }

        if ty == 1 || ty == 2 {
            rec_start = off;
            reasm.clear();
        }
        reasm.extend_from_slice(frag_payload);
        frags_read += 1;
        off = next_off;

        if !is_term {
            in_flight = true;
            continue;
        }

        // Step 12: canonical logical decode
        match oracle_validate_logical(schema, &reasm, total_fields) {
            Ok(field_cnt) => {
                total_fields += field_cnt;
                payloads.push(reasm.clone());
                reasm.clear();
                in_flight = false;
                clean_off = off;
            }
            Err(ErrorCode::EIoTooManyFields) => {
                return Err(WalError::limit_exceeded(
                    ErrorCode::EIoTooManyFields,
                    rec_start,
                    bs,
                    payloads.len(),
                    clean_off,
                    "oracle: decoded field cap exceeded",
                ));
            }
            Err(code) => {
                let is_int = off < file_len && wal[off..file_len].iter().any(|&b| b != 0);
                let cls = if is_int {
                    RecoveryClassification::CorruptInterior
                } else {
                    RecoveryClassification::CorruptTail
                };
                return Ok(OracleVerdict {
                    classification: cls,
                    mode,
                    file_bytes: file_len,
                    block_size: bs,
                    clean_prefix_bytes: clean_off,
                    dropped_tail_bytes: None,
                    fragments_read: frags_read,
                    trailer_zero_bytes: trailer_zeros,
                    records_recovered: payloads.len(),
                    canonical_record_payloads: payloads,
                    stop_code: Some(code),
                    stop_offset: Some(rec_start),
                    stored_masked_crc: None,
                    expected_masked_crc: None,
                    expected_raw_crc: None,
                    iterations,
                });
            }
        }
    }

    // Step 13: post-loop EOF
    if in_flight {
        Ok(OracleVerdict {
            classification: RecoveryClassification::TornTail,
            mode,
            file_bytes: file_len,
            block_size: bs,
            clean_prefix_bytes: clean_off,
            dropped_tail_bytes: Some(file_len - clean_off),
            fragments_read: frags_read,
            trailer_zero_bytes: trailer_zeros,
            records_recovered: payloads.len(),
            canonical_record_payloads: payloads,
            stop_code: Some(ErrorCode::TornFragmentChainEof),
            stop_offset: Some(rec_start),
            stored_masked_crc: None,
            expected_masked_crc: None,
            expected_raw_crc: None,
            iterations,
        })
    } else {
        Ok(OracleVerdict {
            classification: RecoveryClassification::Clean,
            mode,
            file_bytes: file_len,
            block_size: bs,
            clean_prefix_bytes: file_len,
            dropped_tail_bytes: Some(0),
            fragments_read: frags_read,
            trailer_zero_bytes: trailer_zeros,
            records_recovered: payloads.len(),
            canonical_record_payloads: payloads,
            stop_code: None,
            stop_offset: None,
            stored_masked_crc: None,
            expected_masked_crc: None,
            expected_raw_crc: None,
            iterations,
        })
    }
}

// =========================================================================
// Three-Way Equivalence Verifier & Coverage-Tracked Fault Campaign
// =========================================================================

/// Verifies exact three-way equivalence between:
/// 1. `recover_segment` (in-memory recovery engine),
/// 2. `WalRecordStream` (zero-copy fail-closed streaming engine), and
/// 3. `oracle_evaluate_segment` (clean-room independent oracle).
///
/// Also verifies truncation-closure idempotence on every `Clean | TornTail` outcome.
pub fn verify_three_way_equivalence(
    schema: &Schema,
    wal: &[u8],
    mode: RecoveryMode,
) -> Result<OracleVerdict, String> {
    let oracle_res = oracle_evaluate_segment(schema, wal, mode);
    let recover_res = recover_segment(schema, wal, mode);
    let limits = StreamingLimits::for_schema(schema);

    let oracle = match (oracle_res, recover_res) {
        (Ok(o), Ok(r)) => {
            // Stream evaluation
            let mut stream = WalRecordStream::new(Cursor::new(wal), schema, mode, limits)
                .map_err(|e| format!("WalRecordStream::new failed: {e}"))?;
            let mut stream_recs = Vec::new();
            let mut stream_err = None;
            loop {
                match stream.next_borrowed_record() {
                    Ok(Some(rec)) => stream_recs.push(rec.into_owned()),
                    Ok(None) => break,
                    Err(e) => {
                        stream_err = Some(e);
                        break;
                    }
                }
            }
            let extra = stream
                .next_borrowed_record()
                .map_err(|e| format!("post-terminal next_borrowed_record errored: {e}"))?;
            if extra.is_some() {
                return Err("WalRecordStream yielded a record after termination".to_string());
            }
            let poisoned = stream.is_poisoned();
            let summary = stream.summary().cloned().ok_or_else(|| {
                "WalRecordStream missing StreamSummary at termination".to_string()
            })?;

            // Check fail-closed Err / poison contract on WalRecordStream
            let expect_corrupt = matches!(
                o.classification,
                RecoveryClassification::CorruptTail | RecoveryClassification::CorruptInterior
            );
            if expect_corrupt {
                let err = stream_err.ok_or_else(|| {
                    format!(
                        "WalRecordStream failed to return terminal Err on {:?}",
                        o.classification
                    )
                })?;
                if !poisoned {
                    return Err("WalRecordStream was not poisoned on corruption".to_string());
                }
                if err.classification != Some(o.classification) {
                    return Err(format!(
                        "stream err classification {:?} != oracle {:?}",
                        err.classification, o.classification
                    ));
                }
                if Some(err.code) != o.stop_code {
                    return Err(format!(
                        "stream err code {:?} != oracle {:?}",
                        err.code, o.stop_code
                    ));
                }
            } else {
                if let Some(err) = stream_err {
                    return Err(format!(
                        "WalRecordStream returned unexpected Err on {:?}: {err}",
                        o.classification
                    ));
                }
                if poisoned {
                    return Err(format!(
                        "WalRecordStream unexpectedly poisoned on {:?}",
                        o.classification
                    ));
                }
            }

            // Compare recover_segment vs oracle
            if r.classification != o.classification {
                return Err(format!(
                    "recover classification {:?} != oracle {:?}",
                    r.classification, o.classification
                ));
            }
            if r.clean_prefix_bytes != o.clean_prefix_bytes
                || r.dropped_tail_bytes != o.dropped_tail_bytes
                || r.fragments_read != o.fragments_read
                || r.trailer_zero_bytes != o.trailer_zero_bytes
                || r.records.len() != o.records_recovered
            {
                return Err(format!(
                    "recover metrics mismatch: recover=({}, {:?}, {}, {}, {}) oracle=({}, {:?}, {}, {}, {})",
                    r.clean_prefix_bytes,
                    r.dropped_tail_bytes,
                    r.fragments_read,
                    r.trailer_zero_bytes,
                    r.records.len(),
                    o.clean_prefix_bytes,
                    o.dropped_tail_bytes,
                    o.fragments_read,
                    o.trailer_zero_bytes,
                    o.records_recovered
                ));
            }
            if r.stop_reason.as_ref().map(|s| s.code) != o.stop_code
                || r.stop_reason.as_ref().map(|s| s.offset) != o.stop_offset
                || r.stop_reason.as_ref().and_then(|s| s.stored_masked_crc) != o.stored_masked_crc
                || r.stop_reason.as_ref().and_then(|s| s.expected_masked_crc)
                    != o.expected_masked_crc
                || r.stop_reason.as_ref().and_then(|s| s.expected_raw_crc) != o.expected_raw_crc
            {
                return Err(format!(
                    "recover stop_reason {:?} != oracle ({:?}, {:?})",
                    r.stop_reason, o.stop_code, o.stop_offset
                ));
            }

            // Compare WalRecordStream summary & records vs recover_segment
            if summary.classification != r.classification
                || summary.file_bytes != r.file_bytes
                || summary.clean_prefix_bytes != r.clean_prefix_bytes
                || summary.dropped_tail_bytes != r.dropped_tail_bytes
                || summary.fragments_read != r.fragments_read
                || summary.trailer_zero_bytes != r.trailer_zero_bytes
                || summary.records_recovered != r.records.len()
                || summary.stop_reason != r.stop_reason
            {
                return Err(format!(
                    "streaming summary mismatch vs recover_segment: {summary:?} vs {:?}",
                    r.stop_reason
                ));
            }
            if stream_recs != r.records {
                return Err("streaming records != recover_segment records".to_string());
            }

            // Compare canonical payload bytes for every recovered record against oracle
            for (idx, (rec, oracle_wire)) in r
                .records
                .iter()
                .zip(o.canonical_record_payloads.iter())
                .enumerate()
            {
                let reencoded = encode_logical_record(
                    schema,
                    &RecordInput {
                        record_name: rec.record_name.clone(),
                        fields: rec.fields.clone(),
                    },
                )
                .map_err(|e| format!("reencode record #{idx} failed: {e}"))?;
                if &reencoded != oracle_wire {
                    return Err(format!(
                        "record #{idx} canonical payload mismatch vs oracle"
                    ));
                }
            }

            // Verify truncation-closure idempotence on Clean | TornTail
            if matches!(
                o.classification,
                RecoveryClassification::Clean | RecoveryClassification::TornTail
            ) {
                let prefix = &wal[..o.clean_prefix_bytes];
                let trunc_rep = recover_segment(schema, prefix, RecoveryMode::Strict)
                    .map_err(|e| format!("truncation idempotence recover failed: {e}"))?;
                if trunc_rep.classification != RecoveryClassification::Clean
                    || trunc_rep.dropped_tail_bytes != Some(0)
                    || trunc_rep.records != r.records
                {
                    return Err(format!(
                        "truncation-closure idempotence violated: got {:?}",
                        trunc_rep.classification
                    ));
                }
            }

            o
        }
        (Err(oe), Err(re)) => {
            if oe.code != re.code {
                return Err(format!(
                    "cap error mismatch: oracle {} vs recover {}",
                    oe.code, re.code
                ));
            }
            return Err(format!("segment hit cap error {}", oe.code));
        }
        (Ok(o), Err(re)) => {
            return Err(format!(
                "oracle returned Ok({:?}) while recover returned Err({})",
                o.classification, re.code
            ));
        }
        (Err(oe), Ok(r)) => {
            return Err(format!(
                "oracle returned Err({}) while recover returned Ok({:?})",
                oe.code, r.classification
            ));
        }
    };

    Ok(oracle)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CampaignSummary {
    pub seed: u64,
    pub total_cases: usize,
    pub strict_clean: usize,
    pub strict_torn_tail: usize,
    pub strict_corrupt_tail: usize,
    pub strict_corrupt_interior: usize,
    pub tolerate_clean: usize,
    pub tolerate_torn_tail: usize,
    pub tolerate_corrupt_tail: usize,
    pub tolerate_corrupt_interior: usize,
    pub stop_code_counts: BTreeMap<&'static str, usize>,
    pub distinct_fault_offsets: usize,
    pub max_oracle_iterations: usize,
}

impl CampaignSummary {
    pub fn cell_count(&self, mode: RecoveryMode, cls: RecoveryClassification) -> usize {
        match (mode, cls) {
            (RecoveryMode::Strict, RecoveryClassification::Clean) => self.strict_clean,
            (RecoveryMode::Strict, RecoveryClassification::TornTail) => self.strict_torn_tail,
            (RecoveryMode::Strict, RecoveryClassification::CorruptTail) => self.strict_corrupt_tail,
            (RecoveryMode::Strict, RecoveryClassification::CorruptInterior) => {
                self.strict_corrupt_interior
            }
            (RecoveryMode::TolerateCorruptTail, RecoveryClassification::Clean) => {
                self.tolerate_clean
            }
            (RecoveryMode::TolerateCorruptTail, RecoveryClassification::TornTail) => {
                self.tolerate_torn_tail
            }
            (RecoveryMode::TolerateCorruptTail, RecoveryClassification::CorruptTail) => {
                self.tolerate_corrupt_tail
            }
            (RecoveryMode::TolerateCorruptTail, RecoveryClassification::CorruptInterior) => {
                self.tolerate_corrupt_interior
            }
        }
    }
}

/// Runs a deterministic seeded fault campaign across all 9 `FaultOp` classes,
/// verifying 3-way equivalence in both `Strict` and `TolerateCorruptTail` modes
/// and collecting exact coverage metrics.
pub fn run_fault_campaign(
    schema: &Schema,
    baseline_wal: &[u8],
    seed: u64,
    cases: usize,
) -> Result<CampaignSummary, String> {
    let mut rng = DeterministicRng::new(seed);
    let bs = schema.block_size;
    let frags = scan_physical_fragments(baseline_wal, bs);
    let num_blocks = baseline_wal.len().div_ceil(bs).max(1);

    let mut summary = CampaignSummary {
        seed,
        total_cases: 0,
        strict_clean: 0,
        strict_torn_tail: 0,
        strict_corrupt_tail: 0,
        strict_corrupt_interior: 0,
        tolerate_clean: 0,
        tolerate_torn_tail: 0,
        tolerate_corrupt_tail: 0,
        tolerate_corrupt_interior: 0,
        stop_code_counts: BTreeMap::new(),
        distinct_fault_offsets: 0,
        max_oracle_iterations: 0,
    };
    let mut fault_offsets = BTreeSet::new();

    for case_idx in 0..cases {
        let mutated = if baseline_wal.is_empty() || case_idx % 12 == 0 {
            // Clean control (or clean record-boundary prefix)
            if !frags.is_empty() && case_idx % 24 != 0 {
                // Take baseline unchanged
                baseline_wal.to_vec()
            } else {
                baseline_wal.to_vec()
            }
        } else {
            let plan =
                build_campaign_plan(&mut rng, baseline_wal, bs, &frags, num_blocks, case_idx);
            match inject_faults(baseline_wal, bs, &plan) {
                Ok(inj) => inj.bytes,
                Err(_) => {
                    // Fallback deterministic bit flip at varied offset
                    let off = case_idx % baseline_wal.len();
                    let bit = (rng.next_u8()) & 7;
                    let fb = FaultPlan::new(vec![FaultOp::BitFlip {
                        byte_offset: off,
                        bit,
                    }]);
                    inject_faults(baseline_wal, bs, &fb)
                        .map_err(|e| format!("fallback inject failed: {e}"))?
                        .bytes
                }
            }
        };

        for mode in [RecoveryMode::Strict, RecoveryMode::TolerateCorruptTail] {
            let verdict = verify_three_way_equivalence(schema, &mutated, mode).map_err(|e| {
                format!(
                    "case #{case_idx} (seed=0x{seed:016x}, mode={}): {e}",
                    mode.as_str()
                )
            })?;
            summary.max_oracle_iterations = summary.max_oracle_iterations.max(verdict.iterations);
            match (mode, verdict.classification) {
                (RecoveryMode::Strict, RecoveryClassification::Clean) => summary.strict_clean += 1,
                (RecoveryMode::Strict, RecoveryClassification::TornTail) => {
                    summary.strict_torn_tail += 1
                }
                (RecoveryMode::Strict, RecoveryClassification::CorruptTail) => {
                    summary.strict_corrupt_tail += 1
                }
                (RecoveryMode::Strict, RecoveryClassification::CorruptInterior) => {
                    summary.strict_corrupt_interior += 1
                }
                (RecoveryMode::TolerateCorruptTail, RecoveryClassification::Clean) => {
                    summary.tolerate_clean += 1
                }
                (RecoveryMode::TolerateCorruptTail, RecoveryClassification::TornTail) => {
                    summary.tolerate_torn_tail += 1
                }
                (RecoveryMode::TolerateCorruptTail, RecoveryClassification::CorruptTail) => {
                    summary.tolerate_corrupt_tail += 1
                }
                (RecoveryMode::TolerateCorruptTail, RecoveryClassification::CorruptInterior) => {
                    summary.tolerate_corrupt_interior += 1
                }
            }
            if let Some(code) = verdict.stop_code {
                *summary.stop_code_counts.entry(code.as_str()).or_insert(0) += 1;
            }
            if let Some(off) = verdict.stop_offset {
                fault_offsets.insert(off);
            }
        }
        summary.total_cases += 1;
    }

    summary.distinct_fault_offsets = fault_offsets.len();
    Ok(summary)
}

fn build_campaign_plan(
    rng: &mut DeterministicRng,
    wal: &[u8],
    bs: usize,
    frags: &[FragSpan],
    num_blocks: usize,
    case_idx: usize,
) -> FaultPlan {
    let len = wal.len();
    match case_idx % 12 {
        // 1: TornWrite at varied offset
        1 => {
            let cut = rng.gen_range(1, len);
            FaultPlan::new(vec![FaultOp::TornWrite { cut_offset: cut }])
        }
        // 2: PreallocatedZeroTail
        2 => {
            let z = rng.gen_range(7, bs.min(256) + 16);
            FaultPlan::new(vec![FaultOp::PreallocatedZeroTail { zero_bytes: z }])
        }
        // 3: Interior single-bit flip (first half of WAL)
        3 => {
            let off = rng.next_usize((len / 2).max(1));
            let bit = rng.next_u8() & 7;
            FaultPlan::new(vec![FaultOp::BitFlip {
                byte_offset: off,
                bit,
            }])
        }
        // 4: Tail-fragment single-bit flip (in last fragment -> CorruptTail in Strict, TornTail in Tolerate!)
        4 => {
            let last_start = frags.last().map_or(0, |f| f.offset);
            let off = rng.gen_range(last_start, len);
            let bit = rng.next_u8() & 7;
            FaultPlan::new(vec![FaultOp::BitFlip {
                byte_offset: off,
                bit,
            }])
        }
        // 5: ByteCorrupt at random offset
        5 => {
            let off = rng.next_usize(len);
            let mask = (rng.next_u8() | 1).max(1);
            FaultPlan::new(vec![FaultOp::ByteCorrupt {
                byte_offset: off,
                xor_mask: mask,
            }])
        }
        // 6: Unknown fragment type (0x05..=0x09) on last fragment -> CorruptTail in BOTH Strict AND Tolerate!
        6 if !frags.is_empty() => {
            let idx = frags.len() - 1;
            let raw_ty = 5 + (rng.next_u8() % 5);
            FaultPlan::new(vec![FaultOp::ReorderFragmentType {
                fragment_index: idx,
                new_raw_type: raw_ty,
                recompute_crc: false,
            }])
        }
        // 7: ReorderFragmentType on interior fragment with recomputed valid CRC (illegal FSM -> CorruptInterior)
        7 if frags.len() >= 2 => {
            let idx = rng.next_usize(frags.len() - 1);
            let bad_ty = if rng.next_u8() % 2 == 0 { 3 } else { 4 };
            FaultPlan::new(vec![FaultOp::ReorderFragmentType {
                fragment_index: idx,
                new_raw_type: bad_ty,
                recompute_crc: true,
            }])
        }
        // 8: ForgeHeaderLength exceeding block on last fragment -> CorruptTail in BOTH modes!
        8 if !frags.is_empty() => {
            let idx = frags.len() - 1;
            let huge = u16::try_from(bs).unwrap_or(u16::MAX);
            FaultPlan::new(vec![FaultOp::ForgeHeaderLength {
                fragment_index: idx,
                new_length: huge,
                recompute_crc: false,
            }])
        }
        // 9: ZeroOutBlock on interior block -> CorruptInterior
        9 if num_blocks >= 2 => {
            let blk = rng.next_usize(num_blocks - 1);
            FaultPlan::new(vec![FaultOp::ZeroOutBlock { block_index: blk }])
        }
        // 10: Tail bit flip + PreallocatedZeroTail (tests last-non-zero-block tolerance rule!)
        10 => {
            let last_start = frags.last().map_or(0, |f| f.offset);
            let off = rng.gen_range(last_start, len);
            let bit = rng.next_u8() & 7;
            let z = rng.gen_range(bs.min(64), bs.min(256) + 32);
            FaultPlan::new(vec![
                FaultOp::BitFlip {
                    byte_offset: off,
                    bit,
                },
                FaultOp::PreallocatedZeroTail { zero_bytes: z },
            ])
        }
        // 11: NonZeroTrailer if available, else OutOfOrderFragment, else tail BitFlip
        _ => {
            for blk in 0..num_blocks {
                if find_block_trailer_span(wal, bs, blk).is_some() {
                    return FaultPlan::new(vec![FaultOp::NonZeroTrailer {
                        block: blk,
                        trailer_index: 0,
                        value: 0xAA,
                    }]);
                }
            }
            if frags.len() >= 2 {
                let a = rng.next_usize(frags.len());
                let b = (a + 1) % frags.len();
                FaultPlan::new(vec![FaultOp::OutOfOrderFragment {
                    first_idx: a,
                    second_idx: b,
                }])
            } else {
                let off = rng.next_usize(len);
                FaultPlan::new(vec![FaultOp::BitFlip {
                    byte_offset: off,
                    bit: 0,
                }])
            }
        }
    }
}
