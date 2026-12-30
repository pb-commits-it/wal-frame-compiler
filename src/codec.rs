//! Canonical logical record encoder and decoder (strict 1-to-1 bijection).
//!
//! Decoded `Bytes`/`Utf8` values and `DecodedLogical::fields` use exact-capacity
//! allocation (`reserve_exact`) strictly AFTER verifying declared lengths against
//! both `field.max` and remaining slice bytes to prevent untrusted preallocation OOM.

use crate::error::{ErrorCode, WalError};
use crate::schema::{FieldType, Schema};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldValue {
    Bool(bool),
    U8(u8),
    U16(u16),
    U32(u32),
    U64(u64),
    I64(i64),
    Bytes(Vec<u8>),
    Utf8(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordInput {
    pub record_name: String,
    pub fields: Vec<(String, FieldValue)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedLogical {
    pub record_name: String,
    pub tag: u8,
    pub fields: Vec<(String, FieldValue)>,
}

pub fn encode_logical_record(schema: &Schema, input: &RecordInput) -> Result<Vec<u8>, WalError> {
    let rdef = schema.record_by_name(&input.record_name).ok_or_else(|| {
        WalError::new(
            ErrorCode::EInputSchemaMismatch,
            format!("unknown record '{}'", input.record_name),
        )
    })?;

    if input.fields.len() != rdef.fields.len() {
        return Err(WalError::new(
            ErrorCode::EInputSchemaMismatch,
            format!(
                "record '{}' expects {} fields, got {}",
                rdef.name,
                rdef.fields.len(),
                input.fields.len()
            ),
        ));
    }

    // Resolve fields in schema declaration order, checking presence and types
    let mut ordered: Vec<&FieldValue> = Vec::with_capacity(rdef.fields.len());
    let mut total_len: usize = 4;

    for fdef in &rdef.fields {
        let val = input
            .fields
            .iter()
            .find(|(k, _)| k == &fdef.name)
            .map(|(_, v)| v)
            .ok_or_else(|| {
                WalError::new(
                    ErrorCode::EInputSchemaMismatch,
                    format!("missing field '{}' in record '{}'", fdef.name, rdef.name),
                )
            })?;

        let add = match (&fdef.ty, val) {
            (FieldType::Bool, FieldValue::Bool(_)) | (FieldType::U8, FieldValue::U8(_)) => 1usize,
            (FieldType::U16, FieldValue::U16(_)) => 2usize,
            (FieldType::U32, FieldValue::U32(_)) => 4usize,
            (FieldType::U64, FieldValue::U64(_)) | (FieldType::I64, FieldValue::I64(_)) => 8usize,
            (FieldType::Bytes { max }, FieldValue::Bytes(b)) => {
                if b.len() > *max {
                    return Err(WalError::new(
                        ErrorCode::ECodecFieldTooLarge,
                        format!(
                            "field '{}' bytes length {} exceeds max {max}",
                            fdef.name,
                            b.len()
                        ),
                    ));
                }
                4usize.checked_add(b.len()).ok_or_else(|| {
                    WalError::new(ErrorCode::ECodecRecordTooLarge, "record size overflow")
                })?
            }
            (FieldType::Utf8 { max }, FieldValue::Utf8(s)) => {
                if s.len() > *max {
                    return Err(WalError::new(
                        ErrorCode::ECodecFieldTooLarge,
                        format!(
                            "field '{}' utf8 length {} exceeds max {max}",
                            fdef.name,
                            s.len()
                        ),
                    ));
                }
                4usize.checked_add(s.len()).ok_or_else(|| {
                    WalError::new(ErrorCode::ECodecRecordTooLarge, "record size overflow")
                })?
            }
            _ => {
                return Err(WalError::new(
                    ErrorCode::EInputSchemaMismatch,
                    format!(
                        "type mismatch for field '{}' in record '{}'",
                        fdef.name, rdef.name
                    ),
                ));
            }
        };

        total_len = total_len.checked_add(add).ok_or_else(|| {
            WalError::new(ErrorCode::ECodecRecordTooLarge, "record size overflow")
        })?;
        ordered.push(val);
    }

    if total_len > schema.max_record_bytes {
        return Err(WalError::new(
            ErrorCode::ECodecRecordTooLarge,
            format!(
                "encoded record size {total_len} exceeds max_record_bytes {}",
                schema.max_record_bytes
            ),
        ));
    }

    let mut out = Vec::new();
    out.reserve_exact(total_len);
    out.extend_from_slice(&schema.version.to_le_bytes());
    out.push(rdef.tag);
    out.push(0u8);

    for val in ordered {
        match val {
            FieldValue::Bool(b) => out.push(u8::from(*b)),
            FieldValue::U8(v) => out.push(*v),
            FieldValue::U16(v) => out.extend_from_slice(&v.to_le_bytes()),
            FieldValue::U32(v) => out.extend_from_slice(&v.to_le_bytes()),
            FieldValue::U64(v) => out.extend_from_slice(&v.to_le_bytes()),
            FieldValue::I64(v) => out.extend_from_slice(&v.to_le_bytes()),
            FieldValue::Bytes(b) => {
                let len_u32 = u32::try_from(b.len()).map_err(|_| {
                    WalError::new(ErrorCode::ECodecRecordTooLarge, "bytes length > u32::MAX")
                })?;
                out.extend_from_slice(&len_u32.to_le_bytes());
                out.extend_from_slice(b);
            }
            FieldValue::Utf8(s) => {
                let len_u32 = u32::try_from(s.len()).map_err(|_| {
                    WalError::new(ErrorCode::ECodecRecordTooLarge, "utf8 length > u32::MAX")
                })?;
                out.extend_from_slice(&len_u32.to_le_bytes());
                out.extend_from_slice(s.as_bytes());
            }
        }
    }

    Ok(out)
}

pub fn decode_logical_record(schema: &Schema, bytes: &[u8]) -> Result<DecodedLogical, WalError> {
    decode_logical_record_with_field_cap(schema, bytes, 0, usize::MAX)
}

/// Canonical logical decode enforcing exact precedence steps 1..7,
/// including pre-allocation decoded-field cap check at step 5.
pub(crate) fn decode_logical_record_with_field_cap(
    schema: &Schema,
    bytes: &[u8],
    total_decoded_fields: usize,
    max_decoded_fields: usize,
) -> Result<DecodedLogical, WalError> {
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
            .map_or(true, |n| n > max_decoded_fields)
    {
        return Err(WalError::new(
            ErrorCode::EIoTooManyFields,
            format!(
                "decoded fields would exceed cap {max_decoded_fields} (current {total_decoded_fields} + {})",
                rdef.fields.len()
            ),
        ));
    }

    // Step 6: exact-capacity trusted schema field Vec allocation (<= 64) and decode
    let mut fields: Vec<(String, FieldValue)> = Vec::new();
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
                    0 => FieldValue::Bool(false),
                    1 => FieldValue::Bool(true),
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
                FieldValue::U8(v)
            }
            FieldType::U16 => {
                let end = cursor
                    .checked_add(2)
                    .ok_or_else(|| WalError::new(ErrorCode::ECodecTruncated, "cursor overflow"))?;
                let sl = bytes.get(cursor..end).ok_or_else(|| {
                    WalError::new(ErrorCode::ECodecTruncated, "truncated u16 field")
                })?;
                cursor = end;
                FieldValue::U16(u16::from_le_bytes([sl[0], sl[1]]))
            }
            FieldType::U32 => {
                let end = cursor
                    .checked_add(4)
                    .ok_or_else(|| WalError::new(ErrorCode::ECodecTruncated, "cursor overflow"))?;
                let sl = bytes.get(cursor..end).ok_or_else(|| {
                    WalError::new(ErrorCode::ECodecTruncated, "truncated u32 field")
                })?;
                cursor = end;
                FieldValue::U32(u32::from_le_bytes([sl[0], sl[1], sl[2], sl[3]]))
            }
            FieldType::U64 => {
                let end = cursor
                    .checked_add(8)
                    .ok_or_else(|| WalError::new(ErrorCode::ECodecTruncated, "cursor overflow"))?;
                let sl = bytes.get(cursor..end).ok_or_else(|| {
                    WalError::new(ErrorCode::ECodecTruncated, "truncated u64 field")
                })?;
                cursor = end;
                FieldValue::U64(u64::from_le_bytes([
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
                FieldValue::I64(i64::from_le_bytes([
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
                        // Intentionally allocate before bounds check to verify UntrustedPrealloc discrimination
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
                    FieldType::Bytes { .. } => {
                        // Exact-capacity copy to avoid doubling capacity overhead
                        let mut v = Vec::new();
                        v.reserve_exact(val_sl.len());
                        v.extend_from_slice(val_sl);
                        FieldValue::Bytes(v)
                    }
                    FieldType::Utf8 { .. } => {
                        let s = std::str::from_utf8(val_sl).map_err(|_| {
                            WalError::new(
                                ErrorCode::ECodecInvalidUtf8,
                                format!("invalid UTF-8 in field '{}'", fdef.name),
                            )
                        })?;
                        // Exact-capacity copy to avoid doubling capacity overhead
                        let mut owned = String::new();
                        owned.reserve_exact(s.len());
                        owned.push_str(s);
                        FieldValue::Utf8(owned)
                    }
                    _ => unreachable!(),
                }
            }
        };

        let mut fname = String::new();
        fname.reserve_exact(fdef.name.len());
        fname.push_str(&fdef.name);
        fields.push((fname, val));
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

    let mut rname = String::new();
    rname.reserve_exact(rdef.name.len());
    rname.push_str(&rdef.name);

    Ok(DecodedLogical {
        record_name: rname,
        tag: rdef.tag,
        fields,
    })
}
