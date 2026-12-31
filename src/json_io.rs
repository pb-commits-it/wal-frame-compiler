//! Zero-dependency RFC 8259 NDJSON parser and deterministic streaming JSON emitter.
//!
//! Line cap note: `MAX_NDJSON_LINE_BYTES` is `36,700,160` bytes (`35 MiB`),
//! sizing for worst-case `16 MiB` hex-encoded `bytes` fields (`32 MiB`) plus JSON
//! envelope. A near-`16 MiB` `utf8` field composed heavily of JSON-escaped control
//! characters (`\u0000`, up to 6x expansion) can exceed `35 MiB` on `encode` and is
//! rejected cleanly with `E_INPUT_LINE_TOO_LARGE` (exit `5`).

use std::io::{BufRead, Write};

use crate::codec::{FieldValue, RecordInput};
use crate::error::{ErrorCode, WalError};
use crate::framing::FrameInspection;
use crate::recovery::{DecodedRecord, RecoveryReport};
use crate::schema::{canonical_schema_text, FieldType, Schema, MAX_RECORD_FIELDS};

pub const MAX_NDJSON_LINE_BYTES: usize = 36_700_160;
const MAX_ERR_SNIPPET_BYTES: usize = 64;

fn io_write_err(e: std::io::Error) -> WalError {
    WalError::new(ErrorCode::EIoWrite, format!("write error: {e}"))
}

fn snippet_for_err(s: &str) -> String {
    if s.len() <= MAX_ERR_SNIPPET_BYTES {
        return s.to_string();
    }
    let mut end = MAX_ERR_SNIPPET_BYTES;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + 3);
    out.push_str(&s[..end]);
    out.push_str("...");
    out
}

fn reserve_string_capped(out: &mut String, add_len: usize, max_out: usize) {
    let new_len = out.len().saturating_add(add_len);
    if new_len > out.capacity() {
        let cap_limit = max_out.max(new_len);
        let target = out
            .capacity()
            .saturating_mul(2)
            .max(64)
            .max(new_len)
            .min(cap_limit);
        out.reserve_exact(target - out.len());
    }
}

/// Read one LF-terminated (or EOF-terminated) line strictly capped at `MAX_NDJSON_LINE_BYTES`,
/// borrowing the validated UTF-8 slice directly from `buf` without making a second line copy.
/// Returns `Ok(None)` at clean EOF, `Err(E_INPUT_LINE_TOO_LARGE)` without unbounded buffering.
pub fn read_bounded_line_str<'a, R: BufRead>(
    reader: &mut R,
    buf: &'a mut Vec<u8>,
) -> Result<Option<&'a str>, WalError> {
    buf.clear();
    loop {
        let available = reader
            .fill_buf()
            .map_err(|e| WalError::new(ErrorCode::EIoRead, format!("read error: {e}")))?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let new_len = buf.len().saturating_add(nl_pos);
            if new_len > MAX_NDJSON_LINE_BYTES {
                return Err(WalError::new(
                    ErrorCode::EInputLineTooLarge,
                    format!("NDJSON line exceeds {MAX_NDJSON_LINE_BYTES} byte cap"),
                ));
            }
            if new_len > buf.capacity() {
                let target = buf
                    .capacity()
                    .saturating_mul(2)
                    .max(4096)
                    .max(new_len)
                    .min(MAX_NDJSON_LINE_BYTES);
                buf.reserve_exact(target - buf.len());
            }
            buf.extend_from_slice(&available[..nl_pos]);
            reader.consume(nl_pos + 1);
            break;
        } else {
            let take = available.len();
            let new_len = buf.len().saturating_add(take);
            if new_len > MAX_NDJSON_LINE_BYTES {
                return Err(WalError::new(
                    ErrorCode::EInputLineTooLarge,
                    format!("NDJSON line exceeds {MAX_NDJSON_LINE_BYTES} byte cap"),
                ));
            }
            if new_len > buf.capacity() {
                let target = buf
                    .capacity()
                    .saturating_mul(2)
                    .max(4096)
                    .max(new_len)
                    .min(MAX_NDJSON_LINE_BYTES);
                buf.reserve_exact(target - buf.len());
            }
            buf.extend_from_slice(available);
            reader.consume(take);
        }
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    let s = std::str::from_utf8(buf).map_err(|e| {
        WalError::new(
            ErrorCode::EInputJsonSyntax,
            format!("NDJSON line is not valid UTF-8: {e}"),
        )
    })?;
    Ok(Some(s))
}

/// Read one LF-terminated (or EOF-terminated) line strictly capped at `MAX_NDJSON_LINE_BYTES`.
/// Returns `Ok(None)` at clean EOF, `Err(E_INPUT_LINE_TOO_LARGE)` without unbounded buffering.
pub fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
) -> Result<Option<String>, WalError> {
    match read_bounded_line_str(reader, buf)? {
        None => Ok(None),
        Some(s) => {
            let mut owned = String::new();
            owned.reserve_exact(s.len());
            owned.push_str(s);
            Ok(Some(owned))
        }
    }
}

#[derive(Debug)]
enum FlatJsonVal {
    Bool(bool),
    Int(i128),
    Str(String),
}

struct NdjsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl NdjsonParser<'_> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn syntax_err(&self, msg: impl Into<String>) -> WalError {
        WalError::new(
            ErrorCode::EInputJsonSyntax,
            format!("{} at byte {}", msg.into(), self.pos),
        )
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), WalError> {
        self.skip_ws();
        if self.peek() == Some(expected) {
            self.pos += 1;
            Ok(())
        } else {
            Err(self.syntax_err(format!("expected '{}'", expected as char)))
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, WalError> {
        let end = self
            .pos
            .checked_add(4)
            .ok_or_else(|| self.syntax_err("truncated \\u escape"))?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| self.syntax_err("truncated \\u escape"))?;
        if !slice.iter().all(u8::is_ascii_hexdigit) {
            return Err(self.syntax_err("invalid \\u escape: expected 4 ASCII hex digits"));
        }
        let s = std::str::from_utf8(slice).map_err(|_| self.syntax_err("invalid \\u escape"))?;
        let val = u16::from_str_radix(s, 16).map_err(|_| self.syntax_err("invalid \\u escape"))?;
        self.pos = end;
        Ok(val)
    }

    fn parse_string(&mut self) -> Result<String, WalError> {
        self.skip_ws();
        if self.peek() != Some(b'"') {
            return Err(self.syntax_err("expected JSON string"));
        }
        self.pos += 1;
        let string_start = self.pos;
        let max_out = self.bytes.len().saturating_sub(string_start);
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                if out.capacity() > out.len().saturating_add(4096) {
                    out.shrink_to_fit();
                }
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| self.syntax_err("truncated escape"))?;
                self.pos += 1;
                let ch = match esc {
                    b'"' => '"',
                    b'\\' => '\\',
                    b'/' => '/',
                    b'b' => '\u{0008}',
                    b'f' => '\u{000C}',
                    b'n' => '\n',
                    b'r' => '\r',
                    b't' => '\t',
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            let next_two = self
                                .pos
                                .checked_add(2)
                                .and_then(|e| self.bytes.get(self.pos..e));
                            if next_two != Some(b"\\u") {
                                return Err(self.syntax_err("lone high UTF-16 surrogate"));
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(self.syntax_err("invalid low UTF-16 surrogate"));
                            }
                            let cp = 0x10000
                                + (((u32::from(code) - 0xD800) << 10) | (u32::from(low) - 0xDC00));
                            char::from_u32(cp)
                                .ok_or_else(|| self.syntax_err("invalid Unicode scalar"))?
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err(self.syntax_err("lone low UTF-16 surrogate"));
                        } else {
                            char::from_u32(u32::from(code))
                                .ok_or_else(|| self.syntax_err("invalid Unicode scalar"))?
                        }
                    }
                    _ => {
                        return Err(self.syntax_err(format!("invalid escape byte 0x{esc:02x}")));
                    }
                };
                reserve_string_capped(&mut out, ch.len_utf8(), max_out);
                out.push(ch);
            } else if b < 0x20 {
                return Err(self.syntax_err(format!("unescaped control byte 0x{b:02x}")));
            } else {
                // Fast scan run of plain bytes up to next quote, backslash, or control char
                let start = self.pos;
                while self.pos < self.bytes.len() {
                    let c = self.bytes[self.pos];
                    if c == b'"' || c == b'\\' || c < 0x20 {
                        break;
                    }
                    self.pos += 1;
                }
                let run = std::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|_| self.syntax_err("invalid UTF-8 in string"))?;
                if out.is_empty() && self.peek() == Some(b'"') {
                    self.pos += 1;
                    let mut exact = String::new();
                    exact.reserve_exact(run.len());
                    exact.push_str(run);
                    return Ok(exact);
                }
                reserve_string_capped(&mut out, run.len(), max_out);
                out.push_str(run);
            }
        }
        Err(self.syntax_err("unterminated JSON string"))
    }

    fn parse_flat_value(&mut self) -> Result<FlatJsonVal, WalError> {
        self.skip_ws();
        match self.peek() {
            Some(b'"') => self.parse_string().map(FlatJsonVal::Str),
            Some(b't') => {
                if self.bytes.get(self.pos..self.pos + 4) == Some(b"true") {
                    self.pos += 4;
                    Ok(FlatJsonVal::Bool(true))
                } else {
                    Err(self.syntax_err("invalid literal"))
                }
            }
            Some(b'f') => {
                if self.bytes.get(self.pos..self.pos + 5) == Some(b"false") {
                    self.pos += 5;
                    Ok(FlatJsonVal::Bool(false))
                } else {
                    Err(self.syntax_err("invalid literal"))
                }
            }
            Some(b'-' | b'0'..=b'9') => {
                let start = self.pos;
                if self.peek() == Some(b'-') {
                    self.pos += 1;
                }
                match self.peek() {
                    Some(b'0') => self.pos += 1,
                    Some(b'1'..=b'9') => {
                        while matches!(self.peek(), Some(b'0'..=b'9')) {
                            self.pos += 1;
                        }
                    }
                    _ => return Err(self.syntax_err("invalid integer")),
                }
                if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
                    return Err(self.syntax_err("floating-point numbers are forbidden"));
                }
                let s = std::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|_| self.syntax_err("invalid number bytes"))?;
                let n: i128 = s.parse().map_err(|_| {
                    self.syntax_err(format!("integer out of range '{}'", snippet_for_err(s)))
                })?;
                Ok(FlatJsonVal::Int(n))
            }
            Some(b'{' | b'[') => Err(self.syntax_err("nested objects/arrays forbidden in fields")),
            _ => Err(self.syntax_err("unexpected token in field value")),
        }
    }

    fn parse_fields_object(&mut self) -> Result<Vec<(String, FlatJsonVal)>, WalError> {
        self.expect_byte(b'{')?;
        let mut entries: Vec<(String, FlatJsonVal)> = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(entries);
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(self.syntax_err("expected JSON string"));
            }
            if entries.len() >= MAX_RECORD_FIELDS {
                return Err(WalError::new(
                    ErrorCode::EInputSchemaMismatch,
                    format!("fields object exceeds maximum of {MAX_RECORD_FIELDS} entries"),
                ));
            }
            let key = self.parse_string()?;
            if entries.iter().any(|(k, _)| k == &key) {
                return Err(
                    self.syntax_err(format!("duplicate field key '{}'", snippet_for_err(&key)))
                );
            }
            self.expect_byte(b':')?;
            let val = self.parse_flat_value()?;
            entries.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(entries);
                }
                _ => return Err(self.syntax_err("expected ',' or '}' in fields object")),
            }
        }
    }
}

fn decode_hex_bytes(hex: &str) -> Result<Vec<u8>, WalError> {
    if hex.len() % 2 != 0 {
        return Err(WalError::new(
            ErrorCode::EInputJsonSyntax,
            format!("odd-length hex string ({} chars)", hex.len()),
        ));
    }
    let b = hex.as_bytes();
    let mut out = Vec::new();
    out.reserve_exact(b.len() / 2);
    let mut i = 0usize;
    while i < b.len() {
        let hi = match b[i] {
            b'0'..=b'9' => b[i] - b'0',
            b'a'..=b'f' => b[i] - b'a' + 10,
            b'A'..=b'F' => b[i] - b'A' + 10,
            c => {
                return Err(WalError::new(
                    ErrorCode::EInputJsonSyntax,
                    format!("invalid hex byte 0x{c:02x}"),
                ));
            }
        };
        let lo = match b[i + 1] {
            b'0'..=b'9' => b[i + 1] - b'0',
            b'a'..=b'f' => b[i + 1] - b'a' + 10,
            b'A'..=b'F' => b[i + 1] - b'A' + 10,
            c => {
                return Err(WalError::new(
                    ErrorCode::EInputJsonSyntax,
                    format!("invalid hex byte 0x{c:02x}"),
                ));
            }
        };
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

pub fn parse_ndjson_record_line(schema: &Schema, line: &str) -> Result<RecordInput, WalError> {
    if line.len() > MAX_NDJSON_LINE_BYTES {
        return Err(WalError::new(
            ErrorCode::EInputLineTooLarge,
            format!("NDJSON line exceeds {MAX_NDJSON_LINE_BYTES} bytes"),
        ));
    }

    let mut p = NdjsonParser {
        bytes: line.as_bytes(),
        pos: 0,
    };
    p.expect_byte(b'{')?;
    p.skip_ws();
    if p.peek() == Some(b'}') {
        return Err(WalError::new(
            ErrorCode::EInputSchemaMismatch,
            "root object missing required keys 'record' and 'fields'",
        ));
    }

    let mut record_name_opt: Option<String> = None;
    let mut raw_fields_opt: Option<Vec<(String, FlatJsonVal)>> = None;

    loop {
        let key = p.parse_string()?;
        match key.as_str() {
            "record" => {
                if record_name_opt.is_some() {
                    return Err(p.syntax_err("duplicate root key 'record'"));
                }
                p.expect_byte(b':')?;
                record_name_opt = Some(p.parse_string()?);
            }
            "fields" => {
                if raw_fields_opt.is_some() {
                    return Err(p.syntax_err("duplicate root key 'fields'"));
                }
                p.expect_byte(b':')?;
                raw_fields_opt = Some(p.parse_fields_object()?);
            }
            _ => {
                p.expect_byte(b':')?;
                return Err(WalError::new(
                    ErrorCode::EInputSchemaMismatch,
                    format!("unknown top-level key '{}'", snippet_for_err(&key)),
                ));
            }
        }
        p.skip_ws();
        match p.peek() {
            Some(b',') => p.pos += 1,
            Some(b'}') => {
                p.pos += 1;
                break;
            }
            _ => return Err(p.syntax_err("expected ',' or '}' in root object")),
        }
    }
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(p.syntax_err("trailing characters after JSON object"));
    }

    let record_name = record_name_opt.ok_or_else(|| {
        WalError::new(
            ErrorCode::EInputSchemaMismatch,
            "missing required top-level key 'record'",
        )
    })?;
    let mut raw_fields = raw_fields_opt.ok_or_else(|| {
        WalError::new(
            ErrorCode::EInputSchemaMismatch,
            "missing required top-level key 'fields'",
        )
    })?;

    let rdef = schema.record_by_name(&record_name).ok_or_else(|| {
        WalError::new(
            ErrorCode::EInputSchemaMismatch,
            format!("unknown record name '{}'", snippet_for_err(&record_name)),
        )
    })?;

    // Reject unknown field names
    for (k, _) in &raw_fields {
        if !rdef.fields.iter().any(|f| &f.name == k) {
            return Err(WalError::new(
                ErrorCode::EInputSchemaMismatch,
                format!(
                    "unknown field '{}' for record '{record_name}'",
                    snippet_for_err(k)
                ),
            ));
        }
    }

    let mut typed_fields = Vec::new();
    typed_fields.reserve_exact(rdef.fields.len());

    for fdef in &rdef.fields {
        let pos = raw_fields
            .iter()
            .position(|(k, _)| k == &fdef.name)
            .ok_or_else(|| {
                WalError::new(
                    ErrorCode::EInputSchemaMismatch,
                    format!(
                        "missing required field '{}' in record '{record_name}'",
                        fdef.name
                    ),
                )
            })?;
        let (_, raw_val) = raw_fields.swap_remove(pos);

        let fv = match (&fdef.ty, raw_val) {
            (FieldType::Bool, FlatJsonVal::Bool(b)) => FieldValue::Bool(b),
            (FieldType::U8, FlatJsonVal::Int(n)) => {
                FieldValue::U8(u8::try_from(n).map_err(|_| {
                    WalError::new(
                        ErrorCode::EInputJsonSyntax,
                        format!("field '{}' value {n} out of u8 range", fdef.name),
                    )
                })?)
            }
            (FieldType::U16, FlatJsonVal::Int(n)) => {
                FieldValue::U16(u16::try_from(n).map_err(|_| {
                    WalError::new(
                        ErrorCode::EInputJsonSyntax,
                        format!("field '{}' value {n} out of u16 range", fdef.name),
                    )
                })?)
            }
            (FieldType::U32, FlatJsonVal::Int(n)) => {
                FieldValue::U32(u32::try_from(n).map_err(|_| {
                    WalError::new(
                        ErrorCode::EInputJsonSyntax,
                        format!("field '{}' value {n} out of u32 range", fdef.name),
                    )
                })?)
            }
            (FieldType::U64, FlatJsonVal::Int(n)) => {
                FieldValue::U64(u64::try_from(n).map_err(|_| {
                    WalError::new(
                        ErrorCode::EInputJsonSyntax,
                        format!("field '{}' value {n} out of u64 range", fdef.name),
                    )
                })?)
            }
            (FieldType::I64, FlatJsonVal::Int(n)) => {
                FieldValue::I64(i64::try_from(n).map_err(|_| {
                    WalError::new(
                        ErrorCode::EInputJsonSyntax,
                        format!("field '{}' value {n} out of i64 range", fdef.name),
                    )
                })?)
            }
            (FieldType::Bytes { max }, FlatJsonVal::Str(hex)) => {
                let bytes = decode_hex_bytes(&hex)?;
                if bytes.len() > *max {
                    return Err(WalError::new(
                        ErrorCode::ECodecFieldTooLarge,
                        format!(
                            "field '{}' bytes length {} exceeds max {max}",
                            fdef.name,
                            bytes.len()
                        ),
                    ));
                }
                FieldValue::Bytes(bytes)
            }
            (FieldType::Utf8 { max }, FlatJsonVal::Str(s)) => {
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
                FieldValue::Utf8(s)
            }
            _ => {
                return Err(WalError::new(
                    ErrorCode::EInputJsonSyntax,
                    format!(
                        "JSON type mismatch for field '{}' (expected {})",
                        fdef.name,
                        fdef.ty.canonical_str()
                    ),
                ));
            }
        };

        typed_fields.push((fdef.name.clone(), fv));
    }

    Ok(RecordInput {
        record_name,
        fields: typed_fields,
    })
}

// =========================================================================
// Deterministic Streaming JSON Emitters (Zero Whole-Document Buffering)
// =========================================================================

pub fn write_json_str<W: Write>(w: &mut W, s: &str) -> Result<(), WalError> {
    w.write_all(b"\"").map_err(io_write_err)?;
    let bytes = s.as_bytes();
    let mut start = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        let esc: Option<&[u8]> = match b {
            b'"' => Some(b"\\\""),
            b'\\' => Some(b"\\\\"),
            0x08 => Some(b"\\b"),
            0x0C => Some(b"\\f"),
            b'\n' => Some(b"\\n"),
            b'\r' => Some(b"\\r"),
            b'\t' => Some(b"\\t"),
            0x00..=0x1F => None,
            _ => continue,
        };
        if start < i {
            w.write_all(&bytes[start..i]).map_err(io_write_err)?;
        }
        if let Some(e) = esc {
            w.write_all(e).map_err(io_write_err)?;
        } else {
            write!(w, "\\u{b:04x}").map_err(io_write_err)?;
        }
        start = i + 1;
    }
    if start < bytes.len() {
        w.write_all(&bytes[start..]).map_err(io_write_err)?;
    }
    w.write_all(b"\"").map_err(io_write_err)
}

fn write_hex_json_str<W: Write>(w: &mut W, data: &[u8]) -> Result<(), WalError> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    w.write_all(b"\"").map_err(io_write_err)?;
    let mut chunk = [0u8; 512];
    let mut idx = 0usize;
    for &b in data {
        chunk[idx] = HEX[(b >> 4) as usize];
        chunk[idx + 1] = HEX[(b & 0x0F) as usize];
        idx += 2;
        if idx == chunk.len() {
            w.write_all(&chunk).map_err(io_write_err)?;
            idx = 0;
        }
    }
    if idx > 0 {
        w.write_all(&chunk[..idx]).map_err(io_write_err)?;
    }
    w.write_all(b"\"").map_err(io_write_err)
}

pub fn write_fields_object_json<W: Write>(
    w: &mut W,
    fields: &[(String, FieldValue)],
) -> Result<(), WalError> {
    write_fields_object(w, fields)
}

fn write_fields_object<W: Write>(
    w: &mut W,
    fields: &[(String, FieldValue)],
) -> Result<(), WalError> {
    w.write_all(b"{").map_err(io_write_err)?;
    for (i, (name, val)) in fields.iter().enumerate() {
        if i > 0 {
            w.write_all(b",").map_err(io_write_err)?;
        }
        write_json_str(w, name)?;
        w.write_all(b":").map_err(io_write_err)?;
        match val {
            FieldValue::Bool(b) => {
                w.write_all(if *b { b"true" } else { b"false" })
                    .map_err(io_write_err)?;
            }
            FieldValue::U8(v) => write!(w, "{v}").map_err(io_write_err)?,
            FieldValue::U16(v) => write!(w, "{v}").map_err(io_write_err)?,
            FieldValue::U32(v) => write!(w, "{v}").map_err(io_write_err)?,
            FieldValue::U64(v) => write!(w, "{v}").map_err(io_write_err)?,
            FieldValue::I64(v) => write!(w, "{v}").map_err(io_write_err)?,
            FieldValue::Bytes(b) => write_hex_json_str(w, b)?,
            FieldValue::Utf8(s) => write_json_str(w, s)?,
        }
    }
    w.write_all(b"}").map_err(io_write_err)
}

pub fn write_decoded_record_json<W: Write>(w: &mut W, rec: &DecodedRecord) -> Result<(), WalError> {
    write!(
        w,
        "{{\"index\":{},\"start_offset\":{},\"end_offset\":{},\"fragment_count\":{},\"record\":",
        rec.index, rec.start_offset, rec.end_offset, rec.fragment_count
    )
    .map_err(io_write_err)?;
    write_json_str(w, &rec.record_name)?;
    write!(w, ",\"tag\":{},\"fields\":", rec.tag).map_err(io_write_err)?;
    write_fields_object(w, &rec.fields)?;
    w.write_all(b"}").map_err(io_write_err)
}

pub fn write_validate_schema_json<W: Write>(w: &mut W, schema: &Schema) -> Result<(), WalError> {
    let canon = canonical_schema_text(schema);
    w.write_all(b"{\"ok\":true,\"schema\":")
        .map_err(io_write_err)?;
    write_json_str(w, &schema.name)?;
    write!(
        w,
        ",\"version\":{},\"block_size\":{},\"max_record_bytes\":{},\"max_segment_bytes\":{},\"canonical_bytes\":{},\"schema_crc32c\":\"0x{:08x}\",\"records\":[",
        schema.version,
        schema.block_size,
        schema.max_record_bytes,
        schema.max_segment_bytes,
        canon.len(),
        schema.schema_crc32c
    )
    .map_err(io_write_err)?;
    for (i, rec) in schema.records.iter().enumerate() {
        if i > 0 {
            w.write_all(b",").map_err(io_write_err)?;
        }
        w.write_all(b"{\"name\":").map_err(io_write_err)?;
        write_json_str(w, &rec.name)?;
        write!(
            w,
            ",\"tag\":{},\"min_encoded_bytes\":{},\"max_encoded_bytes\":{},\"fields\":[",
            rec.tag, rec.min_encoded_bytes, rec.max_encoded_bytes
        )
        .map_err(io_write_err)?;
        for (fi, f) in rec.fields.iter().enumerate() {
            if fi > 0 {
                w.write_all(b",").map_err(io_write_err)?;
            }
            w.write_all(b"{\"name\":").map_err(io_write_err)?;
            write_json_str(w, &f.name)?;
            w.write_all(b",\"type\":").map_err(io_write_err)?;
            write_json_str(w, &f.ty.canonical_str())?;
            w.write_all(b"}").map_err(io_write_err)?;
        }
        w.write_all(b"]}").map_err(io_write_err)?;
    }
    w.write_all(b"]}\n").map_err(io_write_err)
}

pub fn write_recovery_report_json<W: Write>(
    w: &mut W,
    report: &RecoveryReport,
) -> Result<(), WalError> {
    write!(
        w,
        "{{\"classification\":\"{}\",\"exit_code\":{},\"mode\":\"{}\",\"file_bytes\":{},\"block_size\":{},\"clean_prefix_bytes\":{},\"dropped_tail_bytes\":",
        report.classification.as_str(),
        report.classification.exit_code(),
        report.mode.as_str(),
        report.file_bytes,
        report.block_size,
        report.clean_prefix_bytes
    )
    .map_err(io_write_err)?;
    match report.dropped_tail_bytes {
        Some(n) => write!(w, "{n}").map_err(io_write_err)?,
        None => w.write_all(b"null").map_err(io_write_err)?,
    }
    write!(
        w,
        ",\"fragments_read\":{},\"trailer_zero_bytes\":{},\"records_recovered\":{},\"records\":[",
        report.fragments_read,
        report.trailer_zero_bytes,
        report.records.len()
    )
    .map_err(io_write_err)?;
    for (i, rec) in report.records.iter().enumerate() {
        if i > 0 {
            w.write_all(b",").map_err(io_write_err)?;
        }
        write_decoded_record_json(w, rec)?;
    }
    w.write_all(b"],\"stop_reason\":").map_err(io_write_err)?;
    match &report.stop_reason {
        None => w.write_all(b"null").map_err(io_write_err)?,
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
            w.write_all(b"}").map_err(io_write_err)?;
        }
    }
    w.write_all(b"}\n").map_err(io_write_err)
}

pub fn write_recovery_ndjson<W: Write>(w: &mut W, report: &RecoveryReport) -> Result<(), WalError> {
    for rec in &report.records {
        w.write_all(b"{\"record\":").map_err(io_write_err)?;
        write_json_str(w, &rec.record_name)?;
        w.write_all(b",\"fields\":").map_err(io_write_err)?;
        write_fields_object(w, &rec.fields)?;
        w.write_all(b"}\n").map_err(io_write_err)?;
    }
    Ok(())
}

pub fn write_inspect_entry_json<W: Write>(
    w: &mut W,
    entry: &FrameInspection,
) -> Result<(), WalError> {
    match entry {
        FrameInspection::Fragment {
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
        } => write!(
            w,
            "{{\"entry_kind\":\"fragment\",\"offset\":{offset},\"block\":{block},\"block_offset\":{block_offset},\"type\":\"{}\",\"raw_type\":{raw_type},\"length\":{length},\"stored_masked_crc\":\"0x{stored_masked_crc:08x}\",\"computed_masked_crc\":\"0x{computed_masked_crc:08x}\",\"computed_raw_crc\":\"0x{computed_raw_crc:08x}\",\"crc_ok\":{crc_ok}}}",
            fragment_type.as_str()
        )
        .map_err(io_write_err),
        FrameInspection::Trailer {
            offset,
            block,
            block_offset,
            length,
            all_zero,
            partial_eof,
        } => write!(
            w,
            "{{\"entry_kind\":\"trailer\",\"offset\":{offset},\"block\":{block},\"block_offset\":{block_offset},\"length\":{length},\"all_zero\":{all_zero},\"partial_eof\":{partial_eof}}}"
        )
        .map_err(io_write_err),
        FrameInspection::TruncatedHeader {
            offset,
            block,
            block_offset,
            available_bytes,
        } => write!(
            w,
            "{{\"entry_kind\":\"truncated_header\",\"offset\":{offset},\"block\":{block},\"block_offset\":{block_offset},\"available_bytes\":{available_bytes}}}"
        )
        .map_err(io_write_err),
        FrameInspection::TruncatedPayload {
            offset,
            block,
            block_offset,
            raw_type,
            declared_length,
            available_bytes,
        } => write!(
            w,
            "{{\"entry_kind\":\"truncated_payload\",\"offset\":{offset},\"block\":{block},\"block_offset\":{block_offset},\"raw_type\":{raw_type},\"declared_length\":{declared_length},\"available_bytes\":{available_bytes}}}"
        )
        .map_err(io_write_err),
        FrameInspection::Anomaly {
            kind,
            offset,
            block,
            block_offset,
            raw_type,
            length,
            all_zero_rest_of_block,
        } => {
            write!(
                w,
                "{{\"entry_kind\":\"anomaly\",\"kind\":\"{}\",\"offset\":{offset},\"block\":{block},\"block_offset\":{block_offset},\"raw_type\":{raw_type},\"length\":{length}",
                kind.as_str()
            )
            .map_err(io_write_err)?;
            if let Some(az) = all_zero_rest_of_block {
                write!(w, ",\"all_zero_rest_of_block\":{az}").map_err(io_write_err)?;
            }
            w.write_all(b"}").map_err(io_write_err)
        }
    }
}

pub fn write_error_json<W: Write>(
    w: &mut W,
    err: &WalError,
    include_limit_fields: bool,
) -> Result<(), WalError> {
    write!(
        w,
        "{{\"ok\":false,\"error_code\":\"{}\",\"exit_code\":{},\"detail\":",
        err.code.as_str(),
        err.code.exit_code()
    )
    .map_err(io_write_err)?;
    write_json_str(w, &err.detail)?;
    if include_limit_fields {
        match &err.stop_reason {
            Some(sr) => {
                write!(
                    w,
                    ",\"stop_offset\":{},\"block\":{},\"block_offset\":{}",
                    sr.offset, sr.block, sr.block_offset
                )
                .map_err(io_write_err)?;
            }
            None => {
                w.write_all(b",\"stop_offset\":null,\"block\":null,\"block_offset\":null")
                    .map_err(io_write_err)?;
            }
        }
        match err.records_recovered {
            Some(n) => write!(w, ",\"records_recovered\":{n}").map_err(io_write_err)?,
            None => w
                .write_all(b",\"records_recovered\":null")
                .map_err(io_write_err)?,
        }
        match err.clean_prefix_bytes {
            Some(n) => write!(w, ",\"clean_prefix_bytes\":{n}").map_err(io_write_err)?,
            None => w
                .write_all(b",\"clean_prefix_bytes\":null")
                .map_err(io_write_err)?,
        }
    }
    w.write_all(b"}\n").map_err(io_write_err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::parse_and_validate_schema;
    use std::fmt::Write as _;
    use std::io::Cursor;

    fn sample_kv_schema() -> Schema {
        parse_and_validate_schema(
            "schema kv_wal;\nversion 1;\nblock_size 32;\n\
             record Put @1 { key: utf8(max=64); value: bytes(max=128); }\n\
             record Delete @2 { key: utf8(max=64); }\n\
             record Commit @3 { tx_id: u64; durable: bool; }\n",
        )
        .expect("valid sample schema")
    }

    fn wide_64_field_schema() -> Schema {
        let mut s = String::from("schema wide64;\nversion 1;\nrecord Wide @1 {\n");
        for i in 0..MAX_RECORD_FIELDS {
            let _ = writeln!(s, "    f{i}: u8;");
        }
        s.push_str("}\n");
        parse_and_validate_schema(&s).expect("valid 64-field schema")
    }

    #[test]
    fn fields_object_allows_64_and_rejects_65th_immediately() {
        let schema = wide_64_field_schema();

        // Exactly 64 entries succeeds
        let mut line64 = String::from("{\"record\":\"Wide\",\"fields\":{");
        for i in 0..MAX_RECORD_FIELDS {
            if i > 0 {
                line64.push(',');
            }
            let _ = write!(line64, "\"f{i}\":{}", i % 256);
        }
        line64.push_str("}}");
        let rec = parse_ndjson_record_line(&schema, &line64).expect("64 fields must succeed");
        assert_eq!(rec.record_name, "Wide");
        assert_eq!(rec.fields.len(), MAX_RECORD_FIELDS);

        // 65th entry fails immediately with E_INPUT_SCHEMA_MISMATCH before allocating/parsing
        // entry 65 (even if entry 65 has a nested value or thousands of subsequent keys).
        let mut line65 = line64.trim_end_matches("}}").to_string();
        line65.push_str(",\"f64\":{\"nested\":[1,2,3]}");
        for i in 65..2_000 {
            let _ = write!(line65, ",\"f{i}\":1");
        }
        line65.push_str("}}");
        let err = parse_ndjson_record_line(&schema, &line65)
            .expect_err("65th field entry must be rejected");
        assert_eq!(err.code, ErrorCode::EInputSchemaMismatch);

        // Trailing comma after 64th field is still a JSON syntax error
        let mut trailing_comma = line64.trim_end_matches("}}").to_string();
        trailing_comma.push_str(",}}");
        let syn_err = parse_ndjson_record_line(&schema, &trailing_comma)
            .expect_err("trailing comma must fail syntax");
        assert_eq!(syn_err.code, ErrorCode::EInputJsonSyntax);
    }

    #[test]
    fn unknown_and_duplicate_root_keys_rejected_immediately() {
        let schema = sample_kv_schema();

        // First unknown root key rejected immediately without parsing remaining keys
        let mut flood = String::from("{");
        for i in 0..10_000 {
            if i > 0 {
                flood.push(',');
            }
            let _ = write!(flood, "\"k{i}\":1");
        }
        flood.push('}');
        let err = parse_ndjson_record_line(&schema, &flood)
            .expect_err("unknown root key flood must fail");
        assert_eq!(err.code, ErrorCode::EInputSchemaMismatch);
        assert!(err.detail.contains("k0"), "detail={}", err.detail);

        // Unknown root key with null, array, or object value still yields E_INPUT_SCHEMA_MISMATCH
        for bad in [
            "{\"x\":null}",
            "{\"x\":[1,2,3]}",
            "{\"record\":\"Commit\",\"fields\":{\"tx_id\":1,\"durable\":true},\"x\":{\"nested\":true}}",
        ] {
            let e = parse_ndjson_record_line(&schema, bad)
                .expect_err("unknown root key must fail");
            assert_eq!(e.code, ErrorCode::EInputSchemaMismatch, "input={bad}");
        }

        // Duplicate root keys rejected immediately as E_INPUT_JSON_SYNTAX
        let dup_rec = "{\"record\":\"Commit\",\"record\":\"Delete\",\"fields\":{\"tx_id\":1,\"durable\":true}}";
        let e_dup_rec =
            parse_ndjson_record_line(&schema, dup_rec).expect_err("duplicate record key");
        assert_eq!(e_dup_rec.code, ErrorCode::EInputJsonSyntax);

        let dup_fields =
            "{\"record\":\"Commit\",\"fields\":{\"tx_id\":1,\"durable\":true},\"fields\":{}}";
        let e_dup_fields =
            parse_ndjson_record_line(&schema, dup_fields).expect_err("duplicate fields key");
        assert_eq!(e_dup_fields.code, ErrorCode::EInputJsonSyntax);

        // Missing colon after unknown key still fails as syntax error
        let missing_colon = "{\"extra\" 1}";
        let e_colon = parse_ndjson_record_line(&schema, missing_colon).expect_err("missing colon");
        assert_eq!(e_colon.code, ErrorCode::EInputJsonSyntax);
    }

    #[test]
    fn strict_unicode_escape_rejects_signs_and_non_hex() {
        let schema = sample_kv_schema();

        // Signed / malformed \uXXXX escapes must be rejected cleanly
        for bad_escape in [
            "{\"record\":\"Delete\",\"fields\":{\"key\":\"\\u+06b\"}}",
            "{\"record\":\"Delete\",\"fields\":{\"key\":\"\\u-06b\"}}",
            "{\"record\":\"Delete\",\"fields\":{\"key\":\"\\u 06b\"}}",
            "{\"record\":\"Delete\",\"fields\":{\"key\":\"\\u006g\"}}",
            "{\"record\":\"Delete\",\"fields\":{\"key\":\"\\uD83D\\u+E00\"}}",
        ] {
            let err = parse_ndjson_record_line(&schema, bad_escape)
                .expect_err("non-hex \\u escape must be rejected");
            assert_eq!(err.code, ErrorCode::EInputJsonSyntax, "input={bad_escape}");
        }

        // Valid 4-hex-digit escapes (lowercase & uppercase hex) and surrogate pairs decode properly
        let ok_hex = "{\"record\":\"Delete\",\"fields\":{\"key\":\"\\u006b\\u006B\\u004B\"}}";
        let rec = parse_ndjson_record_line(&schema, ok_hex).expect("valid \\uXXXX");
        assert_eq!(
            rec.fields,
            vec![("key".to_string(), FieldValue::Utf8("kkK".to_string()))]
        );

        let ok_surrogate = "{\"record\":\"Delete\",\"fields\":{\"key\":\"\\uD83D\\uDE00\"}}";
        let rec2 = parse_ndjson_record_line(&schema, ok_surrogate).expect("valid surrogate pair");
        assert_eq!(
            rec2.fields,
            vec![("key".to_string(), FieldValue::Utf8("\u{1F600}".to_string()))]
        );
    }

    #[test]
    fn read_bounded_line_str_handles_lf_crlf_and_eof() {
        let mut cursor = Cursor::new(b"first\r\nsecond\nlast".as_slice());
        let mut buf = Vec::new();
        assert_eq!(
            read_bounded_line_str(&mut cursor, &mut buf).unwrap(),
            Some("first")
        );
        assert_eq!(
            read_bounded_line_str(&mut cursor, &mut buf).unwrap(),
            Some("second")
        );
        assert_eq!(
            read_bounded_line_str(&mut cursor, &mut buf).unwrap(),
            Some("last")
        );
        assert_eq!(read_bounded_line_str(&mut cursor, &mut buf).unwrap(), None);
    }
}
