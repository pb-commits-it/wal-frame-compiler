//! `.walschema` contextual LL(1) lexer, parser, validator (steps 0..=10),
//! canonical normalizer, and Castagnoli CRC32C schema fingerprinter.

use std::collections::HashSet;
use std::fmt::Write as _;

use crate::crc32c::crc32c;
use crate::error::{ErrorCode, WalError};
use crate::framing::HEADER_SIZE;

pub const MAX_SCHEMA_BYTES: usize = 262_144;
pub const MAX_SCHEMA_LINES: usize = 4_096;
pub const MAX_IDENT_LEN: usize = 64;
pub const DEFAULT_BLOCK_SIZE: usize = 32_768;
pub const MIN_BLOCK_SIZE: usize = 32;
pub const MAX_BLOCK_SIZE: usize = 65_536;
pub const DEFAULT_MAX_RECORD_BYTES: usize = 1_048_576;
pub const MIN_MAX_RECORD_BYTES: usize = 4;
pub const MAX_MAX_RECORD_BYTES: usize = 16_777_216;
pub const DEFAULT_MAX_SEGMENT_BYTES: usize = 67_108_864;
pub const MAX_MAX_SEGMENT_BYTES: usize = 67_108_864;
pub const MAX_SCHEMA_RECORDS: usize = 128;
pub const MAX_RECORD_FIELDS: usize = 64;

const DSL_KEYWORDS: &[&str] = &[
    "schema",
    "version",
    "block_size",
    "max_record_bytes",
    "max_segment_bytes",
    "record",
    "bool",
    "u8",
    "u16",
    "u32",
    "u64",
    "i64",
    "bytes",
    "utf8",
    "max",
];

const RUST_KEYWORDS: &[&str] = &[
    "as", "async", "await", "break", "const", "continue", "crate", "dyn", "else", "enum", "extern",
    "false", "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod", "move", "mut", "pub",
    "ref", "return", "self", "Self", "static", "struct", "super", "trait", "true", "type",
    "unsafe", "use", "where", "while", "abstract", "become", "box", "do", "final", "gen", "macro",
    "override", "priv", "try", "typeof", "unsized", "virtual", "yield",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Schema {
    pub name: String,
    pub version: u16,
    pub block_size: usize,
    pub max_record_bytes: usize,
    pub max_segment_bytes: usize,
    pub records: Vec<RecordDef>,
    pub schema_crc32c: u32,
}

impl Schema {
    pub fn record_by_tag(&self, tag: u8) -> Option<&RecordDef> {
        self.records.iter().find(|r| r.tag == tag)
    }

    pub fn record_by_name(&self, name: &str) -> Option<&RecordDef> {
        self.records.iter().find(|r| r.name == name)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordDef {
    pub name: String,
    pub tag: u8,
    pub fields: Vec<FieldDef>,
    pub min_encoded_bytes: usize,
    pub max_encoded_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldDef {
    pub name: String,
    pub ty: FieldType,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldType {
    Bool,
    U8,
    U16,
    U32,
    U64,
    I64,
    Bytes { max: usize },
    Utf8 { max: usize },
}

impl FieldType {
    pub fn canonical_str(&self) -> String {
        match self {
            Self::Bool => "bool".to_string(),
            Self::U8 => "u8".to_string(),
            Self::U16 => "u16".to_string(),
            Self::U32 => "u32".to_string(),
            Self::U64 => "u64".to_string(),
            Self::I64 => "i64".to_string(),
            Self::Bytes { max } => format!("bytes(max={max})"),
            Self::Utf8 { max } => format!("utf8(max={max})"),
        }
    }

    pub const fn min_wire_bytes(&self) -> u64 {
        match self {
            Self::Bool | Self::U8 => 1,
            Self::U16 => 2,
            Self::U32 | Self::Bytes { .. } | Self::Utf8 { .. } => 4,
            Self::U64 | Self::I64 => 8,
        }
    }

    pub const fn max_wire_bytes(&self) -> Option<u64> {
        match self {
            Self::Bool | Self::U8 => Some(1),
            Self::U16 => Some(2),
            Self::U32 => Some(4),
            Self::U64 | Self::I64 => Some(8),
            Self::Bytes { max } | Self::Utf8 { max } => 4u64.checked_add(*max as u64),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Ident(String),
    Uint(u64),
    Semi,
    Colon,
    At,
    LBrace,
    RBrace,
    LParen,
    RParen,
    Eq,
    Eof,
}

fn lex(source: &str) -> Result<Vec<Token>, WalError> {
    let bytes = source.as_bytes();
    let mut pos = 0usize;
    let mut tokens = Vec::new();

    while pos < bytes.len() {
        let b = bytes[pos];
        match b {
            b' ' | b'\t' | b'\r' | b'\n' => {
                pos += 1;
            }
            b'#' => {
                pos += 1;
                while pos < bytes.len() && bytes[pos] != b'\n' {
                    pos += 1;
                }
            }
            b';' => {
                tokens.push(Token::Semi);
                pos += 1;
            }
            b':' => {
                tokens.push(Token::Colon);
                pos += 1;
            }
            b'@' => {
                tokens.push(Token::At);
                pos += 1;
            }
            b'{' => {
                tokens.push(Token::LBrace);
                pos += 1;
            }
            b'}' => {
                tokens.push(Token::RBrace);
                pos += 1;
            }
            b'(' => {
                tokens.push(Token::LParen);
                pos += 1;
            }
            b')' => {
                tokens.push(Token::RParen);
                pos += 1;
            }
            b'=' => {
                tokens.push(Token::Eq);
                pos += 1;
            }
            b'A'..=b'Z' | b'a'..=b'z' => {
                let start = pos;
                pos += 1;
                while pos < bytes.len()
                    && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'_')
                {
                    pos += 1;
                }
                let len = pos - start;
                if len > MAX_IDENT_LEN {
                    return Err(WalError::new(
                        ErrorCode::ESchemaSyntax,
                        format!("identifier exceeds {MAX_IDENT_LEN} bytes at byte {start}"),
                    ));
                }
                let ident = &source[start..pos];
                tokens.push(Token::Ident(ident.to_string()));
            }
            b'0'..=b'9' => {
                let start = pos;
                pos += 1;
                while pos < bytes.len() && bytes[pos].is_ascii_digit() {
                    pos += 1;
                }
                if pos < bytes.len() && (bytes[pos].is_ascii_alphabetic() || bytes[pos] == b'_') {
                    return Err(WalError::new(
                        ErrorCode::ESchemaSyntax,
                        format!("invalid numeric literal at byte {start}"),
                    ));
                }
                let lit = &source[start..pos];
                if lit.len() > 1 && lit.starts_with('0') {
                    return Err(WalError::new(
                        ErrorCode::ESchemaSyntax,
                        format!("leading zeros forbidden in integer '{lit}' at byte {start}"),
                    ));
                }
                if lit.len() > 20 {
                    return Err(WalError::new(
                        ErrorCode::ESchemaSyntax,
                        format!("integer literal too long at byte {start}"),
                    ));
                }
                let val: u64 = lit.parse().map_err(|_| {
                    WalError::new(
                        ErrorCode::ESchemaSyntax,
                        format!("integer literal overflow '{lit}' at byte {start}"),
                    )
                })?;
                tokens.push(Token::Uint(val));
            }
            _ => {
                return Err(WalError::new(
                    ErrorCode::ESchemaSyntax,
                    format!("unexpected character 0x{b:02x} at byte {pos}"),
                ));
            }
        }
    }

    tokens.push(Token::Eof);
    Ok(tokens)
}

#[derive(Debug)]
enum RawHeader {
    Schema(String),
    Version(u64),
    BlockSize(u64),
    MaxRecordBytes(u64),
    MaxSegmentBytes(u64),
}

#[derive(Debug)]
enum RawFieldType {
    Bool,
    U8,
    U16,
    U32,
    U64,
    I64,
    Bytes(u64),
    Utf8(u64),
}

#[derive(Debug)]
struct RawField {
    name: String,
    ty: RawFieldType,
}

#[derive(Debug)]
struct RawRecord {
    name: String,
    tag: u64,
    fields: Vec<RawField>,
}

#[derive(Debug)]
struct RawSchema {
    headers: Vec<RawHeader>,
    records: Vec<RawRecord>,
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> &Token {
        self.tokens.get(self.pos).unwrap_or(&Token::Eof)
    }

    fn next(&mut self) -> Token {
        let t = self.peek().clone();
        if self.pos < self.tokens.len() {
            self.pos += 1;
        }
        t
    }

    fn expect(&mut self, expected: &Token, ctx: &str) -> Result<(), WalError> {
        if self.peek() == expected {
            self.next();
            Ok(())
        } else {
            Err(WalError::new(
                ErrorCode::ESchemaSyntax,
                format!("expected {ctx}, got {:?}", self.peek()),
            ))
        }
    }

    fn expect_ident(&mut self, ctx: &str) -> Result<String, WalError> {
        match self.next() {
            Token::Ident(s) => Ok(s),
            other => Err(WalError::new(
                ErrorCode::ESchemaSyntax,
                format!("expected identifier for {ctx}, got {other:?}"),
            )),
        }
    }

    fn expect_uint(&mut self, ctx: &str) -> Result<u64, WalError> {
        match self.next() {
            Token::Uint(v) => Ok(v),
            other => Err(WalError::new(
                ErrorCode::ESchemaSyntax,
                format!("expected unsigned integer for {ctx}, got {other:?}"),
            )),
        }
    }

    fn parse_file(&mut self) -> Result<RawSchema, WalError> {
        let mut headers = Vec::new();
        while let Token::Ident(kw) = self.peek() {
            let hdr = match kw.as_str() {
                "schema" => {
                    self.next();
                    let name = self.expect_ident("schema name")?;
                    self.expect(&Token::Semi, "';'")?;
                    RawHeader::Schema(name)
                }
                "version" => {
                    self.next();
                    let v = self.expect_uint("version")?;
                    self.expect(&Token::Semi, "';'")?;
                    RawHeader::Version(v)
                }
                "block_size" => {
                    self.next();
                    let v = self.expect_uint("block_size")?;
                    self.expect(&Token::Semi, "';'")?;
                    RawHeader::BlockSize(v)
                }
                "max_record_bytes" => {
                    self.next();
                    let v = self.expect_uint("max_record_bytes")?;
                    self.expect(&Token::Semi, "';'")?;
                    RawHeader::MaxRecordBytes(v)
                }
                "max_segment_bytes" => {
                    self.next();
                    let v = self.expect_uint("max_segment_bytes")?;
                    self.expect(&Token::Semi, "';'")?;
                    RawHeader::MaxSegmentBytes(v)
                }
                "record" => break,
                other => {
                    return Err(WalError::new(
                        ErrorCode::ESchemaSyntax,
                        format!("unexpected directive '{other}'"),
                    ));
                }
            };
            headers.push(hdr);
        }

        let mut records = Vec::new();
        while let Token::Ident(kw) = self.peek() {
            if kw != "record" {
                return Err(WalError::new(
                    ErrorCode::ESchemaSyntax,
                    format!("expected 'record' declaration, got '{kw}'"),
                ));
            }
            self.next();
            let name = self.expect_ident("record name")?;
            self.expect(&Token::At, "'@'")?;
            let tag = self.expect_uint("record tag")?;
            self.expect(&Token::LBrace, "'{'")?;
            let mut fields = Vec::new();
            while !matches!(self.peek(), Token::RBrace | Token::Eof) {
                let fname = self.expect_ident("field name")?;
                self.expect(&Token::Colon, "':'")?;
                let ty = self.parse_field_type()?;
                self.expect(&Token::Semi, "';'")?;
                fields.push(RawField { name: fname, ty });
            }
            self.expect(&Token::RBrace, "'}'")?;
            records.push(RawRecord { name, tag, fields });
        }

        self.expect(&Token::Eof, "EOF")?;
        Ok(RawSchema { headers, records })
    }

    fn parse_field_type(&mut self) -> Result<RawFieldType, WalError> {
        let kw = self.expect_ident("field type")?;
        match kw.as_str() {
            "bool" => Ok(RawFieldType::Bool),
            "u8" => Ok(RawFieldType::U8),
            "u16" => Ok(RawFieldType::U16),
            "u32" => Ok(RawFieldType::U32),
            "u64" => Ok(RawFieldType::U64),
            "i64" => Ok(RawFieldType::I64),
            "bytes" => {
                let max = self.parse_max_param()?;
                Ok(RawFieldType::Bytes(max))
            }
            "utf8" => {
                let max = self.parse_max_param()?;
                Ok(RawFieldType::Utf8(max))
            }
            other => Err(WalError::new(
                ErrorCode::ESchemaSyntax,
                format!("unknown field type '{other}'"),
            )),
        }
    }

    fn parse_max_param(&mut self) -> Result<u64, WalError> {
        self.expect(&Token::LParen, "'('")?;
        let param = self.expect_ident("'max'")?;
        if param != "max" {
            return Err(WalError::new(
                ErrorCode::ESchemaSyntax,
                format!("expected 'max', got '{param}'"),
            ));
        }
        self.expect(&Token::Eq, "'='")?;
        let val = self.expect_uint("max bound")?;
        self.expect(&Token::RParen, "')'")?;
        Ok(val)
    }
}

fn is_reserved_ident(ident: &str) -> bool {
    if DSL_KEYWORDS.contains(&ident) {
        return true;
    }
    #[cfg(feature = "mutants")]
    {
        if crate::mutant::is_active(crate::mutant::Mutant::SkipRustKeywordCheck) {
            return false;
        }
    }
    RUST_KEYWORDS.contains(&ident)
}

pub fn parse_and_validate_schema_bytes(raw: &[u8]) -> Result<Schema, WalError> {
    // Step 0: byte cap
    if raw.len() > MAX_SCHEMA_BYTES {
        return Err(WalError::new(
            ErrorCode::ESchemaTooLarge,
            format!("schema size {} exceeds cap {MAX_SCHEMA_BYTES}", raw.len()),
        ));
    }

    // Step 1: valid UTF-8 and zero NUL bytes
    let source = std::str::from_utf8(raw).map_err(|e| {
        WalError::new(
            ErrorCode::ESchemaInvalidUtf8,
            format!("schema is not valid UTF-8: {e}"),
        )
    })?;
    if raw.contains(&0u8) {
        return Err(WalError::new(
            ErrorCode::ESchemaNulByte,
            "schema contains forbidden NUL byte",
        ));
    }

    // Step 2: line count cap
    let line_count = source.lines().count();
    if line_count > MAX_SCHEMA_LINES {
        return Err(WalError::new(
            ErrorCode::ESchemaTooManyLines,
            format!("schema has {line_count} lines, exceeding cap {MAX_SCHEMA_LINES}"),
        ));
    }

    // Step 3: contextual LL(1) lex & parse
    let tokens = lex(source)?;
    let mut parser = Parser { tokens, pos: 0 };
    let ast = parser.parse_file()?;

    // Step 4: keyword safety screen across all user identifiers
    for hdr in &ast.headers {
        if let RawHeader::Schema(name) = hdr {
            if is_reserved_ident(name) {
                return Err(WalError::new(
                    ErrorCode::ESchemaReservedIdent,
                    format!("schema name '{name}' is a reserved keyword"),
                ));
            }
        }
    }
    for rec in &ast.records {
        if is_reserved_ident(&rec.name) {
            return Err(WalError::new(
                ErrorCode::ESchemaReservedIdent,
                format!("record name '{}' is a reserved keyword", rec.name),
            ));
        }
        for f in &rec.fields {
            if is_reserved_ident(&f.name) {
                return Err(WalError::new(
                    ErrorCode::ESchemaReservedIdent,
                    format!(
                        "field name '{}' in record '{}' is a reserved keyword",
                        f.name, rec.name
                    ),
                ));
            }
        }
    }

    // Step 5: duplicate header directives & required headers
    let mut name_opt: Option<String> = None;
    let mut version_opt: Option<u64> = None;
    let mut block_size_opt: Option<u64> = None;
    let mut max_record_opt: Option<u64> = None;
    let mut max_segment_opt: Option<u64> = None;

    for hdr in ast.headers {
        match hdr {
            RawHeader::Schema(n) => {
                if name_opt.replace(n).is_some() {
                    return Err(WalError::new(
                        ErrorCode::ESchemaDuplicateHeader,
                        "duplicate 'schema' directive",
                    ));
                }
            }
            RawHeader::Version(v) => {
                if version_opt.replace(v).is_some() {
                    return Err(WalError::new(
                        ErrorCode::ESchemaDuplicateHeader,
                        "duplicate 'version' directive",
                    ));
                }
            }
            RawHeader::BlockSize(v) => {
                if block_size_opt.replace(v).is_some() {
                    return Err(WalError::new(
                        ErrorCode::ESchemaDuplicateHeader,
                        "duplicate 'block_size' directive",
                    ));
                }
            }
            RawHeader::MaxRecordBytes(v) => {
                if max_record_opt.replace(v).is_some() {
                    return Err(WalError::new(
                        ErrorCode::ESchemaDuplicateHeader,
                        "duplicate 'max_record_bytes' directive",
                    ));
                }
            }
            RawHeader::MaxSegmentBytes(v) => {
                if max_segment_opt.replace(v).is_some() {
                    return Err(WalError::new(
                        ErrorCode::ESchemaDuplicateHeader,
                        "duplicate 'max_segment_bytes' directive",
                    ));
                }
            }
        }
    }

    let name = name_opt.ok_or_else(|| {
        WalError::new(
            ErrorCode::ESchemaMissingName,
            "missing required 'schema' directive",
        )
    })?;
    let raw_version = version_opt.ok_or_else(|| {
        WalError::new(
            ErrorCode::ESchemaMissingVersion,
            "missing required 'version' directive",
        )
    })?;

    // Step 6: header numeric bounds in strict order
    if !(1..=u64::from(u16::MAX)).contains(&raw_version) {
        return Err(WalError::new(
            ErrorCode::ESchemaInvalidVersion,
            format!("version {raw_version} out of range 1..=65535"),
        ));
    }
    let version = raw_version as u16;

    let raw_bs = block_size_opt.unwrap_or(DEFAULT_BLOCK_SIZE as u64);
    if !(MIN_BLOCK_SIZE as u64..=MAX_BLOCK_SIZE as u64).contains(&raw_bs)
        || !raw_bs.is_power_of_two()
    {
        return Err(WalError::new(
            ErrorCode::ESchemaInvalidBlockSize,
            format!("block_size {raw_bs} must be a power of two in 32..=65536"),
        ));
    }
    let block_size = usize::try_from(raw_bs).map_err(|_| {
        WalError::new(
            ErrorCode::ESchemaInvalidBlockSize,
            "block_size exceeds usize",
        )
    })?;

    let raw_max_rec = max_record_opt.unwrap_or(DEFAULT_MAX_RECORD_BYTES as u64);
    if !(MIN_MAX_RECORD_BYTES as u64..=MAX_MAX_RECORD_BYTES as u64).contains(&raw_max_rec) {
        return Err(WalError::new(
            ErrorCode::ESchemaInvalidMaxRecord,
            format!("max_record_bytes {raw_max_rec} out of range 4..=16777216"),
        ));
    }
    let max_record_bytes = usize::try_from(raw_max_rec).map_err(|_| {
        WalError::new(
            ErrorCode::ESchemaInvalidMaxRecord,
            "max_record_bytes exceeds usize",
        )
    })?;

    let raw_max_seg = max_segment_opt.unwrap_or(DEFAULT_MAX_SEGMENT_BYTES as u64);
    if !(raw_bs..=MAX_MAX_SEGMENT_BYTES as u64).contains(&raw_max_seg) {
        return Err(WalError::new(
            ErrorCode::ESchemaInvalidMaxSegment,
            format!("max_segment_bytes {raw_max_seg} out of range {raw_bs}..=67108864"),
        ));
    }
    let max_segment_bytes = usize::try_from(raw_max_seg).map_err(|_| {
        WalError::new(
            ErrorCode::ESchemaInvalidMaxSegment,
            "max_segment_bytes exceeds usize",
        )
    })?;

    // Step 7: record count 1..=128
    if ast.records.is_empty() {
        return Err(WalError::new(
            ErrorCode::ESchemaNoRecords,
            "schema must declare at least one record",
        ));
    }
    if ast.records.len() > MAX_SCHEMA_RECORDS {
        return Err(WalError::new(
            ErrorCode::ESchemaTooManyRecords,
            format!(
                "schema declares {} records, exceeding cap {MAX_SCHEMA_RECORDS}",
                ast.records.len()
            ),
        ));
    }

    // Step 8: across all records in source order
    let mut seen_rec_names = HashSet::new();
    let mut seen_tags = HashSet::new();
    let mut staged_records: Vec<(String, u8, Vec<FieldDef>)> =
        Vec::with_capacity(ast.records.len());

    for rec in ast.records {
        if !seen_rec_names.insert(rec.name.clone()) {
            return Err(WalError::new(
                ErrorCode::ESchemaDuplicateRecordName,
                format!("duplicate record name '{}'", rec.name),
            ));
        }
        if !(1..=u64::from(u8::MAX)).contains(&rec.tag) {
            return Err(WalError::new(
                ErrorCode::ESchemaInvalidTag,
                format!("record '{}' tag {} out of range 1..=255", rec.name, rec.tag),
            ));
        }
        let tag = rec.tag as u8;
        if !seen_tags.insert(tag) {
            return Err(WalError::new(
                ErrorCode::ESchemaDuplicateTag,
                format!("duplicate record tag @{tag}"),
            ));
        }
        if rec.fields.len() > MAX_RECORD_FIELDS {
            return Err(WalError::new(
                ErrorCode::ESchemaTooManyFields,
                format!(
                    "record '{}' has {} fields, exceeding cap {MAX_RECORD_FIELDS}",
                    rec.name,
                    rec.fields.len()
                ),
            ));
        }
        let mut seen_fields = HashSet::new();
        let mut fields = Vec::with_capacity(rec.fields.len());
        for f in rec.fields {
            if !seen_fields.insert(f.name.clone()) {
                return Err(WalError::new(
                    ErrorCode::ESchemaDuplicateFieldName,
                    format!("duplicate field '{}' in record '{}'", f.name, rec.name),
                ));
            }
            let ty = match f.ty {
                RawFieldType::Bool => FieldType::Bool,
                RawFieldType::U8 => FieldType::U8,
                RawFieldType::U16 => FieldType::U16,
                RawFieldType::U32 => FieldType::U32,
                RawFieldType::U64 => FieldType::U64,
                RawFieldType::I64 => FieldType::I64,
                RawFieldType::Bytes(m) => {
                    if m < 1 || m > raw_max_rec {
                        return Err(WalError::new(
                            ErrorCode::ESchemaInvalidFieldBound,
                            format!(
                                "field '{}' bytes(max={m}) out of range 1..={max_record_bytes}",
                                f.name
                            ),
                        ));
                    }
                    FieldType::Bytes {
                        max: usize::try_from(m).expect("bounded <= 16 MiB"),
                    }
                }
                RawFieldType::Utf8(m) => {
                    if m < 1 || m > raw_max_rec {
                        return Err(WalError::new(
                            ErrorCode::ESchemaInvalidFieldBound,
                            format!(
                                "field '{}' utf8(max={m}) out of range 1..={max_record_bytes}",
                                f.name
                            ),
                        ));
                    }
                    FieldType::Utf8 {
                        max: usize::try_from(m).expect("bounded <= 16 MiB"),
                    }
                }
            };
            fields.push(FieldDef { name: f.name, ty });
        }
        staged_records.push((rec.name, tag, fields));
    }

    // Step 9: across all records in source order: checked max_encoded_bytes <= max_record_bytes
    let mut records: Vec<RecordDef> = Vec::with_capacity(staged_records.len());
    for (rname, tag, fields) in staged_records {
        let mut min_sum: u64 = 4;
        let mut max_sum: u64 = 4;
        for f in &fields {
            min_sum = min_sum.checked_add(f.ty.min_wire_bytes()).ok_or_else(|| {
                WalError::new(
                    ErrorCode::ESchemaRecordExceedsMax,
                    format!("record '{rname}' min size overflow"),
                )
            })?;
            let fmax = f.ty.max_wire_bytes().ok_or_else(|| {
                WalError::new(
                    ErrorCode::ESchemaRecordExceedsMax,
                    format!("record '{rname}' max size overflow"),
                )
            })?;
            max_sum = max_sum.checked_add(fmax).ok_or_else(|| {
                WalError::new(
                    ErrorCode::ESchemaRecordExceedsMax,
                    format!("record '{rname}' max size overflow"),
                )
            })?;
        }
        if max_sum > raw_max_rec {
            return Err(WalError::new(
                ErrorCode::ESchemaRecordExceedsMax,
                format!(
                    "record '{rname}' max_encoded_bytes {max_sum} exceeds max_record_bytes {max_record_bytes}"
                ),
            ));
        }
        records.push(RecordDef {
            name: rname,
            tag,
            fields,
            min_encoded_bytes: usize::try_from(min_sum).expect("bounded <= 16 MiB"),
            max_encoded_bytes: usize::try_from(max_sum).expect("bounded <= 16 MiB"),
        });
    }

    // Step 10: across all records in source order: checked min_physical_bytes <= max_segment_bytes
    let max_payload_per_block = (block_size - HEADER_SIZE) as u64;
    for r in &records {
        let max_enc = r.max_encoded_bytes as u64;
        let frags = max_enc.div_ceil(max_payload_per_block);
        let hdr_bytes = frags.checked_mul(HEADER_SIZE as u64);
        let min_phys = hdr_bytes.and_then(|h| max_enc.checked_add(h));
        match min_phys {
            Some(mp) if mp <= raw_max_seg => {}
            _ => {
                return Err(WalError::new(
                    ErrorCode::ESchemaRecordExceedsSegment,
                    format!(
                        "record '{}' minimum physical size exceeds max_segment_bytes {max_segment_bytes}",
                        r.name
                    ),
                ));
            }
        }
    }

    // Sort records by ascending tag in canonical IR
    records.sort_by_key(|r| r.tag);

    let mut schema = Schema {
        name,
        version,
        block_size,
        max_record_bytes,
        max_segment_bytes,
        records,
        schema_crc32c: 0,
    };
    let canon = canonical_schema_text(&schema);
    schema.schema_crc32c = crc32c(canon.as_bytes());
    Ok(schema)
}

pub fn parse_and_validate_schema(source: &str) -> Result<Schema, WalError> {
    parse_and_validate_schema_bytes(source.as_bytes())
}

pub fn canonical_schema_text(schema: &Schema) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "schema {};", schema.name);
    let _ = writeln!(out, "version {};", schema.version);
    let _ = writeln!(out, "block_size {};", schema.block_size);
    let _ = writeln!(out, "max_record_bytes {};", schema.max_record_bytes);
    let _ = writeln!(out, "max_segment_bytes {};", schema.max_segment_bytes);

    let mut sorted: Vec<&RecordDef> = schema.records.iter().collect();
    sorted.sort_by_key(|r| r.tag);
    for rec in sorted {
        if rec.fields.is_empty() {
            let _ = writeln!(out, "record {} @{} {{}}", rec.name, rec.tag);
        } else {
            let _ = write!(out, "record {} @{} {{", rec.name, rec.tag);
            for f in &rec.fields {
                let _ = write!(out, " {}: {};", f.name, f.ty.canonical_str());
            }
            out.push_str(" }\n");
        }
    }
    out
}
