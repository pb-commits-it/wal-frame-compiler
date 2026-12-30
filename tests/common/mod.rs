#![allow(dead_code)]

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    pub fn new(prefix: &str) -> Self {
        let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let base = std::env::temp_dir().join("wal-frame-compiler-tests");
        fs::create_dir_all(&base).expect("create test temp base");
        let path = base.join(format!("{prefix}-{pid}-{id}"));
        fs::create_dir_all(&path).expect("create test temp dir");
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn write_file(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let p = self.path.join(name);
        fs::write(&p, bytes).expect("write temp file");
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Debug)]
pub struct CliOutput {
    pub exit_code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl CliOutput {
    pub fn stdout_str(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }

    pub fn stderr_str(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }

    pub fn stdout_json(&self) -> JsonVal {
        let text = std::str::from_utf8(&self.stdout).expect("stdout must be valid UTF-8");
        parse_json(text).unwrap_or_else(|e| {
            panic!(
                "failed to parse stdout JSON ({e}):\nstdout: {text}\nstderr: {}",
                self.stderr_str()
            )
        })
    }
}

pub fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_wal-frame-compiler")
}

pub fn run_cli(args: &[&str], stdin_bytes: Option<&[u8]>) -> CliOutput {
    run_cli_with_env(args, stdin_bytes, &[])
}

pub fn run_cli_with_env(
    args: &[&str],
    stdin_bytes: Option<&[u8]>,
    envs: &[(&str, &str)],
) -> CliOutput {
    let mut cmd = Command::new(bin_path());
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("spawn wal-frame-compiler");
    if let Some(input) = stdin_bytes {
        let mut stdin = child.stdin.take().expect("take stdin");
        let _ = stdin.write_all(input);
        drop(stdin);
    }
    let out = child.wait_with_output().expect("wait wal-frame-compiler");
    CliOutput {
        exit_code: out.status.code(),
        stdout: out.stdout,
        stderr: out.stderr,
    }
}

pub fn run_cli_under_vsz_cap(
    vsz_kib: u64,
    args: &[&str],
    stdin_bytes: Option<&[u8]>,
    envs: &[(&str, &str)],
) -> CliOutput {
    let mut cmd = Command::new("sh");
    cmd.arg("-c")
        .arg("ulimit -v \"$1\"; shift; exec \"$@\"")
        .arg("_")
        .arg(vsz_kib.to_string())
        .arg(bin_path())
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("spawn sh ulimit wrapper");
    if let Some(input) = stdin_bytes {
        let mut stdin = child.stdin.take().expect("take stdin");
        let _ = stdin.write_all(input);
        drop(stdin);
    }
    let out = child.wait_with_output().expect("wait sh ulimit wrapper");
    CliOutput {
        exit_code: out.status.code(),
        stdout: out.stdout,
        stderr: out.stderr,
    }
}

pub fn hex_to_bytes(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0, "hex string must have even length: {s}");
    let mut out = Vec::with_capacity(s.len() / 2);
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let hi = hex_nibble(b[i]);
        let lo = hex_nibble(b[i + 1]);
        out.push((hi << 4) | lo);
        i += 2;
    }
    out
}

fn hex_nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => panic!("invalid hex char: {}", c as char),
    }
}

pub fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

pub fn parse_hex_u32(s: &str) -> u32 {
    let trimmed = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    u32::from_str_radix(trimmed, 16).unwrap_or_else(|e| panic!("bad hex u32 '{s}': {e}"))
}

pub fn manifest_dir() -> PathBuf {
    std::env::var_os("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::current_dir().expect("resolve current_dir"))
}

pub fn load_fixtures() -> JsonVal {
    let path = manifest_dir().join("tests/fixtures.json");
    let mut text = String::new();
    fs::File::open(&path)
        .expect("open tests/fixtures.json")
        .read_to_string(&mut text)
        .expect("read tests/fixtures.json");
    parse_json(&text).expect("parse tests/fixtures.json")
}

/// Independent bit-by-bit Castagnoli CRC32C for test fixture builders.
pub fn test_crc32c_bitwise(data: &[u8]) -> u32 {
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

pub fn test_mask_crc(crc: u32) -> u32 {
    crc.rotate_right(15).wrapping_add(0xA282_EAD8)
}

/// Build adversarial 16-byte logical record (Delete tag 2, utf8 len 0xFFFF_FFFF)
/// and its 23-byte valid-CRC physical FULL fragment.
pub fn build_untrusted_4gib_len_payload_and_wal() -> (Vec<u8>, Vec<u8>) {
    let mut logical = Vec::with_capacity(16);
    logical.extend_from_slice(&1u16.to_le_bytes()); // schema_version = 1
    logical.push(2u8); // Delete tag = 2
    logical.push(0u8); // flags = 0
    logical.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // declared utf8 len = 4 GiB
    logical.extend_from_slice(&[0x41; 8]); // 8 trailing bytes -> total 16 B

    let mut crc_in = Vec::with_capacity(1 + logical.len());
    crc_in.push(1u8); // FULL
    crc_in.extend_from_slice(&logical);
    let masked = test_mask_crc(test_crc32c_bitwise(&crc_in));

    let mut wal = Vec::with_capacity(7 + logical.len());
    wal.extend_from_slice(&masked.to_le_bytes());
    wal.extend_from_slice(&(logical.len() as u16).to_le_bytes());
    wal.push(1u8); // FULL
    wal.extend_from_slice(&logical);
    (logical, wal)
}

pub fn wide_schema_text() -> String {
    let mut s = String::from("schema wide;\nversion 1;\nrecord Wide @1 {\n");
    for i in 0..64 {
        s.push_str(&format!("  f{i:02}: u8;\n"));
    }
    s.push_str("}\n");
    s
}

const fn make_test_crc32c_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut j = 0;
        while j < 8 {
            if (c & 1) != 0 {
                c = (c >> 1) ^ 0x82F6_3B78;
            } else {
                c >>= 1;
            }
            j += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}

const TEST_CRC32C_TABLE: [u32; 256] = make_test_crc32c_table();

fn test_crc32c_fast(rec_type: u8, payload: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    let idx = ((crc ^ u32::from(rec_type)) & 0xFF) as usize;
    crc = (crc >> 8) ^ TEST_CRC32C_TABLE[idx];
    for &b in payload {
        let idx = ((crc ^ u32::from(b)) & 0xFF) as usize;
        crc = (crc >> 8) ^ TEST_CRC32C_TABLE[idx];
    }
    crc ^ 0xFFFF_FFFF
}

/// Build a hostile wide-record 64 MiB segment (894,603 records = 67,108,810 B).
/// Returns (total_records, total_bytes, record_32768_start_offset).
pub fn write_wide_64mib_segment(path: &Path) -> (usize, usize, usize) {
    let block_size: usize = 32_768;
    let max_segment_bytes: usize = 67_108_864;
    let mut payload = [0u8; 68];
    payload[0] = 1; // version = 1 LE
    payload[1] = 0;
    payload[2] = 1; // tag = 1 (Wide)
    payload[3] = 0; // flags = 0

    let full_crc_le = test_mask_crc(test_crc32c_fast(1, &payload)).to_le_bytes();
    let mut full_frame = [0u8; 75];
    full_frame[0..4].copy_from_slice(&full_crc_le);
    full_frame[4..6].copy_from_slice(&(68u16).to_le_bytes());
    full_frame[6] = 1; // FULL
    full_frame[7..75].copy_from_slice(&payload);

    let file = fs::File::create(path).expect("create wide segment");
    let mut w = std::io::BufWriter::with_capacity(262_144, file);
    let mut offset: usize = 0;
    let mut records: usize = 0;
    let mut rec_32768_start: Option<usize> = None;

    loop {
        let pos = offset % block_size;
        let leftover = block_size - pos;
        let pad = if leftover < 7 { leftover } else { 0 };
        let start_after_pad = offset + pad;
        let rem_after_pad = block_size - (start_after_pad % block_size);
        let needed = if rem_after_pad >= 7 + 68 {
            pad + 75
        } else {
            // Splits across 2 blocks: FIRST (rem_after_pad - 7 bytes) + LAST (remaining)
            pad + 7 + 68 + 7
        };
        if offset + needed > max_segment_bytes {
            break;
        }
        if pad > 0 {
            w.write_all(&[0u8; 6][..pad]).expect("write trailer pad");
            offset += pad;
        }
        if records == 32_768 {
            rec_32768_start = Some(offset);
        }
        let rem = block_size - (offset % block_size);
        if rem >= 75 {
            w.write_all(&full_frame).expect("write full frame");
            offset += 75;
        } else {
            let first_len = rem - 7;
            let last_len = 68 - first_len;
            let first_crc = test_mask_crc(test_crc32c_fast(2, &payload[..first_len]));
            w.write_all(&first_crc.to_le_bytes())
                .expect("write first crc");
            w.write_all(&(first_len as u16).to_le_bytes())
                .expect("write first len");
            w.write_all(&[2u8]).expect("write first type");
            w.write_all(&payload[..first_len])
                .expect("write first payload");

            let last_crc = test_mask_crc(test_crc32c_fast(4, &payload[first_len..]));
            w.write_all(&last_crc.to_le_bytes())
                .expect("write last crc");
            w.write_all(&(last_len as u16).to_le_bytes())
                .expect("write last len");
            w.write_all(&[4u8]).expect("write last type");
            w.write_all(&payload[first_len..])
                .expect("write last payload");
            offset += 7 + first_len + 7 + last_len;
        }
        records += 1;
    }
    w.flush().expect("flush wide segment");
    (
        records,
        offset,
        rec_32768_start.expect("must have at least 32769 records"),
    )
}

// =========================================================================
// Independent test-only stdlib RFC 8259 JSON parser (zero shared src code)
// =========================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonVal {
    Null,
    Bool(bool),
    Int(i128),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(Vec<(String, JsonVal)>),
}

impl JsonVal {
    pub fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    pub fn as_bool(&self) -> bool {
        match self {
            Self::Bool(b) => *b,
            other => panic!("expected bool, got {other:?}"),
        }
    }

    pub fn as_i128(&self) -> i128 {
        match self {
            Self::Int(n) => *n,
            other => panic!("expected int, got {other:?}"),
        }
    }

    pub fn as_usize(&self) -> usize {
        usize::try_from(self.as_i128()).expect("usize out of range")
    }

    pub fn as_u64(&self) -> u64 {
        u64::try_from(self.as_i128()).expect("u64 out of range")
    }

    pub fn as_i64(&self) -> i64 {
        i64::try_from(self.as_i128()).expect("i64 out of range")
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Str(s) => s,
            other => panic!("expected string, got {other:?}"),
        }
    }

    pub fn as_arr(&self) -> &[JsonVal] {
        match self {
            Self::Arr(a) => a,
            other => panic!("expected array, got {other:?}"),
        }
    }

    pub fn as_obj(&self) -> &[(String, JsonVal)] {
        match self {
            Self::Obj(o) => o,
            other => panic!("expected object, got {other:?}"),
        }
    }

    pub fn get(&self, key: &str) -> Option<&JsonVal> {
        self.as_obj().iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    pub fn req(&self, key: &str) -> &JsonVal {
        self.get(key)
            .unwrap_or_else(|| panic!("missing JSON key '{key}' in {self:?}"))
    }
}

pub fn parse_json(input: &str) -> Result<JsonVal, String> {
    let mut p = JsonParser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    let val = p.parse_value()?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(format!("trailing bytes at offset {}", p.pos));
    }
    Ok(val)
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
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

    fn parse_value(&mut self) -> Result<JsonVal, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'n') => self.parse_lit(b"null", JsonVal::Null),
            Some(b't') => self.parse_lit(b"true", JsonVal::Bool(true)),
            Some(b'f') => self.parse_lit(b"false", JsonVal::Bool(false)),
            Some(b'"') => self.parse_string().map(JsonVal::Str),
            Some(b'[') => self.parse_array(),
            Some(b'{') => self.parse_object(),
            Some(b'-' | b'0'..=b'9') => self.parse_int(),
            other => Err(format!("unexpected byte {other:?} at {}", self.pos)),
        }
    }

    fn parse_lit(&mut self, lit: &[u8], val: JsonVal) -> Result<JsonVal, String> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(format!("expected literal at {}", self.pos))
        }
    }

    fn parse_int(&mut self) -> Result<JsonVal, String> {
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
            _ => return Err(format!("invalid number at {start}")),
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(format!("floats unsupported in test JSON parser at {start}"));
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|e| e.to_string())?;
        let n: i128 = s
            .parse()
            .map_err(|e| format!("int parse error '{s}': {e}"))?;
        Ok(JsonVal::Int(n))
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| format!("truncated \\u escape at {}", self.pos))?;
        let s = std::str::from_utf8(slice).map_err(|e| e.to_string())?;
        let v = u16::from_str_radix(s, 16)
            .map_err(|_| format!("invalid \\u escape '{s}' at {}", self.pos))?;
        self.pos += 4;
        Ok(v)
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected '\"' at {}", self.pos));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| "truncated escape".to_string())?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                return Err("lone high surrogate".to_string());
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err("invalid low surrogate".to_string());
                            }
                            let cp = 0x10000
                                + (((u32::from(code) - 0xD800) << 10) | (u32::from(low) - 0xDC00));
                            let ch = char::from_u32(cp).ok_or("invalid scalar")?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err("lone low surrogate".to_string());
                        } else {
                            let ch = char::from_u32(u32::from(code)).ok_or("invalid scalar")?;
                            out.push(ch);
                        }
                    }
                    _ => return Err(format!("invalid escape '\\{}'", esc as char)),
                }
            } else if b < 0x20 {
                return Err(format!("unescaped control byte 0x{b:02x}"));
            } else {
                let rest = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|e| format!("invalid utf-8: {e}"))?;
                let ch = rest.chars().next().ok_or("eof in string")?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err("unterminated string".to_string())
    }

    fn parse_array(&mut self) -> Result<JsonVal, String> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonVal::Arr(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Arr(items));
                }
                other => return Err(format!("expected ',' or ']', got {other:?}")),
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonVal, String> {
        self.pos += 1; // '{'
        let mut entries: Vec<(String, JsonVal)> = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonVal::Obj(entries));
        }
        loop {
            self.skip_ws();
            let k = self.parse_string()?;
            if entries.iter().any(|(existing, _)| existing == &k) {
                return Err(format!("duplicate JSON key '{k}'"));
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' at {}", self.pos));
            }
            self.pos += 1;
            let v = self.parse_value()?;
            entries.push((k, v));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Obj(entries));
                }
                other => return Err(format!("expected ',' or '}}', got {other:?}")),
            }
        }
    }
}
