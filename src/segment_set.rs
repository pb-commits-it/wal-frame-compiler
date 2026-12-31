//! Manifest-backed multi-file segmented WAL rotation, LSN-indexed seeking,
//! and crash-safe compaction.
//!
//! # Integrity & Durability Architecture
//!
//! A WAL set directory contains canonical 39-byte ASCII segment files
//! (`seg-<seq:06>-lsn-<base_lsn:020>.wal`) governed by a single self-checksummed
//! atomic manifest (`MANIFEST.walset`). Individual `.wal` segment files retain
//! 100% compatibility with the single-segment v0.1 wire format, while
//! `MANIFEST.walset` binds every segment to its committed `file_bytes`,
//! `record_count`, Castagnoli `crc32c`, per-set `set_id`, monotonic `epoch`,
//! strictly non-decreasing `next_lsn`, and monotonic `next_seq`.
//!
//! # Cost & Durability Tradeoffs
//!
//! - [`SegmentedWalWriter::append`] buffers encoded bytes in memory until
//!   [`SegmentedWalWriter::sync`], segment rotation, or [`SegmentedWalWriter::finish`].
//! - Each [`SegmentedWalWriter::sync`] and rotation seal atomically rewrites the
//!   active segment via `.seg-tmp.* -> fsync file -> rename -> fsync dir ->
//!   commit MANIFEST.walset -> fsync dir`, so `sync()` cost is
//!   `O(active_segment_bytes)`.
//! - [`SegmentSet::open`] validates `MANIFEST.walset` and streams every manifested
//!   segment once (`O(total_bytes)`) to verify whole-file / committed-prefix
//!   Castagnoli CRC-32C and build bounded sparse LSN checkpoints (capped at
//!   [`MAX_SPARSE_INDEX_ENTRIES`]); subsequent [`SegmentSet::seek_lsn`] lookups
//!   are `O(log S + log(N/stride) + stride)` within the sparse-index budget
//!   (segments past the budget stream from offset `0`). If a concurrent writer
//!   syncs or compacts while a `SegmentSet` is open, `seek_lsn` fails closed
//!   with `E_SEG_CHANGED_SINCE_OPEN` and the reader should reopen.
//! - Single-writer exclusivity uses an atomically published `.walset.lock` file
//!   recording `pid`, `host`, `token`, `created_utc_secs`, and (on Linux)
//!   `pid_ns` and `boot_id`. Stale-lock recovery (`break_stale_lock`) verifies
//!   procfs availability, host, mandatory `pid_ns`, `boot_id` (when recorded),
//!   and dead PID through a single open file descriptor, serializes breakers
//!   via an inode-keyed `.walset.break.<dev>.<ino>` claim while keeping the
//!   stale inode pinned open, and atomically replaces `.walset.lock` via
//!   `rename`. `Drop` unlinks `.walset.lock` only when on-disk `(dev, ino)` and
//!   `token` still match the instance that created it. Read-only
//!   [`SegmentSet::open`] and [`SegmentSet::inspect_dir`] never acquire
//!   `.walset.lock`.
//! - When [`SegmentedWalWriter::open`] or live [`SegmentSet::compact_through_lsn`]
//!   encounters an active segment longer than its manifest-committed prefix (or
//!   when writer open encounters unreferenced `.wal` files at or above the
//!   committed LSN floor), it preserves the full original bytes inside
//!   `<dir>/quarantine/` before truncating, unlinking, or moving them.
//!   `<dir>/quarantine/` is never emptied automatically; operators should
//!   inspect and prune it manually once archived data is no longer needed. A
//!   crash between a new segment's rename and its first manifest commit, or
//!   during `RewriteBoundary` compaction prior to manifest commit, routinely
//!   leaves a preserved entry in `quarantine/`.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

use crate::codec::{encode_logical_record, RecordInput};
use crate::crc32c::crc32c;
use crate::error::{ErrorCode, WalError};
use crate::framing::{WalEncoder, HEADER_SIZE};
use crate::recovery::{DecodedRecord, RecoveryClassification, RecoveryMode};
use crate::schema::Schema;
use crate::streaming::{StreamSummary, StreamingLimits, WalRecordStream};

pub const MANIFEST_FILENAME: &str = "MANIFEST.walset";
pub const LOCK_FILENAME: &str = ".walset.lock";
pub const QUARANTINE_DIRNAME: &str = "quarantine";
pub const MAX_SEGMENTS_PER_SET: usize = 1_024;
pub const MAX_MANIFEST_BYTES: usize = 262_144;
pub const DEFAULT_INDEX_STRIDE: usize = 64;
pub const MAX_SPARSE_INDEX_ENTRIES: usize = 65_536;
pub const MAX_SEGMENT_SEQ: u64 = 999_999;

const MAX_LOCK_FILE_BYTES: u64 = 4_096;
const CASTAGNOLI_POLY: u32 = 0x82F6_3B78;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);
static SET_ID_COUNTER: AtomicU64 = AtomicU64::new(1);

// =========================================================================
// Incremental Castagnoli CRC-32C & Read Tee Adapter
// =========================================================================

const fn build_castagnoli_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CASTAGNOLI_POLY;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const SEG_CRC32C_TABLE: [u32; 256] = build_castagnoli_table();

struct StreamingCrc32c {
    state: u32,
}

impl StreamingCrc32c {
    const fn new() -> Self {
        Self { state: 0xFFFF_FFFF }
    }

    fn update(&mut self, data: &[u8]) {
        let mut crc = self.state;
        for &b in data {
            let idx = ((crc ^ u32::from(b)) & 0xFF) as usize;
            crc = (crc >> 8) ^ SEG_CRC32C_TABLE[idx];
        }
        self.state = crc;
    }

    const fn finalize(self) -> u32 {
        self.state ^ 0xFFFF_FFFF
    }
}

struct CrcTeeReader<R: Read> {
    inner: R,
    hasher: StreamingCrc32c,
    bytes_read: u64,
}

impl<R: Read> CrcTeeReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            hasher: StreamingCrc32c::new(),
            bytes_read: 0,
        }
    }

    fn finalize(self) -> (u32, u64) {
        (self.hasher.finalize(), self.bytes_read)
    }
}

impl<R: Read> Read for CrcTeeReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
            self.bytes_read = self.bytes_read.saturating_add(n as u64);
        }
        Ok(n)
    }
}

// =========================================================================
// SplitMix64 Per-Set ID Derivation
// =========================================================================

fn splitmix64_mix(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

fn derive_set_id(schema_crc32c: u32, dir_ino: u64) -> u64 {
    let now_nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(1);
    let pid = u64::from(std::process::id());
    let ctr = SET_ID_COUNTER.fetch_add(1, Ordering::Relaxed);

    let mut state = splitmix64_mix(u64::from(schema_crc32c));
    state = splitmix64_mix(state ^ now_nanos);
    state = splitmix64_mix(state ^ pid.rotate_left(17));
    state = splitmix64_mix(state ^ ctr.rotate_left(31));
    state = splitmix64_mix(state ^ dir_ino);
    if state == 0 {
        1
    } else {
        state
    }
}

// =========================================================================
// Panic-Free ASCII 39-Byte Segment Filename Codec
// =========================================================================

/// Formats a canonical 39-byte ASCII segment filename:
/// `seg-<seq:06>-lsn-<base_lsn:020>.wal`.
pub fn format_segment_filename(seq: u64, base_lsn: u64) -> Result<String, WalError> {
    if seq == 0 || seq > MAX_SEGMENT_SEQ {
        return Err(WalError::new(
            ErrorCode::ESegInvalidName,
            format!("segment sequence {seq} out of valid range 1..={MAX_SEGMENT_SEQ}"),
        ));
    }
    if base_lsn == 0 {
        return Err(WalError::new(
            ErrorCode::ESegInvalidName,
            "segment base_lsn must be >= 1",
        ));
    }
    Ok(format!("seg-{seq:06}-lsn-{base_lsn:020}.wal"))
}

/// Strictly parses a canonical 39-byte ASCII segment filename without any
/// byte-index `&str` slicing (panic-free on arbitrary multibyte UTF-8).
///
/// Rejects leading `+`/`-`, whitespace, non-ASCII characters, wrong width,
/// `seq == 0`, `base_lsn == 0`, or `u64` overflow with `E_SEG_INVALID_NAME`.
pub fn parse_segment_filename(name: &str) -> Result<(u64, u64), WalError> {
    if !name.is_ascii() || name.len() != 39 {
        return Err(WalError::new(
            ErrorCode::ESegInvalidName,
            format!("invalid segment filename '{name}': expected 39-byte ASCII canonical name"),
        ));
    }
    let Some(middle) = name
        .strip_prefix("seg-")
        .and_then(|s| s.strip_suffix(".wal"))
    else {
        return Err(WalError::new(
            ErrorCode::ESegInvalidName,
            format!("invalid segment filename '{name}': expected 'seg-<seq>-lsn-<lsn>.wal'"),
        ));
    };
    let Some((seq_str, lsn_str)) = middle.split_once("-lsn-") else {
        return Err(WalError::new(
            ErrorCode::ESegInvalidName,
            format!("invalid segment filename '{name}': missing '-lsn-' delimiter"),
        ));
    };
    if seq_str.len() != 6
        || lsn_str.len() != 20
        || !seq_str.bytes().all(|b| b.is_ascii_digit())
        || !lsn_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(WalError::new(
            ErrorCode::ESegInvalidName,
            format!(
                "invalid segment filename '{name}': seq and lsn must be fixed-width ASCII digits"
            ),
        ));
    }
    let seq = seq_str.parse::<u64>().map_err(|_| {
        WalError::new(
            ErrorCode::ESegInvalidName,
            format!("invalid segment filename '{name}': sequence parse error"),
        )
    })?;
    let base_lsn = lsn_str.parse::<u64>().map_err(|_| {
        WalError::new(
            ErrorCode::ESegInvalidName,
            format!("invalid segment filename '{name}': base_lsn overflows u64"),
        )
    })?;
    if seq == 0 || seq > MAX_SEGMENT_SEQ || base_lsn == 0 {
        return Err(WalError::new(
            ErrorCode::ESegInvalidName,
            format!("invalid segment filename '{name}': seq and base_lsn must be >= 1"),
        ));
    }
    Ok((seq, base_lsn))
}

fn is_walset_temp_filename(name: &str) -> bool {
    name.starts_with(".seg-tmp.")
        || name.starts_with(".compact-tmp.")
        || name.starts_with(".manifest-tmp.")
}

// =========================================================================
// TOCTOU-Safe File & Directory Helpers
// =========================================================================

struct VerifiedFile {
    file: File,
    dev: u64,
    ino: u64,
    len: u64,
}

fn verify_real_directory(dir: &Path) -> Result<u64, WalError> {
    let meta = fs::symlink_metadata(dir).map_err(|e| {
        WalError::new(
            ErrorCode::EIoRead,
            format!("cannot inspect WAL set directory '{}': {e}", dir.display()),
        )
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(WalError::new(
            ErrorCode::EIoUnsafeInputPath,
            format!(
                "WAL set directory '{}' must be a real directory, not a symlink or file",
                dir.display()
            ),
        ));
    }
    #[cfg(unix)]
    {
        Ok(meta.ino())
    }
    #[cfg(not(unix))]
    {
        Ok(1)
    }
}

/// Opens a regular file while refusing symlinks, non-regular entries, and
/// Unix `(dev, ino)` path swaps between `symlink_metadata` and `File::open`.
fn open_verified_regular_file(path: &Path) -> Result<VerifiedFile, WalError> {
    let sm = fs::symlink_metadata(path).map_err(|e| {
        WalError::new(
            ErrorCode::EIoRead,
            format!("cannot stat file '{}': {e}", path.display()),
        )
    })?;
    if sm.file_type().is_symlink() || !sm.file_type().is_file() {
        return Err(WalError::new(
            ErrorCode::EIoUnsafeInputPath,
            format!("refusing symlink or non-regular file '{}'", path.display()),
        ));
    }
    let file = File::open(path).map_err(|e| {
        WalError::new(
            ErrorCode::EIoRead,
            format!("cannot open file '{}': {e}", path.display()),
        )
    })?;
    let fm = file.metadata().map_err(|e| {
        WalError::new(
            ErrorCode::EIoRead,
            format!("cannot fstat file '{}': {e}", path.display()),
        )
    })?;
    if !fm.file_type().is_file() {
        return Err(WalError::new(
            ErrorCode::EIoUnsafeInputPath,
            format!("opened handle '{}' is not a regular file", path.display()),
        ));
    }
    #[cfg(unix)]
    {
        if sm.dev() != fm.dev() || sm.ino() != fm.ino() {
            return Err(WalError::new(
                ErrorCode::EIoUnsafeInputPath,
                format!(
                    "path '{}' changed identity (dev, ino) between stat and open",
                    path.display()
                ),
            ));
        }
        Ok(VerifiedFile {
            file,
            dev: fm.dev(),
            ino: fm.ino(),
            len: fm.len(),
        })
    }
    #[cfg(not(unix))]
    {
        Ok(VerifiedFile {
            file,
            dev: 0,
            ino: 0,
            len: fm.len(),
        })
    }
}

fn open_manifested_segment_file(
    path: &Path,
    seq: u64,
    filename: &str,
) -> Result<VerifiedFile, WalError> {
    match fs::symlink_metadata(path) {
        Ok(_) => open_verified_regular_file(path),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Err(WalError::new(
            ErrorCode::ESegManifestMismatch,
            format!("manifested segment '{filename}' (seq={seq}) is missing on disk"),
        )),
        Err(e) => Err(WalError::new(
            ErrorCode::EIoRead,
            format!("cannot stat manifested segment '{filename}' (seq={seq}): {e}"),
        )),
    }
}

fn fsync_dir(dir: &Path) -> Result<(), WalError> {
    #[cfg(unix)]
    {
        let f = File::open(dir).map_err(|e| {
            WalError::new(
                ErrorCode::EIoWrite,
                format!("cannot open directory '{}' for fsync: {e}", dir.display()),
            )
        })?;
        f.sync_all().map_err(|e| {
            WalError::new(
                ErrorCode::EIoWrite,
                format!("directory fsync failed for '{}': {e}", dir.display()),
            )
        })?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

fn create_unique_temp_file(dir: &Path, prefix: &str) -> Result<(PathBuf, File), WalError> {
    let pid = std::process::id();
    for _ in 0..16 {
        let ctr = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = dir.join(format!("{prefix}.{pid}.{ctr}"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
        {
            Ok(file) => return Ok((tmp_path, file)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(WalError::new(
                    ErrorCode::EIoWrite,
                    format!("cannot create temp file '{}': {e}", tmp_path.display()),
                ));
            }
        }
    }
    Err(WalError::new(
        ErrorCode::EIoWrite,
        format!("exhausted temp file attempts in '{}'", dir.display()),
    ))
}

/// Atomically writes `bytes` to `target_path` via `<prefix>.<pid>.<counter>` ->
/// `flush` + `sync_all` -> `rename` -> `fsync_dir(dir)`.
fn write_atomic_in_dir(
    dir: &Path,
    temp_prefix: &str,
    target_path: &Path,
    bytes: &[u8],
) -> Result<(), WalError> {
    let (tmp_path, mut file) = create_unique_temp_file(dir, temp_prefix)?;
    let write_res = (|| -> io::Result<()> {
        file.write_all(bytes)?;
        file.flush()?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(WalError::new(
            ErrorCode::EIoWrite,
            format!("failed writing temp file '{}': {e}", tmp_path.display()),
        ));
    }

    if let Err(e) = fs::rename(&tmp_path, target_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(WalError::new(
            ErrorCode::EIoWrite,
            format!(
                "failed atomic rename '{}' -> '{}': {e}",
                tmp_path.display(),
                target_path.display()
            ),
        ));
    }

    fsync_dir(dir)
}

fn ensure_quarantine_dir(dir: &Path) -> Result<PathBuf, WalError> {
    let qdir = dir.join(QUARANTINE_DIRNAME);
    match fs::symlink_metadata(&qdir) {
        Ok(m) => {
            if m.file_type().is_symlink() || !m.file_type().is_dir() {
                return Err(WalError::new(
                    ErrorCode::EIoUnsafeInputPath,
                    format!(
                        "quarantine path '{}' exists and is not a real directory",
                        qdir.display()
                    ),
                ));
            }
            Ok(qdir)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::create_dir(&qdir).map_err(|err| {
                WalError::new(
                    ErrorCode::EIoWrite,
                    format!(
                        "failed creating quarantine directory '{}': {err}",
                        qdir.display()
                    ),
                )
            })?;
            fsync_dir(dir)?;
            Ok(qdir)
        }
        Err(e) => Err(WalError::new(
            ErrorCode::EIoRead,
            format!(
                "cannot inspect quarantine directory '{}': {e}",
                qdir.display()
            ),
        )),
    }
}

fn pick_quarantine_dest(qdir: &Path, base_name: &str) -> Result<(String, PathBuf), WalError> {
    let candidate = qdir.join(base_name);
    if fs::symlink_metadata(&candidate).is_err() {
        return Ok((base_name.to_string(), candidate));
    }
    for n in 1u64..=10_000 {
        let name = format!("{base_name}.{n}");
        let p = qdir.join(&name);
        if fs::symlink_metadata(&p).is_err() {
            return Ok((name, p));
        }
    }
    Err(WalError::new(
        ErrorCode::EIoWrite,
        format!("cannot allocate collision-free quarantine filename for '{base_name}'"),
    ))
}

/// Preserves an active segment file's full pre-truncation bytes inside
/// `<dir>/quarantine/` via hard link (with atomic copy fallback) before the
/// active segment is replaced with its committed prefix.
fn preserve_file_in_quarantine(
    dir: &Path,
    src_path: &Path,
    suggested_name: &str,
) -> Result<String, WalError> {
    let qdir = ensure_quarantine_dir(dir)?;
    let (dest_name, dest_path) = pick_quarantine_dest(&qdir, suggested_name)?;

    if fs::hard_link(src_path, &dest_path).is_err() {
        // Fallback when hard links are unavailable on the target filesystem:
        // copy bytes atomically into quarantine/.
        let mut src = open_verified_regular_file(src_path)?;
        let (tmp_path, mut dst) = create_unique_temp_file(&qdir, ".quarantine-tmp")?;
        let copy_res = (|| -> io::Result<()> {
            let mut buf = [0u8; 65_536];
            loop {
                let n = src.file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                dst.write_all(&buf[..n])?;
            }
            dst.flush()?;
            dst.sync_all()?;
            Ok(())
        })();
        drop(dst);
        if let Err(e) = copy_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(WalError::new(
                ErrorCode::EIoWrite,
                format!(
                    "failed preserving '{}' into quarantine: {e}",
                    src_path.display()
                ),
            ));
        }
        if let Err(e) = fs::rename(&tmp_path, &dest_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(WalError::new(
                ErrorCode::EIoWrite,
                format!(
                    "failed finalizing quarantine file '{}': {e}",
                    dest_path.display()
                ),
            ));
        }
    }

    fsync_dir(&qdir)?;
    Ok(format!("{QUARANTINE_DIRNAME}/{dest_name}"))
}

fn move_orphan_to_quarantine(dir: &Path, filename: &str) -> Result<String, WalError> {
    let qdir = ensure_quarantine_dir(dir)?;
    let (dest_name, dest_path) = pick_quarantine_dest(&qdir, filename)?;
    let src_path = dir.join(filename);
    fs::rename(&src_path, &dest_path).map_err(|e| {
        WalError::new(
            ErrorCode::EIoWrite,
            format!("failed moving unreferenced file '{filename}' into quarantine: {e}"),
        )
    })?;
    fsync_dir(&qdir)?;
    Ok(format!("{QUARANTINE_DIRNAME}/{dest_name}"))
}

// =========================================================================
// Portable Single-Writer Lock (`.walset.lock`) with Host & PID Liveness Guard
// =========================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
struct LockMetadata {
    pid: u32,
    host: String,
    pid_ns: Option<String>,
    boot_id: Option<String>,
    token: Option<String>,
    created_utc_secs: u64,
}

fn sanitize_hostname(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 255
        || trimmed.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r')
    {
        return None;
    }
    Some(trimmed.to_string())
}

fn sanitize_lock_field(raw: &str, max_len: usize) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > max_len
        || trimmed.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r')
    {
        return None;
    }
    Some(trimmed.to_string())
}

/// Returns the local machine's hostname if reliably determinable without
/// spawning external processes or using `unsafe`.
pub fn local_lock_hostname() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(s) = fs::read_to_string("/proc/sys/kernel/hostname") {
            if let Some(clean) = sanitize_hostname(&s) {
                return Some(clean);
            }
        }
    }
    if let Ok(s) = fs::read_to_string("/etc/hostname") {
        if let Some(clean) = sanitize_hostname(&s) {
            return Some(clean);
        }
    }
    for var in ["HOSTNAME", "COMPUTERNAME"] {
        if let Ok(s) = std::env::var(var) {
            if let Some(clean) = sanitize_hostname(&s) {
                return Some(clean);
            }
        }
    }
    None
}

fn local_pid_namespace(proc_root: &Path) -> Option<String> {
    let link = fs::read_link(proc_root.join("self/ns/pid")).ok()?;
    sanitize_lock_field(link.to_str()?, 128)
}

fn local_boot_id(proc_root: &Path) -> Option<String> {
    let raw = fs::read_to_string(proc_root.join("sys/kernel/random/boot_id")).ok()?;
    sanitize_lock_field(&raw, 128)
}

/// Returns the local Linux PID namespace identifier (`/proc/self/ns/pid`) when readable.
pub fn local_lock_pid_namespace() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        local_pid_namespace(Path::new("/proc"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Returns the local Linux kernel boot ID (`/proc/sys/kernel/random/boot_id`) when readable.
pub fn local_lock_boot_id() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        local_boot_id(Path::new("/proc"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn generate_lock_token(dir_ino: u64, file_ino: u64) -> String {
    let now_nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(1);
    let pid = u64::from(std::process::id());
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut s = splitmix64_mix(now_nanos ^ pid.rotate_left(19));
    s = splitmix64_mix(s ^ seq.rotate_left(7) ^ dir_ino);
    s = splitmix64_mix(s ^ file_ino.rotate_left(29));
    format!("{s:016x}")
}

fn parse_lock_metadata(text: &str) -> Result<LockMetadata, String> {
    let mut pid: Option<u32> = None;
    let mut host: Option<String> = None;
    let mut pid_ns: Option<String> = None;
    let mut boot_id: Option<String> = None;
    let mut token: Option<String> = None;
    let mut created_utc_secs: Option<u64> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err(format!("malformed lock metadata line '{line}'"));
        };
        match k {
            "pid" => {
                if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(format!("invalid pid value '{v}'"));
                }
                let parsed = v
                    .parse::<u32>()
                    .map_err(|_| format!("pid out of u32 range: '{v}'"))?;
                if parsed == 0 {
                    return Err("pid must be > 0".to_string());
                }
                pid = Some(parsed);
            }
            "host" => {
                let clean =
                    sanitize_hostname(v).ok_or_else(|| format!("invalid host value '{v}'"))?;
                host = Some(clean);
            }
            "pid_ns" => {
                let clean = sanitize_lock_field(v, 128)
                    .ok_or_else(|| format!("invalid pid_ns value '{v}'"))?;
                pid_ns = Some(clean);
            }
            "boot_id" => {
                let clean = sanitize_lock_field(v, 128)
                    .ok_or_else(|| format!("invalid boot_id value '{v}'"))?;
                boot_id = Some(clean);
            }
            "token" => {
                if v.is_empty() || v.len() > 64 || !v.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(format!("invalid token value '{v}'"));
                }
                token = Some(v.to_string());
            }
            "created_utc_secs" => {
                if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(format!("invalid created_utc_secs value '{v}'"));
                }
                let parsed = v
                    .parse::<u64>()
                    .map_err(|_| format!("created_utc_secs out of u64 range: '{v}'"))?;
                created_utc_secs = Some(parsed);
            }
            _ => {
                return Err(format!("unknown lock metadata key '{k}'"));
            }
        }
    }

    let pid = pid.ok_or_else(|| "missing 'pid' field in lock metadata".to_string())?;
    let host = host.ok_or_else(|| "missing 'host' field in lock metadata".to_string())?;
    let created_utc_secs = created_utc_secs.unwrap_or(0);
    Ok(LockMetadata {
        pid,
        host,
        pid_ns,
        boot_id,
        token,
        created_utc_secs,
    })
}

fn read_lock_text_from_file(
    lock_path: &Path,
    file: &mut File,
    known_len: u64,
) -> Result<String, WalError> {
    if known_len > MAX_LOCK_FILE_BYTES {
        return Err(WalError::new(
            ErrorCode::ESegLocked,
            format!(
                "lock file '{}' exceeds maximum metadata size ({known_len} B)",
                lock_path.display()
            ),
        ));
    }
    file.seek(SeekFrom::Start(0)).map_err(|e| {
        WalError::new(
            ErrorCode::ESegLocked,
            format!("cannot seek lock file '{}': {e}", lock_path.display()),
        )
    })?;
    let mut bytes = Vec::new();
    let mut limited = file.take(MAX_LOCK_FILE_BYTES + 1);
    limited.read_to_end(&mut bytes).map_err(|e| {
        WalError::new(
            ErrorCode::ESegLocked,
            format!("cannot read lock file '{}': {e}", lock_path.display()),
        )
    })?;
    if bytes.len() as u64 > MAX_LOCK_FILE_BYTES {
        return Err(WalError::new(
            ErrorCode::ESegLocked,
            format!(
                "lock file '{}' exceeded size cap while reading",
                lock_path.display()
            ),
        ));
    }
    String::from_utf8(bytes).map_err(|_| {
        WalError::new(
            ErrorCode::ESegLocked,
            format!("lock file '{}' is not valid UTF-8", lock_path.display()),
        )
    })
}

fn read_lock_file_text(lock_path: &Path) -> Result<String, WalError> {
    let mut vf = open_verified_regular_file(lock_path)?;
    read_lock_text_from_file(lock_path, &mut vf.file, vf.len)
}

/// Verifies whether an already-opened `.walset.lock` file handle can be proven
/// stale on a platform with procfs PID-liveness inspection. Always fails closed
/// when procfs is unavailable, lock metadata cannot be parsed or exceeds size
/// bounds, hostname differs, PID namespace is missing or differs, recorded
/// `boot_id` differs, or the recorded PID is still alive.
fn verify_lock_handle_provably_stale(
    lock_path: &Path,
    file: &mut File,
    len: u64,
    proc_root: Option<&Path>,
    local_host: Option<&str>,
    local_ns: Option<&str>,
    local_boot: Option<&str>,
) -> Result<LockMetadata, WalError> {
    let Some(proc_dir) = proc_root else {
        return Err(WalError::new(
            ErrorCode::ESegLocked,
            format!(
                "refusing --break-stale-lock on '{}': PID liveness verification is unavailable on this platform; verify no writer is active and remove manually: rm {}",
                lock_path.display(),
                lock_path.display()
            ),
        ));
    };

    if !proc_dir.join("self").is_dir() {
        return Err(WalError::new(
            ErrorCode::ESegLocked,
            format!(
                "refusing --break-stale-lock on '{}': procfs '{}' is unavailable to verify PID liveness; remove manually only after confirming no writer is active: rm {}",
                lock_path.display(),
                proc_dir.display(),
                lock_path.display()
            ),
        ));
    }

    let Some(cur_host) = local_host.and_then(sanitize_hostname) else {
        return Err(WalError::new(
            ErrorCode::ESegLocked,
            format!(
                "refusing --break-stale-lock on '{}': cannot determine local hostname to compare against lock owner; remove manually only after confirming no writer is active: rm {}",
                lock_path.display(),
                lock_path.display()
            ),
        ));
    };

    let Some(cur_ns) = local_ns.and_then(|s| sanitize_lock_field(s, 128)) else {
        return Err(WalError::new(
            ErrorCode::ESegLocked,
            format!(
                "refusing --break-stale-lock on '{}': cannot determine local PID namespace to verify lock owner; remove manually only after confirming no writer is active: rm {}",
                lock_path.display(),
                lock_path.display()
            ),
        ));
    };

    let text = read_lock_text_from_file(lock_path, file, len)?;
    let meta = parse_lock_metadata(&text).map_err(|reason| {
        WalError::new(
            ErrorCode::ESegLocked,
            format!(
                "refusing --break-stale-lock on '{}': unparseable lock metadata ({reason}); remove manually only after confirming no writer is active: rm {}",
                lock_path.display(),
                lock_path.display()
            ),
        )
    })?;

    if meta.host != cur_host {
        return Err(WalError::new(
            ErrorCode::ESegLocked,
            format!(
                "refusing --break-stale-lock on '{}': lock was created on host '{}' (pid={}), which differs from local host '{}'; remove manually only after confirming that host's writer has exited: rm {}",
                lock_path.display(),
                meta.host,
                meta.pid,
                cur_host,
                lock_path.display()
            ),
        ));
    }

    match meta.pid_ns.as_deref() {
        Some(lock_ns) if lock_ns == cur_ns => {}
        Some(lock_ns) => {
            return Err(WalError::new(
                ErrorCode::ESegLocked,
                format!(
                    "refusing --break-stale-lock on '{}': lock PID namespace '{}' differs from local '{}' (pid={}); remove manually only after confirming no writer is active: rm {}",
                    lock_path.display(),
                    lock_ns,
                    cur_ns,
                    meta.pid,
                    lock_path.display()
                ),
            ));
        }
        None => {
            return Err(WalError::new(
                ErrorCode::ESegLocked,
                format!(
                    "refusing --break-stale-lock on '{}': lock metadata lacks 'pid_ns' (pid={}, host='{}'); cannot prove PID namespace matches local '{}'; remove manually only after confirming no writer is active: rm {}",
                    lock_path.display(),
                    meta.pid,
                    meta.host,
                    cur_ns,
                    lock_path.display()
                ),
            ));
        }
    }

    if let Some(ref lock_boot) = meta.boot_id {
        match local_boot.and_then(|s| sanitize_lock_field(s, 128)) {
            Some(ref cur_boot) if cur_boot == lock_boot => {}
            Some(ref cur_boot) => {
                return Err(WalError::new(
                    ErrorCode::ESegLocked,
                    format!(
                        "refusing --break-stale-lock on '{}': lock boot_id '{}' differs from local '{}' (pid={}, host='{}'); remove manually only after confirming no writer is active: rm {}",
                        lock_path.display(),
                        lock_boot,
                        cur_boot,
                        meta.pid,
                        meta.host,
                        lock_path.display()
                    ),
                ));
            }
            None => {
                return Err(WalError::new(
                    ErrorCode::ESegLocked,
                    format!(
                        "refusing --break-stale-lock on '{}': cannot read local boot_id to verify lock '{}' (pid={}); remove manually: rm {}",
                        lock_path.display(),
                        lock_boot,
                        meta.pid,
                        lock_path.display()
                    ),
                ));
            }
        }
    }

    let pid_entry = proc_dir.join(meta.pid.to_string());
    match fs::symlink_metadata(&pid_entry) {
        Ok(_) => Err(WalError::new(
            ErrorCode::ESegLocked,
            format!(
                "refusing --break-stale-lock on '{}': holder pid={} on host '{}' is still live",
                lock_path.display(),
                meta.pid,
                meta.host
            ),
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if !proc_dir.join("self").is_dir() {
                return Err(WalError::new(
                    ErrorCode::ESegLocked,
                    format!(
                        "refusing --break-stale-lock on '{}': procfs became unavailable during PID check",
                        lock_path.display()
                    ),
                ));
            }
            Ok(meta)
        }
        Err(e) => Err(WalError::new(
            ErrorCode::ESegLocked,
            format!(
                "refusing --break-stale-lock on '{}': cannot confirm pid={} liveness ({e}); remove manually: rm {}",
                lock_path.display(),
                meta.pid,
                lock_path.display()
            ),
        )),
    }
}

#[cfg(test)]
fn verify_lock_provably_stale(
    lock_path: &Path,
    proc_root: Option<&Path>,
    local_host: Option<&str>,
    local_ns: Option<&str>,
    local_boot: Option<&str>,
) -> Result<LockMetadata, WalError> {
    let mut vf = open_verified_regular_file(lock_path)?;
    verify_lock_handle_provably_stale(
        lock_path,
        &mut vf.file,
        vf.len,
        proc_root,
        local_host,
        local_ns,
        local_boot,
    )
}

fn format_lock_payload(token: &str) -> String {
    let pid = std::process::id();
    let host = local_lock_hostname().unwrap_or_else(|| "unknown".to_string());
    let created_utc_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let pid_ns = local_lock_pid_namespace();
    let boot_id = local_lock_boot_id();

    let mut payload = format!("pid={pid}\nhost={host}\n");
    if let Some(ns) = pid_ns {
        payload.push_str(&format!("pid_ns={ns}\n"));
    }
    if let Some(bid) = boot_id {
        payload.push_str(&format!("boot_id={bid}\n"));
    }
    payload.push_str(&format!("token={token}\n"));
    payload.push_str(&format!("created_utc_secs={created_utc_secs}\n"));
    payload
}

struct PreparedLockFile {
    tmp_path: PathBuf,
    file: File,
    dev: u64,
    ino: u64,
    token: String,
}

fn create_prepared_lock_file(dir: &Path, prefix: &str) -> Result<PreparedLockFile, WalError> {
    let dir_ino = verify_real_directory(dir)?;
    let pid = std::process::id();
    let mut opened: Option<(PathBuf, File)> = None;
    for _ in 0..16 {
        let ctr = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = dir.join(format!("{prefix}.{pid}.{ctr}"));
        match OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&tmp_path)
        {
            Ok(file) => {
                opened = Some((tmp_path, file));
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(WalError::new(
                    ErrorCode::EIoWrite,
                    format!(
                        "cannot create temporary lock file '{}': {e}",
                        tmp_path.display()
                    ),
                ));
            }
        }
    }
    let Some((tmp_path, mut file)) = opened else {
        return Err(WalError::new(
            ErrorCode::EIoWrite,
            format!(
                "exhausted temporary lock file attempts in '{}'",
                dir.display()
            ),
        ));
    };

    let meta = match file.metadata() {
        Ok(m) => m,
        Err(e) => {
            drop(file);
            let _ = fs::remove_file(&tmp_path);
            return Err(WalError::new(
                ErrorCode::EIoWrite,
                format!(
                    "cannot fstat temporary lock file '{}': {e}",
                    tmp_path.display()
                ),
            ));
        }
    };
    #[cfg(unix)]
    let (dev, ino) = (meta.dev(), meta.ino());
    #[cfg(not(unix))]
    let (dev, ino) = {
        let _ = meta;
        (0u64, 0u64)
    };

    let token = generate_lock_token(dir_ino, ino);
    let payload = format_lock_payload(&token);
    let write_res = (|| -> io::Result<()> {
        file.write_all(payload.as_bytes())?;
        file.flush()?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(WalError::new(
            ErrorCode::EIoWrite,
            format!("failed writing lock file '{}': {e}", tmp_path.display()),
        ));
    }

    Ok(PreparedLockFile {
        tmp_path,
        file,
        dev,
        ino,
        token,
    })
}

fn lock_path_matches_owner(
    path: &Path,
    expected_dev: u64,
    expected_ino: u64,
    expected_token: &str,
) -> bool {
    let Ok(sm) = fs::symlink_metadata(path) else {
        return false;
    };
    if sm.file_type().is_symlink() || !sm.file_type().is_file() {
        return false;
    }
    #[cfg(unix)]
    if sm.dev() != expected_dev || sm.ino() != expected_ino {
        return false;
    }
    let Ok(mut vf) = open_verified_regular_file(path) else {
        return false;
    };
    #[cfg(unix)]
    if vf.dev != expected_dev || vf.ino != expected_ino {
        return false;
    }
    #[cfg(not(unix))]
    {
        let _ = (expected_dev, expected_ino);
    }
    let Ok(text) = read_lock_text_from_file(path, &mut vf.file, vf.len) else {
        return false;
    };
    parse_lock_metadata(&text)
        .ok()
        .and_then(|m| m.token)
        .as_deref()
        == Some(expected_token)
}

struct BreakClaimGuard {
    dir: PathBuf,
    path: PathBuf,
    dev: u64,
    ino: u64,
    token: String,
    _held_file: File,
}

impl BreakClaimGuard {
    fn acquire(dir: &Path, stale_dev: u64, stale_ino: u64) -> Result<Self, WalError> {
        let claim_path = dir.join(format!(".walset.break.{stale_dev}.{stale_ino}"));
        let prepared = create_prepared_lock_file(dir, ".walset.break-tmp")?;
        match fs::hard_link(&prepared.tmp_path, &claim_path) {
            Ok(()) => {
                let _ = fs::remove_file(&prepared.tmp_path);
                if let Err(e) = fsync_dir(dir) {
                    if lock_path_matches_owner(
                        &claim_path,
                        prepared.dev,
                        prepared.ino,
                        &prepared.token,
                    ) {
                        let _ = fs::remove_file(&claim_path);
                    }
                    return Err(e);
                }
                Ok(Self {
                    dir: dir.to_path_buf(),
                    path: claim_path,
                    dev: prepared.dev,
                    ino: prepared.ino,
                    token: prepared.token,
                    _held_file: prepared.file,
                })
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                drop(prepared.file);
                let _ = fs::remove_file(&prepared.tmp_path);
                Err(WalError::new(
                    ErrorCode::ESegLocked,
                    format!(
                        "stale-lock break claim '{}' already exists (another breaker is active or crashed mid-break); verify no writer is running and inspect '{}'",
                        claim_path.display(),
                        dir.join(LOCK_FILENAME).display()
                    ),
                ))
            }
            Err(e) => {
                drop(prepared.file);
                let _ = fs::remove_file(&prepared.tmp_path);
                Err(WalError::new(
                    ErrorCode::EIoWrite,
                    format!(
                        "failed creating stale-lock break claim '{}': {e}",
                        claim_path.display()
                    ),
                ))
            }
        }
    }
}

impl Drop for BreakClaimGuard {
    fn drop(&mut self) {
        if lock_path_matches_owner(&self.path, self.dev, self.ino, &self.token) {
            let _ = fs::remove_file(&self.path);
            let _ = fsync_dir(&self.dir);
        }
    }
}

struct WalSetLock {
    dir: PathBuf,
    path: PathBuf,
    dev: u64,
    ino: u64,
    token: String,
    _held_file: File,
}

impl WalSetLock {
    fn acquire(dir: &Path, break_stale_lock: bool) -> Result<Self, WalError> {
        Self::acquire_with_hooks(dir, break_stale_lock, || {}, || {})
    }

    fn acquire_with_hooks<VerifyHook, ClaimHook>(
        dir: &Path,
        break_stale_lock: bool,
        after_verify: VerifyHook,
        after_claim: ClaimHook,
    ) -> Result<Self, WalError>
    where
        VerifyHook: FnOnce(),
        ClaimHook: FnOnce(),
    {
        let lock_path = dir.join(LOCK_FILENAME);
        match Self::try_create_new(dir, &lock_path) {
            Ok(lock) => return Ok(lock),
            Err(CreateLockErr::AlreadyExists) => {}
            Err(CreateLockErr::Other(err)) => return Err(err),
        }

        if !break_stale_lock {
            return Err(Self::format_locked_error(&lock_path));
        }

        let proc_root: Option<&Path> = if cfg!(target_os = "linux") {
            Some(Path::new("/proc"))
        } else {
            None
        };
        let local_host = local_lock_hostname();
        let local_ns = proc_root.and_then(local_pid_namespace);
        let local_boot = proc_root.and_then(local_boot_id);

        // Open `.walset.lock` ONCE and keep the file handle open until replacement
        // completes so the kernel cannot recycle `(stale_vf.dev, stale_vf.ino)` while
        // we verify and atomically replace it.
        let mut stale_vf = match open_verified_regular_file(&lock_path) {
            Ok(vf) => vf,
            Err(e) => {
                if fs::symlink_metadata(&lock_path)
                    .is_err_and(|err| err.kind() == io::ErrorKind::NotFound)
                {
                    return match Self::try_create_new(dir, &lock_path) {
                        Ok(lock) => Ok(lock),
                        Err(CreateLockErr::AlreadyExists) => {
                            Err(Self::format_locked_error(&lock_path))
                        }
                        Err(CreateLockErr::Other(err)) => Err(err),
                    };
                }
                return Err(e);
            }
        };

        let _stale_meta = verify_lock_handle_provably_stale(
            &lock_path,
            &mut stale_vf.file,
            stale_vf.len,
            proc_root,
            local_host.as_deref(),
            local_ns.as_deref(),
            local_boot.as_deref(),
        )?;

        after_verify();

        // Serialize all breakers targeting this exact stale inode via an atomic
        // `create_new` claim file `.walset.break.<dev>.<ino>`.
        let claim = BreakClaimGuard::acquire(dir, stale_vf.dev, stale_vf.ino)?;

        after_claim();

        // Re-check `.walset.lock` identity under the break claim while `stale_vf.file`
        // pins `stale_vf.ino`. If another process already replaced or removed it,
        // abort cleanly without ever modifying `.walset.lock`.
        let cur_sm = match fs::symlink_metadata(&lock_path) {
            Ok(sm) => sm,
            Err(_) => return Err(Self::format_locked_error(&lock_path)),
        };
        if cur_sm.file_type().is_symlink() || !cur_sm.file_type().is_file() {
            return Err(WalError::new(
                ErrorCode::EIoUnsafeInputPath,
                format!(
                    "lock path '{}' became a symlink or non-regular file during stale break",
                    lock_path.display()
                ),
            ));
        }
        #[cfg(unix)]
        if cur_sm.dev() != stale_vf.dev || cur_sm.ino() != stale_vf.ino {
            return Err(Self::format_locked_error(&lock_path));
        }

        // Prepare our new lock file and atomically replace `.walset.lock` via rename
        // (zero window where `.walset.lock` is absent).
        let prepared = create_prepared_lock_file(dir, ".walset.lock.tmp")?;
        if let Err(e) = fs::rename(&prepared.tmp_path, &lock_path) {
            drop(prepared.file);
            let _ = fs::remove_file(&prepared.tmp_path);
            return Err(WalError::new(
                ErrorCode::EIoWrite,
                format!(
                    "failed atomically replacing stale lock '{}': {e}",
                    lock_path.display()
                ),
            ));
        }
        if let Err(e) = fsync_dir(dir) {
            let lock_cleanup = Self {
                dir: dir.to_path_buf(),
                path: lock_path,
                dev: prepared.dev,
                ino: prepared.ino,
                token: prepared.token,
                _held_file: prepared.file,
            };
            drop(lock_cleanup);
            return Err(e);
        }

        drop(claim);
        drop(stale_vf);

        Ok(Self {
            dir: dir.to_path_buf(),
            path: lock_path,
            dev: prepared.dev,
            ino: prepared.ino,
            token: prepared.token,
            _held_file: prepared.file,
        })
    }

    fn try_create_new(dir: &Path, lock_path: &Path) -> Result<Self, CreateLockErr> {
        let prepared = match create_prepared_lock_file(dir, ".walset.lock.tmp") {
            Ok(p) => p,
            Err(e) => return Err(CreateLockErr::Other(e)),
        };

        match fs::hard_link(&prepared.tmp_path, lock_path) {
            Ok(()) => {
                let _ = fs::remove_file(&prepared.tmp_path);
                let lock = Self {
                    dir: dir.to_path_buf(),
                    path: lock_path.to_path_buf(),
                    dev: prepared.dev,
                    ino: prepared.ino,
                    token: prepared.token,
                    _held_file: prepared.file,
                };
                if let Err(e) = fsync_dir(dir) {
                    drop(lock);
                    return Err(CreateLockErr::Other(e));
                }
                Ok(lock)
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                drop(prepared.file);
                let _ = fs::remove_file(&prepared.tmp_path);
                Err(CreateLockErr::AlreadyExists)
            }
            Err(e)
                if e.kind() == io::ErrorKind::Unsupported
                    || e.kind() == io::ErrorKind::PermissionDenied =>
            {
                drop(prepared.file);
                let _ = fs::remove_file(&prepared.tmp_path);
                Self::try_create_new_direct(dir, lock_path)
            }
            Err(e) => {
                drop(prepared.file);
                let _ = fs::remove_file(&prepared.tmp_path);
                Err(CreateLockErr::Other(WalError::new(
                    ErrorCode::EIoWrite,
                    format!("cannot publish lock file '{}': {e}", lock_path.display()),
                )))
            }
        }
    }

    fn try_create_new_direct(dir: &Path, lock_path: &Path) -> Result<Self, CreateLockErr> {
        let dir_ino = match verify_real_directory(dir) {
            Ok(i) => i,
            Err(e) => return Err(CreateLockErr::Other(e)),
        };
        let mut file = match OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(lock_path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                return Err(CreateLockErr::AlreadyExists);
            }
            Err(e) => {
                return Err(CreateLockErr::Other(WalError::new(
                    ErrorCode::EIoWrite,
                    format!("cannot create lock file '{}': {e}", lock_path.display()),
                )));
            }
        };

        let meta = match file.metadata() {
            Ok(m) => m,
            Err(e) => {
                drop(file);
                let _ = fs::remove_file(lock_path);
                return Err(CreateLockErr::Other(WalError::new(
                    ErrorCode::EIoWrite,
                    format!("cannot fstat lock file '{}': {e}", lock_path.display()),
                )));
            }
        };
        #[cfg(unix)]
        let (dev, ino) = (meta.dev(), meta.ino());
        #[cfg(not(unix))]
        let (dev, ino) = {
            let _ = meta;
            (0u64, 0u64)
        };

        let token = generate_lock_token(dir_ino, ino);
        let payload = format_lock_payload(&token);

        let res = (|| -> io::Result<()> {
            file.write_all(payload.as_bytes())?;
            file.flush()?;
            file.sync_all()?;
            Ok(())
        })();

        if let Err(e) = res {
            drop(file);
            let _ = fs::remove_file(lock_path);
            return Err(CreateLockErr::Other(WalError::new(
                ErrorCode::EIoWrite,
                format!("failed writing lock file '{}': {e}", lock_path.display()),
            )));
        }

        let lock = Self {
            dir: dir.to_path_buf(),
            path: lock_path.to_path_buf(),
            dev,
            ino,
            token,
            _held_file: file,
        };
        if let Err(e) = fsync_dir(dir) {
            drop(lock);
            return Err(CreateLockErr::Other(e));
        }

        Ok(lock)
    }

    fn format_locked_error(lock_path: &Path) -> WalError {
        let holder = read_lock_file_text(lock_path)
            .ok()
            .and_then(|t| parse_lock_metadata(&t).ok())
            .map(|m| {
                format!(
                    "pid={} host={} created_utc_secs={}",
                    m.pid, m.host, m.created_utc_secs
                )
            })
            .unwrap_or_else(|| "unreadable lock metadata".to_string());

        WalError::new(
            ErrorCode::ESegLocked,
            format!(
                "WAL set lock '{}' is already held ({holder}); if the writer crashed, verify the holder exited and run: rm {}",
                lock_path.display(),
                lock_path.display()
            ),
        )
    }
}

enum CreateLockErr {
    AlreadyExists,
    Other(WalError),
}

impl Drop for WalSetLock {
    fn drop(&mut self) {
        if lock_path_matches_owner(&self.path, self.dev, self.ino, &self.token) {
            let _ = fs::remove_file(&self.path);
            let _ = fsync_dir(&self.dir);
        }
    }
}

// =========================================================================
// Atomic WAL-Set Manifest (`MANIFEST.walset`)
// =========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SegmentState {
    Sealed,
    Active,
}

impl SegmentState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sealed => "sealed",
            Self::Active => "active",
        }
    }

    fn from_str(s: &str) -> Option<Self> {
        match s {
            "sealed" => Some(Self::Sealed),
            "active" => Some(Self::Active),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestSegmentEntry {
    pub seq: u64,
    pub base_lsn: u64,
    pub record_count: u64,
    pub file_bytes: u64,
    pub crc32c: u32,
    pub state: SegmentState,
    pub filename: String,
}

impl ManifestSegmentEntry {
    pub fn end_lsn(&self) -> Result<u64, WalError> {
        self.base_lsn.checked_add(self.record_count).ok_or_else(|| {
            WalError::new(
                ErrorCode::ESegLsnOverflow,
                format!(
                    "LSN overflow in segment '{}' (seq={}): base_lsn={} + record_count={}",
                    self.filename, self.seq, self.base_lsn, self.record_count
                ),
            )
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalSetManifest {
    pub schema_name: String,
    pub schema_version: u16,
    pub schema_crc32c: u32,
    pub block_size: usize,
    pub set_id: u64,
    pub epoch: u64,
    pub next_lsn: u64,
    pub next_seq: u64,
    pub segments: Vec<ManifestSegmentEntry>,
}

impl WalSetManifest {
    pub fn serialize(&self) -> String {
        use std::fmt::Write as _;

        let mut body = String::new();
        let _ = writeln!(body, "walset_manifest v1");
        let _ = writeln!(body, "schema_name {}", self.schema_name);
        let _ = writeln!(body, "schema_version {}", self.schema_version);
        let _ = writeln!(body, "schema_crc32c 0x{:08x}", self.schema_crc32c);
        let _ = writeln!(body, "block_size {}", self.block_size);
        let _ = writeln!(body, "set_id {}", self.set_id);
        let _ = writeln!(body, "epoch {}", self.epoch);
        let _ = writeln!(body, "next_lsn {}", self.next_lsn);
        let _ = writeln!(body, "next_seq {}", self.next_seq);
        for seg in &self.segments {
            let _ = writeln!(
                body,
                "segment {} {} {} {} 0x{:08x} {} {}",
                seg.seq,
                seg.base_lsn,
                seg.record_count,
                seg.file_bytes,
                seg.crc32c,
                seg.state.as_str(),
                seg.filename
            );
        }
        let mcrc = crc32c(body.as_bytes());
        let _ = writeln!(body, "manifest_crc32c 0x{mcrc:08x}");
        body
    }

    pub fn first_lsn(&self) -> Option<u64> {
        self.segments.first().map(|s| s.base_lsn)
    }

    pub fn prune_floor_lsn(&self) -> u64 {
        self.first_lsn().unwrap_or(self.next_lsn)
    }
}

fn parse_strict_u64(s: &str, field: &str) -> Result<u64, WalError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(WalError::new(
            ErrorCode::ESegManifestCorrupt,
            format!("manifest field '{field}' must be ASCII digits, got '{s}'"),
        ));
    }
    s.parse::<u64>().map_err(|_| {
        WalError::new(
            ErrorCode::ESegManifestCorrupt,
            format!("manifest field '{field}' overflows u64: '{s}'"),
        )
    })
}

fn parse_strict_u16(s: &str, field: &str) -> Result<u16, WalError> {
    let v = parse_strict_u64(s, field)?;
    u16::try_from(v).map_err(|_| {
        WalError::new(
            ErrorCode::ESegManifestCorrupt,
            format!("manifest field '{field}' overflows u16: '{s}'"),
        )
    })
}

fn parse_strict_usize(s: &str, field: &str) -> Result<usize, WalError> {
    let v = parse_strict_u64(s, field)?;
    usize::try_from(v).map_err(|_| {
        WalError::new(
            ErrorCode::ESegManifestCorrupt,
            format!("manifest field '{field}' overflows usize: '{s}'"),
        )
    })
}

fn parse_strict_hex_u32(s: &str, field: &str) -> Result<u32, WalError> {
    let Some(hex) = s.strip_prefix("0x") else {
        return Err(WalError::new(
            ErrorCode::ESegManifestCorrupt,
            format!("manifest field '{field}' must start with '0x', got '{s}'"),
        ));
    };
    if hex.len() != 8 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(WalError::new(
            ErrorCode::ESegManifestCorrupt,
            format!("manifest field '{field}' must be 8 hex digits, got '{s}'"),
        ));
    }
    u32::from_str_radix(hex, 16).map_err(|_| {
        WalError::new(
            ErrorCode::ESegManifestCorrupt,
            format!("manifest field '{field}' hex parse error: '{s}'"),
        )
    })
}

fn expect_kv<'a>(line: &'a str, key: &str) -> Result<&'a str, WalError> {
    let Some((k, v)) = line.split_once(' ') else {
        return Err(WalError::new(
            ErrorCode::ESegManifestCorrupt,
            format!("manifest missing value for '{key}'"),
        ));
    };
    if k != key || v.is_empty() || v.contains(' ') {
        return Err(WalError::new(
            ErrorCode::ESegManifestCorrupt,
            format!("manifest expected '{key} <value>', got '{line}'"),
        ));
    }
    Ok(v)
}

pub fn parse_and_validate_manifest(
    bytes: &[u8],
    schema: &Schema,
) -> Result<WalSetManifest, WalError> {
    if bytes.len() > MAX_MANIFEST_BYTES {
        return Err(WalError::new(
            ErrorCode::ESegManifestCorrupt,
            format!(
                "MANIFEST.walset size {} exceeds hard cap {MAX_MANIFEST_BYTES}",
                bytes.len()
            ),
        ));
    }
    if bytes.contains(&0u8) {
        return Err(WalError::new(
            ErrorCode::ESegManifestCorrupt,
            "MANIFEST.walset contains NUL byte",
        ));
    }
    let text = std::str::from_utf8(bytes).map_err(|e| {
        WalError::new(
            ErrorCode::ESegManifestCorrupt,
            format!("MANIFEST.walset is not valid UTF-8: {e}"),
        )
    })?;
    if !text.ends_with('\n') {
        return Err(WalError::new(
            ErrorCode::ESegManifestCorrupt,
            "MANIFEST.walset missing trailing newline",
        ));
    }
    let without_final_nl = &text[..text.len() - 1];
    let split_pos = without_final_nl.rfind('\n').ok_or_else(|| {
        WalError::new(
            ErrorCode::ESegManifestCorrupt,
            "MANIFEST.walset truncated before manifest_crc32c",
        )
    })?;
    let body_with_nl = &text[..=split_pos];
    let crc_line = &without_final_nl[split_pos + 1..];

    let stored_crc =
        parse_strict_hex_u32(expect_kv(crc_line, "manifest_crc32c")?, "manifest_crc32c")?;
    let verify_manifest_crc = {
        #[cfg(feature = "mutants")]
        {
            !crate::mutant::is_active(crate::mutant::Mutant::SkipManifestCrcCheck)
        }
        #[cfg(not(feature = "mutants"))]
        {
            true
        }
    };
    if verify_manifest_crc {
        let computed = crc32c(body_with_nl.as_bytes());
        if computed != stored_crc {
            return Err(WalError::new(
                ErrorCode::ESegManifestCorrupt,
                format!(
                    "MANIFEST.walset CRC-32C mismatch: stored 0x{stored_crc:08x} != computed 0x{computed:08x}"
                ),
            ));
        }
    }

    let lines: Vec<&str> = body_with_nl.lines().collect();
    if lines.len() < 9 {
        return Err(WalError::new(
            ErrorCode::ESegManifestCorrupt,
            format!("MANIFEST.walset header incomplete ({} lines)", lines.len()),
        ));
    }
    if lines[0] != "walset_manifest v1" {
        return Err(WalError::new(
            ErrorCode::ESegManifestCorrupt,
            format!("unsupported MANIFEST.walset header '{}'", lines[0]),
        ));
    }

    let schema_name = expect_kv(lines[1], "schema_name")?.to_string();
    let schema_version =
        parse_strict_u16(expect_kv(lines[2], "schema_version")?, "schema_version")?;
    let schema_crc32c =
        parse_strict_hex_u32(expect_kv(lines[3], "schema_crc32c")?, "schema_crc32c")?;
    let block_size = parse_strict_usize(expect_kv(lines[4], "block_size")?, "block_size")?;
    let set_id = parse_strict_u64(expect_kv(lines[5], "set_id")?, "set_id")?;
    let epoch = parse_strict_u64(expect_kv(lines[6], "epoch")?, "epoch")?;
    let next_lsn = parse_strict_u64(expect_kv(lines[7], "next_lsn")?, "next_lsn")?;
    let next_seq = parse_strict_u64(expect_kv(lines[8], "next_seq")?, "next_seq")?;

    if schema_name != schema.name
        || schema_version != schema.version
        || schema_crc32c != schema.schema_crc32c
        || block_size != schema.block_size
    {
        return Err(WalError::new(
            ErrorCode::ESegManifestCorrupt,
            format!(
                "MANIFEST.walset schema binding mismatch (manifest: {} v{} crc=0x{:08x} bs={}; expected: {} v{} crc=0x{:08x} bs={})",
                schema_name,
                schema_version,
                schema_crc32c,
                block_size,
                schema.name,
                schema.version,
                schema.schema_crc32c,
                schema.block_size
            ),
        ));
    }

    if set_id == 0 || epoch == 0 || next_lsn == 0 || next_seq == 0 {
        return Err(WalError::new(
            ErrorCode::ESegManifestCorrupt,
            format!(
                "MANIFEST.walset requires set_id>=1, epoch>=1, next_lsn>=1, next_seq>=1 (got set_id={set_id}, epoch={epoch}, next_lsn={next_lsn}, next_seq={next_seq})"
            ),
        ));
    }

    let seg_lines = &lines[9..];
    if seg_lines.len() > MAX_SEGMENTS_PER_SET {
        return Err(WalError::new(
            ErrorCode::ESegTooManySegments,
            format!(
                "MANIFEST.walset lists {} segments, exceeding cap {MAX_SEGMENTS_PER_SET}",
                seg_lines.len()
            ),
        ));
    }

    let mut segments = Vec::with_capacity(seg_lines.len());
    let mut seen_seqs = HashSet::with_capacity(seg_lines.len());

    for (idx, line) in seg_lines.iter().enumerate() {
        let parts: Vec<&str> = line.split(' ').collect();
        if parts.len() != 8 || parts[0] != "segment" {
            return Err(WalError::new(
                ErrorCode::ESegManifestCorrupt,
                format!("malformed segment entry #{idx} in MANIFEST.walset: '{line}'"),
            ));
        }
        let seq = parse_strict_u64(parts[1], "segment.seq")?;
        let base_lsn = parse_strict_u64(parts[2], "segment.base_lsn")?;
        let record_count = parse_strict_u64(parts[3], "segment.record_count")?;
        let file_bytes = parse_strict_u64(parts[4], "segment.file_bytes")?;
        let seg_crc = parse_strict_hex_u32(parts[5], "segment.crc32c")?;
        let state = SegmentState::from_str(parts[6]).ok_or_else(|| {
            WalError::new(
                ErrorCode::ESegManifestCorrupt,
                format!("invalid segment state '{}' for seq={seq}", parts[6]),
            )
        })?;
        let filename = parts[7].to_string();

        let (parsed_seq, parsed_lsn) = parse_segment_filename(&filename)?;
        if parsed_seq != seq || parsed_lsn != base_lsn {
            return Err(WalError::new(
                ErrorCode::ESegManifestCorrupt,
                format!(
                    "segment filename '{filename}' disagrees with entry (seq={seq}, base_lsn={base_lsn})"
                ),
            ));
        }
        if seq >= next_seq {
            return Err(WalError::new(
                ErrorCode::ESegManifestCorrupt,
                format!("segment '{filename}' (seq={seq}) violates seq < next_seq ({next_seq})"),
            ));
        }
        if !seen_seqs.insert(seq) {
            return Err(WalError::new(
                ErrorCode::ESegOverlap,
                format!("duplicate segment sequence seq={seq} ('{filename}') in MANIFEST.walset"),
            ));
        }

        let is_final = idx + 1 == seg_lines.len();
        if !is_final && state != SegmentState::Sealed {
            return Err(WalError::new(
                ErrorCode::ESegManifestCorrupt,
                format!(
                    "non-final segment '{filename}' (seq={seq}) must be sealed, got '{}'",
                    state.as_str()
                ),
            ));
        }
        if state == SegmentState::Sealed && record_count == 0 {
            return Err(WalError::new(
                ErrorCode::ESegOverlap,
                format!("sealed segment '{filename}' (seq={seq}) has zero records"),
            ));
        }
        if state == SegmentState::Active && record_count == 0 && (file_bytes != 0 || seg_crc != 0) {
            return Err(WalError::new(
                ErrorCode::ESegManifestCorrupt,
                format!("empty active segment '{filename}' (seq={seq}) has non-zero bytes/crc"),
            ));
        }

        let entry = ManifestSegmentEntry {
            seq,
            base_lsn,
            record_count,
            file_bytes,
            crc32c: seg_crc,
            state,
            filename,
        };
        // Checked LSN overflow even before continuity comparison
        let _ = entry.end_lsn()?;
        segments.push(entry);
    }

    let check_continuity = {
        #[cfg(feature = "mutants")]
        {
            !crate::mutant::is_active(crate::mutant::Mutant::SkipLsnContinuityCheck)
        }
        #[cfg(not(feature = "mutants"))]
        {
            true
        }
    };

    if check_continuity && !segments.is_empty() {
        for pair in segments.windows(2) {
            let prev = &pair[0];
            let curr = &pair[1];
            let prev_end = prev.end_lsn()?;
            if curr.base_lsn > prev_end {
                return Err(WalError::new(
                    ErrorCode::ESegGap,
                    format!(
                        "LSN gap between '{}' (seq={}, end_lsn={prev_end}) and '{}' (seq={}, base_lsn={})",
                        prev.filename, prev.seq, curr.filename, curr.seq, curr.base_lsn
                    ),
                ));
            }
            if curr.base_lsn < prev_end {
                return Err(WalError::new(
                    ErrorCode::ESegOverlap,
                    format!(
                        "LSN overlap between '{}' (seq={}, end_lsn={prev_end}) and '{}' (seq={}, base_lsn={})",
                        prev.filename, prev.seq, curr.filename, curr.seq, curr.base_lsn
                    ),
                ));
            }
        }

        let last = segments.last().expect("non-empty");
        let last_end = last.end_lsn()?;
        if next_lsn > last_end {
            return Err(WalError::new(
                ErrorCode::ESegGap,
                format!(
                    "LSN gap between final segment '{}' (seq={}, end_lsn={last_end}) and manifest next_lsn={next_lsn}",
                    last.filename, last.seq
                ),
            ));
        }
        if next_lsn < last_end {
            return Err(WalError::new(
                ErrorCode::ESegOverlap,
                format!(
                    "manifest next_lsn={next_lsn} precedes final segment '{}' (seq={}, end_lsn={last_end})",
                    last.filename, last.seq
                ),
            ));
        }
    }

    Ok(WalSetManifest {
        schema_name,
        schema_version,
        schema_crc32c,
        block_size,
        set_id,
        epoch,
        next_lsn,
        next_seq,
        segments,
    })
}

fn load_manifest_from_dir(dir: &Path, schema: &Schema) -> Result<WalSetManifest, WalError> {
    let mpath = dir.join(MANIFEST_FILENAME);
    match fs::symlink_metadata(&mpath) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let wal_count = count_wal_files_in_dir(dir)?;
            let detail = if wal_count > 0 {
                format!(
                    "missing {MANIFEST_FILENAME} in '{}' while {wal_count} .wal file(s) exist; refusing to auto-initialize",
                    dir.display()
                )
            } else {
                format!("missing {MANIFEST_FILENAME} in '{}'", dir.display())
            };
            return Err(WalError::new(ErrorCode::ESegManifestCorrupt, detail));
        }
        Err(e) => {
            return Err(WalError::new(
                ErrorCode::EIoRead,
                format!("cannot stat '{}': {e}", mpath.display()),
            ));
        }
    }

    let vf = open_verified_regular_file(&mpath)?;
    if vf.len > MAX_MANIFEST_BYTES as u64 {
        return Err(WalError::new(
            ErrorCode::ESegManifestCorrupt,
            format!(
                "{MANIFEST_FILENAME} size {} exceeds hard cap {MAX_MANIFEST_BYTES}",
                vf.len
            ),
        ));
    }
    let mut raw = Vec::new();
    let mut limited = vf.file.take((MAX_MANIFEST_BYTES + 1) as u64);
    limited.read_to_end(&mut raw).map_err(|e| {
        WalError::new(
            ErrorCode::EIoRead,
            format!("cannot read '{MANIFEST_FILENAME}': {e}"),
        )
    })?;
    parse_and_validate_manifest(&raw, schema)
}

fn commit_manifest_atomic(dir: &Path, manifest: &WalSetManifest) -> Result<(), WalError> {
    let serialized = manifest.serialize();
    if serialized.len() > MAX_MANIFEST_BYTES {
        return Err(WalError::new(
            ErrorCode::ESegManifestCorrupt,
            format!(
                "serialized {MANIFEST_FILENAME} ({} B) exceeds hard cap {MAX_MANIFEST_BYTES}",
                serialized.len()
            ),
        ));
    }
    let target = dir.join(MANIFEST_FILENAME);
    write_atomic_in_dir(dir, ".manifest-tmp", &target, serialized.as_bytes())
}

fn list_dir_entry_names(dir: &Path) -> Result<Vec<String>, WalError> {
    let mut names = Vec::new();
    let entries = fs::read_dir(dir).map_err(|e| {
        WalError::new(
            ErrorCode::EIoRead,
            format!("cannot read directory '{}': {e}", dir.display()),
        )
    })?;
    for entry in entries {
        let entry = entry.map_err(|e| {
            WalError::new(
                ErrorCode::EIoRead,
                format!("directory entry error in '{}': {e}", dir.display()),
            )
        })?;
        let name = entry.file_name().to_string_lossy().into_owned();
        names.push(name);
    }
    names.sort();
    Ok(names)
}

fn count_wal_files_in_dir(dir: &Path) -> Result<usize, WalError> {
    let names = list_dir_entry_names(dir)?;
    Ok(names.iter().filter(|n| n.ends_with(".wal")).count())
}

// =========================================================================
// Segment Verification Helper (Shared by Open, Writer Open & Compaction)
// =========================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SparseIndexEntry {
    pub lsn: u64,
    pub local_index: usize,
    pub start_offset: usize,
}

struct VerifiedSegmentResult {
    dev: u64,
    ino: u64,
    on_disk_len: u64,
    sparse_entries: Vec<SparseIndexEntry>,
}

#[allow(clippy::too_many_arguments)]
fn verify_manifested_segment(
    dir: &Path,
    entry: &ManifestSegmentEntry,
    is_final: bool,
    schema: &Schema,
    mode: RecoveryMode,
    limits: StreamingLimits,
    index_stride: usize,
    remaining_sparse_budget: &mut usize,
) -> Result<VerifiedSegmentResult, WalError> {
    let path = dir.join(&entry.filename);
    let vf = open_manifested_segment_file(&path, entry.seq, &entry.filename)?;

    if entry.file_bytes > limits.max_segment_bytes as u64 {
        return Err(WalError::new(
            ErrorCode::EIoSegmentTooLarge,
            format!(
                "manifested segment '{}' (seq={}) committed size {} exceeds max_segment_bytes {}",
                entry.filename, entry.seq, entry.file_bytes, limits.max_segment_bytes
            ),
        ));
    }

    match entry.state {
        SegmentState::Sealed => {
            if vf.len != entry.file_bytes {
                return Err(WalError::new(
                    ErrorCode::ESegManifestMismatch,
                    format!(
                        "sealed segment '{}' (seq={}) on-disk length {} != manifested file_bytes {}",
                        entry.filename, entry.seq, vf.len, entry.file_bytes
                    ),
                ));
            }
        }
        SegmentState::Active => {
            if vf.len < entry.file_bytes {
                return Err(WalError::new(
                    ErrorCode::ESegManifestMismatch,
                    format!(
                        "active segment '{}' (seq={}) on-disk length {} < manifested committed prefix {}",
                        entry.filename, entry.seq, vf.len, entry.file_bytes
                    ),
                ));
            }
        }
    }

    let bounded_reader = vf.file.take(entry.file_bytes);
    let tee = CrcTeeReader::new(bounded_reader);
    let mut stream = WalRecordStream::new(tee, schema, mode, limits)?;

    let mut sparse_entries = Vec::new();
    let mut local_index = 0usize;
    let mut stream_err: Option<WalError> = None;

    loop {
        match stream.next_borrowed_record() {
            Ok(Some(rec)) => {
                if index_stride > 0
                    && local_index % index_stride == 0
                    && *remaining_sparse_budget > 0
                {
                    let lsn = entry
                        .base_lsn
                        .checked_add(local_index as u64)
                        .ok_or_else(|| {
                            WalError::new(
                                ErrorCode::ESegLsnOverflow,
                                format!(
                                    "LSN overflow indexing segment '{}' (seq={})",
                                    entry.filename, entry.seq
                                ),
                            )
                        })?;
                    sparse_entries.push(SparseIndexEntry {
                        lsn,
                        local_index,
                        start_offset: rec.start_offset,
                    });
                    *remaining_sparse_budget -= 1;
                }
                local_index += 1;
            }
            Ok(None) => break,
            Err(e) => {
                stream_err = Some(e);
                break;
            }
        }
    }

    let summary_opt = stream.summary().cloned();
    let tee = stream.into_inner();
    let (computed_crc, bytes_read) = tee.finalize();

    // Propagate non-corruption resource cap / I/O errors directly
    if let Some(ref err) = stream_err {
        if err.classification.is_none() {
            return Err(err.clone());
        }
    }

    if bytes_read != entry.file_bytes {
        return Err(WalError::new(
            ErrorCode::ESegManifestMismatch,
            format!(
                "segment '{}' (seq={}) read {} bytes != manifested file_bytes {}",
                entry.filename, entry.seq, bytes_read, entry.file_bytes
            ),
        ));
    }

    if computed_crc != entry.crc32c {
        return Err(WalError::new(
            ErrorCode::ESegManifestMismatch,
            format!(
                "segment '{}' (seq={}) Castagnoli CRC-32C mismatch: actual 0x{computed_crc:08x} != manifested 0x{:08x}",
                entry.filename, entry.seq, entry.crc32c
            ),
        ));
    }

    let summary = summary_opt.ok_or_else(|| {
        WalError::new(
            ErrorCode::ESegManifestMismatch,
            format!(
                "segment '{}' (seq={}) ended without recovery summary",
                entry.filename, entry.seq
            ),
        )
    })?;

    if let Some(err) = stream_err {
        // Manifest CRC matched corrupt frame bytes (e.g., forged manifest)
        let mapped_code = if !is_final {
            ErrorCode::ESegNonFinalFault
        } else {
            match err.classification {
                Some(RecoveryClassification::CorruptTail) => ErrorCode::ESegFinalCorruptTail,
                _ => ErrorCode::ESegFinalCorruptInterior,
            }
        };
        let mut mapped = WalError::new(
            mapped_code,
            format!(
                "segment '{}' (seq={}) failed recovery ({}): {}",
                entry.filename, entry.seq, err.code, err.detail
            ),
        );
        mapped.classification = err.classification;
        mapped.stop_reason = err.stop_reason;
        mapped.records_recovered = err.records_recovered;
        mapped.clean_prefix_bytes = err.clean_prefix_bytes;
        return Err(mapped);
    }

    if summary.classification != RecoveryClassification::Clean {
        let code = if !is_final {
            ErrorCode::ESegNonFinalFault
        } else {
            ErrorCode::ESegManifestMismatch
        };
        return Err(WalError::new(
            code,
            format!(
                "segment '{}' (seq={}) classified as '{}' instead of clean",
                entry.filename,
                entry.seq,
                summary.classification.as_str()
            ),
        ));
    }

    if summary.records_recovered as u64 != entry.record_count {
        return Err(WalError::new(
            ErrorCode::ESegManifestMismatch,
            format!(
                "segment '{}' (seq={}) record count {} != manifested record_count {}",
                entry.filename, entry.seq, summary.records_recovered, entry.record_count
            ),
        ));
    }

    Ok(VerifiedSegmentResult {
        dev: vf.dev,
        ino: vf.ino,
        on_disk_len: vf.len,
        sparse_entries,
    })
}

// =========================================================================
// Crash-Safe Multi-Segment Writer (`SegmentedWalWriter`)
// =========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RotationPolicy {
    pub max_segment_bytes: usize,
    pub max_records_per_segment: usize,
}

impl RotationPolicy {
    pub fn validate(&self, schema: &Schema) -> Result<(), WalError> {
        if self.max_segment_bytes < schema.block_size
            || self.max_segment_bytes > schema.max_segment_bytes
        {
            return Err(WalError::new(
                ErrorCode::ECliInvalidArg,
                format!(
                    "rotation max_segment_bytes {} out of range {}..={}",
                    self.max_segment_bytes, schema.block_size, schema.max_segment_bytes
                ),
            ));
        }
        if self.max_records_per_segment == 0
            || self.max_records_per_segment > crate::recovery::MAX_RECORDS_PER_SEGMENT
        {
            return Err(WalError::new(
                ErrorCode::ECliInvalidArg,
                format!(
                    "rotation max_records_per_segment {} out of range 1..={}",
                    self.max_records_per_segment,
                    crate::recovery::MAX_RECORDS_PER_SEGMENT
                ),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WriterOpenOptions {
    pub set_id: Option<u64>,
    pub break_stale_lock: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WriterRecoverySummary {
    pub removed_temp_files: Vec<String>,
    pub removed_obsolete_segments: Vec<String>,
    pub quarantined_files: Vec<String>,
    pub dropped_uncommitted_tail_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppendReceipt {
    pub lsn: u64,
    pub segment_seq: u64,
    pub segment_filename: String,
    pub start_offset: usize,
    pub end_offset: usize,
}

struct ActiveSegmentState {
    seq: u64,
    next_seq_after: u64,
    base_lsn: u64,
    filename: String,
    encoder: WalEncoder,
    record_count: u64,
    listed_in_manifest: bool,
    dirty: bool,
}

pub struct SegmentedWalWriter {
    dir: PathBuf,
    schema: Schema,
    policy: RotationPolicy,
    manifest: WalSetManifest,
    in_memory_next_lsn: u64,
    active: Option<ActiveSegmentState>,
    recovery_summary: WriterRecoverySummary,
    _lock: WalSetLock,
}

impl SegmentedWalWriter {
    pub fn open(
        dir: &Path,
        schema: Schema,
        policy: RotationPolicy,
        opts: WriterOpenOptions,
    ) -> Result<Self, WalError> {
        policy.validate(&schema)?;
        if opts.set_id == Some(0) {
            return Err(WalError::new(
                ErrorCode::ECliInvalidArg,
                "explicit set_id must be >= 1",
            ));
        }
        let dir_ino = verify_real_directory(dir)?;
        let lock = WalSetLock::acquire(dir, opts.break_stale_lock)?;
        let limits = StreamingLimits::for_schema(&schema);
        let mut recovery_summary = WriterRecoverySummary::default();

        let manifest_path = dir.join(MANIFEST_FILENAME);
        let manifest_exists = match fs::symlink_metadata(&manifest_path) {
            Ok(m) => {
                if m.file_type().is_symlink() || !m.file_type().is_file() {
                    return Err(WalError::new(
                        ErrorCode::EIoUnsafeInputPath,
                        format!(
                            "MANIFEST.walset path '{}' is a symlink or non-regular file",
                            manifest_path.display()
                        ),
                    ));
                }
                true
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            Err(e) => {
                return Err(WalError::new(
                    ErrorCode::EIoRead,
                    format!("cannot stat '{}': {e}", manifest_path.display()),
                ));
            }
        };

        let mut active: Option<ActiveSegmentState> = None;
        let mut manifest = if !manifest_exists {
            let wal_count = count_wal_files_in_dir(dir)?;
            if wal_count > 0 {
                return Err(WalError::new(
                    ErrorCode::ESegManifestCorrupt,
                    format!(
                        "directory '{}' contains {wal_count} .wal file(s) without {MANIFEST_FILENAME}; refusing to auto-initialize",
                        dir.display()
                    ),
                ));
            }
            let set_id = opts
                .set_id
                .unwrap_or_else(|| derive_set_id(schema.schema_crc32c, dir_ino));
            let initial = WalSetManifest {
                schema_name: schema.name.clone(),
                schema_version: schema.version,
                schema_crc32c: schema.schema_crc32c,
                block_size: schema.block_size,
                set_id,
                epoch: 1,
                next_lsn: 1,
                next_seq: 1,
                segments: Vec::new(),
            };
            commit_manifest_atomic(dir, &initial)?;
            initial
        } else {
            let mut loaded = load_manifest_from_dir(dir, &schema)?;
            let seg_len = loaded.segments.len();
            let mut unused_budget = 0usize;

            for (idx, entry) in loaded.segments.iter().enumerate() {
                let is_final = idx + 1 == seg_len;
                let verified = verify_manifested_segment(
                    dir,
                    entry,
                    is_final,
                    &schema,
                    RecoveryMode::Strict,
                    limits,
                    0,
                    &mut unused_budget,
                )?;

                if entry.state == SegmentState::Active {
                    let seg_path = dir.join(&entry.filename);
                    let mut prefix = Vec::new();
                    prefix.reserve_exact(entry.file_bytes as usize);
                    let vf = open_verified_regular_file(&seg_path)?;
                    vf.file
                        .take(entry.file_bytes)
                        .read_to_end(&mut prefix)
                        .map_err(|e| {
                            WalError::new(
                                ErrorCode::EIoRead,
                                format!(
                                    "failed reading verified committed prefix of '{}': {e}",
                                    entry.filename
                                ),
                            )
                        })?;
                    if prefix.len() as u64 != entry.file_bytes || crc32c(&prefix) != entry.crc32c {
                        return Err(WalError::new(
                            ErrorCode::ESegManifestMismatch,
                            format!(
                                "active segment '{}' (seq={}) changed while loading verified prefix",
                                entry.filename, entry.seq
                            ),
                        ));
                    }

                    if verified.on_disk_len > entry.file_bytes {
                        let dropped = verified.on_disk_len - entry.file_bytes;
                        let preserved_name = format!("{}.dropped-tail", entry.filename);
                        let qrel = preserve_file_in_quarantine(dir, &seg_path, &preserved_name)?;
                        recovery_summary.quarantined_files.push(qrel);
                        recovery_summary.dropped_uncommitted_tail_bytes = recovery_summary
                            .dropped_uncommitted_tail_bytes
                            .saturating_add(dropped);

                        // Atomically replace active segment with verified committed prefix,
                        // fsync dir, and advance manifest epoch while keeping next_lsn strictly unchanged.
                        write_atomic_in_dir(dir, ".seg-tmp", &seg_path, &prefix)?;
                        let next_epoch = loaded.epoch.checked_add(1).ok_or_else(|| {
                            WalError::new(ErrorCode::ESegLsnOverflow, "manifest epoch overflow")
                        })?;
                        loaded.epoch = next_epoch;
                        commit_manifest_atomic(dir, &loaded)?;
                    }

                    let encoder = WalEncoder::from_verified_prefix(&schema, prefix)?;
                    active = Some(ActiveSegmentState {
                        seq: entry.seq,
                        next_seq_after: loaded.next_seq,
                        base_lsn: entry.base_lsn,
                        filename: entry.filename.clone(),
                        encoder,
                        record_count: entry.record_count,
                        listed_in_manifest: true,
                        dirty: false,
                    });
                }
            }

            loaded
        };

        // Safe orphan cleanup & quarantine (only runs AFTER full manifest & segment validation!)
        let referenced: HashSet<&str> = manifest
            .segments
            .iter()
            .map(|s| s.filename.as_str())
            .collect();
        let prune_floor = manifest.prune_floor_lsn();
        let mut need_dir_fsync = false;

        for name in list_dir_entry_names(dir)? {
            if is_walset_temp_filename(&name) {
                let p = dir.join(&name);
                if fs::remove_file(&p).is_ok() {
                    recovery_summary.removed_temp_files.push(name);
                    need_dir_fsync = true;
                }
                continue;
            }
            if name.ends_with(".wal") && !referenced.contains(name.as_str()) {
                match parse_segment_filename(&name) {
                    Ok((_, base_lsn)) if base_lsn < prune_floor => {
                        let p = dir.join(&name);
                        fs::remove_file(&p).map_err(|e| {
                            WalError::new(
                                ErrorCode::EIoWrite,
                                format!("failed removing obsolete segment '{name}': {e}"),
                            )
                        })?;
                        recovery_summary.removed_obsolete_segments.push(name);
                        need_dir_fsync = true;
                    }
                    _ => {
                        let qrel = move_orphan_to_quarantine(dir, &name)?;
                        recovery_summary.quarantined_files.push(qrel);
                        need_dir_fsync = true;
                    }
                }
            }
        }
        if need_dir_fsync {
            fsync_dir(dir)?;
        }

        // Ensure manifest variable isn't shadowed and stays in sync
        manifest.segments.sort_by_key(|s| s.base_lsn);
        let in_memory_next_lsn = manifest.next_lsn;

        Ok(Self {
            dir: dir.to_path_buf(),
            schema,
            policy,
            manifest,
            in_memory_next_lsn,
            active,
            recovery_summary,
            _lock: lock,
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn manifest(&self) -> &WalSetManifest {
        &self.manifest
    }

    pub fn next_lsn(&self) -> u64 {
        self.in_memory_next_lsn
    }

    pub fn recovery_summary(&self) -> &WriterRecoverySummary {
        &self.recovery_summary
    }

    fn seal_active_segment(&mut self) -> Result<(), WalError> {
        let Some(active) = self.active.as_ref() else {
            return Ok(());
        };
        if active.record_count == 0 {
            self.active = None;
            return Ok(());
        }

        let target = self.dir.join(&active.filename);
        let bytes = active.encoder.as_bytes();
        write_atomic_in_dir(&self.dir, ".seg-tmp", &target, bytes)?;

        let seg_crc = crc32c(bytes);
        let entry = ManifestSegmentEntry {
            seq: active.seq,
            base_lsn: active.base_lsn,
            record_count: active.record_count,
            file_bytes: bytes.len() as u64,
            crc32c: seg_crc,
            state: SegmentState::Sealed,
            filename: active.filename.clone(),
        };

        let mut updated = self.manifest.clone();
        updated.epoch = updated
            .epoch
            .checked_add(1)
            .ok_or_else(|| WalError::new(ErrorCode::ESegLsnOverflow, "manifest epoch overflow"))?;
        updated.next_lsn = self.in_memory_next_lsn;
        updated.next_seq = updated.next_seq.max(active.next_seq_after);

        if active.listed_in_manifest {
            if let Some(last) = updated.segments.last_mut() {
                *last = entry;
            } else {
                updated.segments.push(entry);
            }
        } else {
            updated.segments.push(entry);
        }

        commit_manifest_atomic(&self.dir, &updated)?;
        self.manifest = updated;
        self.active = None;
        Ok(())
    }

    /// Encodes and appends one logical record into the active segment (rotating
    /// and sealing the prior active segment when `RotationPolicy` would be
    /// exceeded). Bytes remain buffered in memory until `sync()`, rotation, or
    /// `finish()`.
    pub fn append(&mut self, input: &RecordInput) -> Result<AppendReceipt, WalError> {
        let next_after = self.in_memory_next_lsn.checked_add(1).ok_or_else(|| {
            WalError::new(
                ErrorCode::ESegLsnOverflow,
                format!("next_lsn {} would overflow u64", self.in_memory_next_lsn),
            )
        })?;

        let payload = encode_logical_record(&self.schema, input)?;

        let should_rotate = if let Some(ref active) = self.active {
            if active.record_count == 0 {
                false
            } else {
                let projected = active
                    .encoder
                    .projected_framed_bytes(payload.len())
                    .ok_or_else(|| {
                        WalError::new(ErrorCode::EInputSegmentFull, "framed size overflow")
                    })?;
                let exceeds_bytes = active
                    .encoder
                    .len()
                    .checked_add(projected)
                    .is_none_or(|n| n > self.policy.max_segment_bytes);
                let exceeds_records =
                    active.record_count >= self.policy.max_records_per_segment as u64;
                exceeds_bytes || exceeds_records
            }
        } else {
            false
        };

        if should_rotate {
            self.seal_active_segment()?;
        }

        if self.active.is_none() {
            if self.manifest.segments.len() >= MAX_SEGMENTS_PER_SET {
                return Err(WalError::new(
                    ErrorCode::ESegTooManySegments,
                    format!("WAL set reached maximum segment count cap {MAX_SEGMENTS_PER_SET}"),
                ));
            }
            let allocated_seq = self.manifest.next_seq;
            if allocated_seq == 0 || allocated_seq > MAX_SEGMENT_SEQ {
                return Err(WalError::new(
                    ErrorCode::ESegLsnOverflow,
                    format!(
                        "segment sequence allocator {allocated_seq} exceeds max {MAX_SEGMENT_SEQ}"
                    ),
                ));
            }
            let next_seq_after = allocated_seq.checked_add(1).ok_or_else(|| {
                WalError::new(ErrorCode::ESegLsnOverflow, "segment sequence overflow")
            })?;
            let base_lsn = self.in_memory_next_lsn;
            let filename = format_segment_filename(allocated_seq, base_lsn)?;
            let encoder = WalEncoder::from_schema(&self.schema);

            // Validate single record fits inside rotation policy before storing active state
            let projected = encoder
                .projected_framed_bytes(payload.len())
                .ok_or_else(|| {
                    WalError::new(ErrorCode::EInputSegmentFull, "framed size overflow")
                })?;
            if projected > self.policy.max_segment_bytes {
                return Err(WalError::new(
                    ErrorCode::EInputSegmentFull,
                    format!(
                        "single record framed size {projected} exceeds policy max_segment_bytes {}",
                        self.policy.max_segment_bytes
                    ),
                ));
            }

            self.active = Some(ActiveSegmentState {
                seq: allocated_seq,
                next_seq_after,
                base_lsn,
                filename,
                encoder,
                record_count: 0,
                listed_in_manifest: false,
                dirty: false,
            });
        }

        let active = self.active.as_mut().expect("active segment initialized");
        let block_size = self.schema.block_size;
        let pos = active.encoder.len() % block_size;
        let leftover = block_size - pos;
        let start_offset = if leftover < HEADER_SIZE {
            active.encoder.len() + leftover
        } else {
            active.encoder.len()
        };

        active.encoder.push_logical_record(&payload)?;
        let end_offset = active.encoder.len();
        let assigned_lsn = self.in_memory_next_lsn;
        self.in_memory_next_lsn = next_after;
        active.record_count += 1;
        active.dirty = true;

        Ok(AppendReceipt {
            lsn: assigned_lsn,
            segment_seq: active.seq,
            segment_filename: active.filename.clone(),
            start_offset,
            end_offset,
        })
    }

    /// Atomically persists the active segment (`temp -> fsync -> rename -> fsync dir`)
    /// and commits the updated `MANIFEST.walset` (`temp -> fsync -> rename -> fsync dir`).
    pub fn sync(&mut self) -> Result<(), WalError> {
        let Some(active) = self.active.as_mut() else {
            return Ok(());
        };
        if active.record_count == 0 || (!active.dirty && active.listed_in_manifest) {
            return Ok(());
        }

        let target = self.dir.join(&active.filename);
        let bytes = active.encoder.as_bytes();
        write_atomic_in_dir(&self.dir, ".seg-tmp", &target, bytes)?;

        let seg_crc = crc32c(bytes);
        let entry = ManifestSegmentEntry {
            seq: active.seq,
            base_lsn: active.base_lsn,
            record_count: active.record_count,
            file_bytes: bytes.len() as u64,
            crc32c: seg_crc,
            state: SegmentState::Active,
            filename: active.filename.clone(),
        };

        let mut updated = self.manifest.clone();
        updated.epoch = updated
            .epoch
            .checked_add(1)
            .ok_or_else(|| WalError::new(ErrorCode::ESegLsnOverflow, "manifest epoch overflow"))?;
        updated.next_lsn = self.in_memory_next_lsn;
        updated.next_seq = updated.next_seq.max(active.next_seq_after);

        if active.listed_in_manifest {
            if let Some(last) = updated.segments.last_mut() {
                *last = entry;
            } else {
                updated.segments.push(entry);
            }
        } else {
            updated.segments.push(entry);
        }

        commit_manifest_atomic(&self.dir, &updated)?;
        self.manifest = updated;
        active.listed_in_manifest = true;
        active.dirty = false;
        Ok(())
    }

    /// Flushes and commits any buffered active-segment records, returning the
    /// final committed manifest and releasing `.walset.lock`.
    pub fn finish(mut self) -> Result<WalSetManifest, WalError> {
        self.sync()?;
        Ok(self.manifest.clone())
    }
}

// =========================================================================
// Manifest-Verified Reader, Fail-Closed `LsnRecordStream` & Forensic Inspector
// =========================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentMeta {
    pub seq: u64,
    pub base_lsn: u64,
    pub end_lsn: u64,
    pub record_count: u64,
    pub file_bytes: u64,
    pub crc32c: u32,
    pub state: SegmentState,
    pub filename: String,
    pub path: PathBuf,
    pub dev: u64,
    pub ino: u64,
    pub sparse_entries: Vec<SparseIndexEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedRecord {
    pub lsn: u64,
    pub segment_seq: u64,
    pub segment_filename: String,
    pub record: DecodedRecord,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentFinding {
    pub code: ErrorCode,
    pub segment_seq: Option<u64>,
    pub filename: Option<String>,
    pub offset: usize,
    pub block: usize,
    pub block_offset: usize,
    pub detail: String,
    pub stored_masked_crc: Option<u32>,
    pub expected_masked_crc: Option<u32>,
    pub expected_raw_crc: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentInspectionEntry {
    pub seq: u64,
    pub filename: String,
    pub base_lsn: u64,
    pub expected_record_count: u64,
    pub expected_file_bytes: u64,
    pub expected_crc32c: u32,
    pub state: SegmentState,
    pub on_disk_bytes: Option<u64>,
    pub uncommitted_tail_bytes: u64,
    pub actual_crc32c: Option<u32>,
    pub summary: Option<StreamSummary>,
    pub findings: Vec<SegmentFinding>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentSetInspection {
    pub dir: PathBuf,
    pub manifest_present: bool,
    pub manifest_valid: bool,
    pub set_id: Option<u64>,
    pub epoch: Option<u64>,
    pub next_lsn: Option<u64>,
    pub next_seq: Option<u64>,
    pub segments: Vec<SegmentInspectionEntry>,
    pub findings: Vec<SegmentFinding>,
    pub orphan_files: Vec<String>,
    pub quarantined_files: Vec<String>,
    pub lock_present: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompactionMode {
    FullSegmentsOnly,
    RewriteBoundary,
}

impl CompactionMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FullSegmentsOnly => "full-segments",
            Self::RewriteBoundary => "rewrite-boundary",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactionPlan {
    pub mode: CompactionMode,
    pub compact_before_lsn: u64,
    pub current_first_lsn: Option<u64>,
    pub next_lsn: u64,
    pub obsolete_segments: Vec<String>,
    pub rewritten_segment: Option<String>,
    pub new_boundary_filename: Option<String>,
    pub records_removed: u64,
    pub records_kept: u64,
    pub bytes_reclaimed_estimate: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactionReport {
    pub dry_run: bool,
    pub plan: CompactionPlan,
    pub applied: bool,
    pub new_epoch: u64,
    pub new_first_lsn: Option<u64>,
    pub next_lsn: u64,
    pub removed_files: Vec<String>,
    pub created_boundary_file: Option<String>,
    pub quarantined_files: Vec<String>,
}

pub struct SegmentSet {
    dir: PathBuf,
    schema: Schema,
    mode: RecoveryMode,
    limits: StreamingLimits,
    index_stride: usize,
    manifest: WalSetManifest,
    segments: Vec<SegmentMeta>,
}

impl SegmentSet {
    /// Opens and verifies a manifest-backed WAL set read-only without acquiring
    /// `.walset.lock` or mutating any files on disk.
    pub fn open(
        dir: &Path,
        schema: &Schema,
        mode: RecoveryMode,
        limits: StreamingLimits,
        index_stride: usize,
    ) -> Result<Self, WalError> {
        limits.validate(schema)?;
        if index_stride == 0 {
            return Err(WalError::new(
                ErrorCode::ECliInvalidArg,
                "index_stride must be >= 1",
            ));
        }
        let _ = verify_real_directory(dir)?;
        let manifest = load_manifest_from_dir(dir, schema)?;

        let mut segments = Vec::with_capacity(manifest.segments.len());
        let mut remaining_budget = MAX_SPARSE_INDEX_ENTRIES;
        let total = manifest.segments.len();

        for (idx, entry) in manifest.segments.iter().enumerate() {
            let is_final = idx + 1 == total;
            let verified = verify_manifested_segment(
                dir,
                entry,
                is_final,
                schema,
                mode,
                limits,
                index_stride,
                &mut remaining_budget,
            )?;
            let end_lsn = entry.end_lsn()?;
            segments.push(SegmentMeta {
                seq: entry.seq,
                base_lsn: entry.base_lsn,
                end_lsn,
                record_count: entry.record_count,
                file_bytes: entry.file_bytes,
                crc32c: entry.crc32c,
                state: entry.state,
                filename: entry.filename.clone(),
                path: dir.join(&entry.filename),
                dev: verified.dev,
                ino: verified.ino,
                sparse_entries: verified.sparse_entries,
            });
        }

        Ok(Self {
            dir: dir.to_path_buf(),
            schema: schema.clone(),
            mode,
            limits,
            index_stride,
            manifest,
            segments,
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn manifest(&self) -> &WalSetManifest {
        &self.manifest
    }

    pub fn segments(&self) -> &[SegmentMeta] {
        &self.segments
    }

    pub fn first_lsn(&self) -> Option<u64> {
        self.segments.first().map(|s| s.base_lsn)
    }

    pub fn next_lsn(&self) -> u64 {
        self.manifest.next_lsn
    }

    pub fn set_id(&self) -> u64 {
        self.manifest.set_id
    }

    pub fn epoch(&self) -> u64 {
        self.manifest.epoch
    }

    /// Read-only forensic directory inspector collecting per-segment summaries,
    /// active-segment uncommitted trailing bytes, manifest mismatches, missing
    /// manifest detection, and orphan/quarantine listings without short-circuiting
    /// or mutating disk.
    pub fn inspect_dir(
        dir: &Path,
        schema: &Schema,
        mode: RecoveryMode,
        limits: StreamingLimits,
    ) -> Result<SegmentSetInspection, WalError> {
        limits.validate(schema)?;
        let _ = verify_real_directory(dir)?;

        let dir_names = list_dir_entry_names(dir)?;
        let lock_present = fs::symlink_metadata(dir.join(LOCK_FILENAME)).is_ok();

        let mut quarantined_files = Vec::new();
        let qdir = dir.join(QUARANTINE_DIRNAME);
        if let Ok(qm) = fs::symlink_metadata(&qdir) {
            if !qm.file_type().is_symlink() && qm.file_type().is_dir() {
                if let Ok(qnames) = list_dir_entry_names(&qdir) {
                    for qn in qnames {
                        quarantined_files.push(format!("{QUARANTINE_DIRNAME}/{qn}"));
                    }
                }
            }
        }

        let mpath = dir.join(MANIFEST_FILENAME);
        let manifest_present = fs::symlink_metadata(&mpath).is_ok();

        let mut findings = Vec::new();
        let mut segments = Vec::new();

        let loaded_manifest = match load_manifest_from_dir(dir, schema) {
            Ok(m) => Some(m),
            Err(err) => {
                findings.push(SegmentFinding {
                    code: err.code,
                    segment_seq: None,
                    filename: Some(MANIFEST_FILENAME.to_string()),
                    offset: 0,
                    block: 0,
                    block_offset: 0,
                    detail: err.detail,
                    stored_masked_crc: None,
                    expected_masked_crc: None,
                    expected_raw_crc: None,
                });
                None
            }
        };

        let mut referenced = HashSet::new();
        if let Some(ref manifest) = loaded_manifest {
            let total = manifest.segments.len();
            for (idx, entry) in manifest.segments.iter().enumerate() {
                referenced.insert(entry.filename.as_str());
                let is_final = idx + 1 == total;
                let seg_entry =
                    inspect_single_manifested_segment(dir, entry, is_final, schema, mode, limits);
                findings.extend(seg_entry.findings.iter().cloned());
                segments.push(seg_entry);
            }
        }

        let mut orphan_files = Vec::new();
        for name in dir_names {
            if name == MANIFEST_FILENAME || name == LOCK_FILENAME || name == QUARANTINE_DIRNAME {
                continue;
            }
            if is_walset_temp_filename(&name)
                || (name.ends_with(".wal") && !referenced.contains(name.as_str()))
            {
                orphan_files.push(name);
            }
        }

        Ok(SegmentSetInspection {
            dir: dir.to_path_buf(),
            manifest_present,
            manifest_valid: loaded_manifest.is_some(),
            set_id: loaded_manifest.as_ref().map(|m| m.set_id),
            epoch: loaded_manifest.as_ref().map(|m| m.epoch),
            next_lsn: loaded_manifest.as_ref().map(|m| m.next_lsn),
            next_seq: loaded_manifest.as_ref().map(|m| m.next_seq),
            segments,
            findings,
            orphan_files,
            quarantined_files,
            lock_present,
        })
    }

    /// Seeks to `target_lsn` (`first_lsn <= target_lsn < next_lsn`) using binary
    /// search over segments and sparse checkpoints, returning a fail-closed
    /// [`LsnRecordStream`].
    ///
    /// # Post-Open Validation Semantics
    ///
    /// - Every segment open verifies `(dev, ino)` and byte length against the
    ///   metadata validated by [`SegmentSet::open`] (failing closed with
    ///   `E_SEG_CHANGED_SINCE_OPEN`).
    /// - Whenever a segment is streamed from `start_offset == 0` (offset-0 seeks
    ///   and every subsequent segment `k+1, k+2, ...` crossed during streaming),
    ///   `LsnRecordStream` verifies the running whole-segment Castagnoli CRC-32C
    ///   against `MANIFEST.walset` at segment EOF.
    /// - Mid-block seeks (`start_offset > 0`) verify `(dev, ino)`, `file_bytes`,
    ///   record count from the checkpoint, `Clean` classification, and every
    ///   per-fragment CRC from `start_offset` onward without re-reading
    ///   `0..start_offset`; post-`open` edits strictly before `start_offset`
    ///   that preserve length, count, and fragment types are caught at the next
    ///   [`SegmentSet::open`].
    pub fn seek_lsn(&self, target_lsn: u64) -> Result<LsnRecordStream<'_>, WalError> {
        let Some(first) = self.first_lsn() else {
            return Err(WalError::new(
                ErrorCode::ESegLsnNotFound,
                format!(
                    "target LSN {target_lsn} not found: WAL set is empty (next_lsn={})",
                    self.next_lsn()
                ),
            ));
        };
        if target_lsn < first || target_lsn >= self.next_lsn() {
            return Err(WalError::new(
                ErrorCode::ESegLsnNotFound,
                format!(
                    "target LSN {target_lsn} outside available range [{first}, {})",
                    self.next_lsn()
                ),
            ));
        }

        let seg_pos = self
            .segments
            .partition_point(|s| s.base_lsn <= target_lsn)
            .saturating_sub(1);
        let seg = &self.segments[seg_pos];
        if target_lsn < seg.base_lsn || target_lsn >= seg.end_lsn {
            return Err(WalError::new(
                ErrorCode::ESegLsnNotFound,
                format!(
                    "target LSN {target_lsn} does not map into any segment (candidate '{}' [{}, {}))",
                    seg.filename, seg.base_lsn, seg.end_lsn
                ),
            ));
        }

        let checkpoint = if seg.sparse_entries.is_empty() {
            SparseIndexEntry {
                lsn: seg.base_lsn,
                local_index: 0,
                start_offset: 0,
            }
        } else {
            let cp_idx = seg
                .sparse_entries
                .partition_point(|e| e.lsn <= target_lsn)
                .saturating_sub(1);
            seg.sparse_entries[cp_idx].clone()
        };

        let mut active = open_segment_stream_at(
            seg,
            &self.schema,
            self.mode,
            self.limits,
            checkpoint.start_offset,
            checkpoint.local_index,
        )?;

        let mut skip = target_lsn - checkpoint.lsn;
        while skip > 0 {
            match active.stream.next_borrowed_record() {
                Ok(Some(_)) => {
                    active.yielded_from_checkpoint += 1;
                    skip -= 1;
                }
                Ok(None) => {
                    return Err(WalError::new(
                        ErrorCode::ESegChangedSinceOpen,
                        format!(
                            "segment '{}' (seq={}) ended prematurely while seeking to LSN {target_lsn}",
                            seg.filename, seg.seq
                        ),
                    ));
                }
                Err(e) => return Err(e),
            }
        }

        Ok(LsnRecordStream {
            set: self,
            seg_idx: seg_pos,
            current_lsn: target_lsn,
            current: Some(active),
            finished: false,
            poisoned: false,
        })
    }

    pub fn plan_compaction(
        &self,
        compact_before_lsn: u64,
        mode: CompactionMode,
    ) -> Result<CompactionPlan, WalError> {
        if compact_before_lsn == 0 || compact_before_lsn > self.next_lsn() {
            return Err(WalError::new(
                ErrorCode::ESegLsnNotFound,
                format!(
                    "compact_before_lsn {compact_before_lsn} outside valid range 1..={}",
                    self.next_lsn()
                ),
            ));
        }

        let mut obsolete_segments = Vec::new();
        let mut rewritten_segment = None;
        let mut new_boundary_filename = None;
        let mut records_removed = 0u64;
        let mut records_kept = 0u64;
        let mut bytes_reclaimed_estimate = 0u64;

        for seg in &self.segments {
            if seg.end_lsn <= compact_before_lsn {
                obsolete_segments.push(seg.filename.clone());
                records_removed = records_removed.saturating_add(seg.record_count);
                bytes_reclaimed_estimate = bytes_reclaimed_estimate.saturating_add(seg.file_bytes);
            } else if seg.base_lsn < compact_before_lsn && compact_before_lsn < seg.end_lsn {
                match mode {
                    CompactionMode::FullSegmentsOnly => {
                        records_kept = records_kept.saturating_add(seg.record_count);
                    }
                    CompactionMode::RewriteBoundary => {
                        let alloc_seq = self.manifest.next_seq;
                        if alloc_seq == 0 || alloc_seq > MAX_SEGMENT_SEQ {
                            return Err(WalError::new(
                                ErrorCode::ESegLsnOverflow,
                                format!(
                                    "segment sequence allocator {alloc_seq} exceeds max {MAX_SEGMENT_SEQ}"
                                ),
                            ));
                        }
                        let _ = alloc_seq.checked_add(1).ok_or_else(|| {
                            WalError::new(ErrorCode::ESegLsnOverflow, "next_seq overflow")
                        })?;
                        let new_name = format_segment_filename(alloc_seq, compact_before_lsn)?;
                        let drop_cnt = compact_before_lsn - seg.base_lsn;
                        let keep_cnt = seg.end_lsn - compact_before_lsn;
                        rewritten_segment = Some(seg.filename.clone());
                        new_boundary_filename = Some(new_name);
                        records_removed = records_removed.saturating_add(drop_cnt);
                        records_kept = records_kept.saturating_add(keep_cnt);
                        if let Some(est) = seg
                            .file_bytes
                            .saturating_mul(drop_cnt)
                            .checked_div(seg.record_count)
                        {
                            bytes_reclaimed_estimate = bytes_reclaimed_estimate.saturating_add(est);
                        }
                    }
                }
            } else {
                records_kept = records_kept.saturating_add(seg.record_count);
            }
        }

        Ok(CompactionPlan {
            mode,
            compact_before_lsn,
            current_first_lsn: self.first_lsn(),
            next_lsn: self.next_lsn(),
            obsolete_segments,
            rewritten_segment,
            new_boundary_filename,
            records_removed,
            records_kept,
            bytes_reclaimed_estimate,
        })
    }

    pub fn compact_through_lsn(
        self,
        compact_before_lsn: u64,
        mode: CompactionMode,
        dry_run: bool,
    ) -> Result<(SegmentSet, CompactionReport), WalError> {
        self.compact_through_lsn_with_options(compact_before_lsn, mode, dry_run, false)
    }

    pub fn compact_through_lsn_with_options(
        self,
        compact_before_lsn: u64,
        mode: CompactionMode,
        dry_run: bool,
        break_stale_lock: bool,
    ) -> Result<(SegmentSet, CompactionReport), WalError> {
        let plan = self.plan_compaction(compact_before_lsn, mode)?;
        if dry_run || (plan.obsolete_segments.is_empty() && plan.rewritten_segment.is_none()) {
            let report = CompactionReport {
                dry_run,
                applied: false,
                new_epoch: self.manifest.epoch,
                new_first_lsn: self.first_lsn(),
                next_lsn: self.manifest.next_lsn,
                removed_files: Vec::new(),
                created_boundary_file: None,
                quarantined_files: Vec::new(),
                plan,
            };
            return Ok((self, report));
        }

        let lock = WalSetLock::acquire(&self.dir, break_stale_lock)?;

        // Re-verify full manifest equality under lock to prevent acting on stale or restored state
        let on_disk_manifest = load_manifest_from_dir(&self.dir, &self.schema)?;
        if on_disk_manifest != self.manifest {
            return Err(WalError::new(
                ErrorCode::ESegChangedSinceOpen,
                format!(
                    "MANIFEST.walset changed since open (expected epoch {}, found {})",
                    self.manifest.epoch, on_disk_manifest.epoch
                ),
            ));
        }

        let mut updated_manifest = on_disk_manifest.clone();
        let mut new_entries = Vec::with_capacity(self.segments.len());
        let mut obsolete_to_unlink = Vec::new();
        let mut old_boundary_to_unlink: Option<String> = None;
        let mut created_boundary_file: Option<String> = None;
        let mut quarantined_files = Vec::new();

        for (seg_meta, m_entry) in self.segments.iter().zip(on_disk_manifest.segments.iter()) {
            if seg_meta.end_lsn <= compact_before_lsn {
                // Verify segment identity and preserve any active segment whose on-disk
                // length exceeds its manifest-committed prefix into `quarantine/` BEFORE
                // committing the manifest or unlinking the file.
                let vf = open_verified_regular_file(&seg_meta.path)?;
                if vf.dev != seg_meta.dev || vf.ino != seg_meta.ino {
                    return Err(WalError::new(
                        ErrorCode::ESegChangedSinceOpen,
                        format!(
                            "segment '{}' (seq={}) changed identity since open",
                            seg_meta.filename, seg_meta.seq
                        ),
                    ));
                }
                match seg_meta.state {
                    SegmentState::Sealed => {
                        if vf.len != seg_meta.file_bytes {
                            return Err(WalError::new(
                                ErrorCode::ESegChangedSinceOpen,
                                format!(
                                    "sealed segment '{}' (seq={}) length {} != opened {}",
                                    seg_meta.filename, seg_meta.seq, vf.len, seg_meta.file_bytes
                                ),
                            ));
                        }
                    }
                    SegmentState::Active => {
                        if vf.len < seg_meta.file_bytes {
                            return Err(WalError::new(
                                ErrorCode::ESegChangedSinceOpen,
                                format!(
                                    "active segment '{}' (seq={}) length {} < committed {}",
                                    seg_meta.filename, seg_meta.seq, vf.len, seg_meta.file_bytes
                                ),
                            ));
                        }
                        if vf.len > seg_meta.file_bytes {
                            let preserved_name = format!("{}.dropped-tail", seg_meta.filename);
                            let qrel = preserve_file_in_quarantine(
                                &self.dir,
                                &seg_meta.path,
                                &preserved_name,
                            )?;
                            quarantined_files.push(qrel);
                        }
                    }
                }
                obsolete_to_unlink.push(seg_meta.filename.clone());
                continue;
            }
            if mode == CompactionMode::RewriteBoundary
                && seg_meta.base_lsn < compact_before_lsn
                && compact_before_lsn < seg_meta.end_lsn
            {
                let allocated_seq = updated_manifest.next_seq;
                if allocated_seq == 0 || allocated_seq > MAX_SEGMENT_SEQ {
                    return Err(WalError::new(
                        ErrorCode::ESegLsnOverflow,
                        format!(
                            "segment sequence allocator {allocated_seq} exceeds max {MAX_SEGMENT_SEQ}"
                        ),
                    ));
                }
                let updated_next_seq = allocated_seq.checked_add(1).ok_or_else(|| {
                    WalError::new(ErrorCode::ESegLsnOverflow, "next_seq overflow")
                })?;
                let new_filename = format_segment_filename(allocated_seq, compact_before_lsn)?;
                let expected_keep = seg_meta.end_lsn - compact_before_lsn;

                let (new_entry, maybe_quarantined) = rewrite_boundary_segment(
                    &self.dir,
                    seg_meta,
                    allocated_seq,
                    compact_before_lsn,
                    expected_keep,
                    &new_filename,
                    &self.schema,
                    self.mode,
                    self.limits,
                )?;
                if let Some(qrel) = maybe_quarantined {
                    quarantined_files.push(qrel);
                }

                updated_manifest.next_seq = updated_next_seq;
                new_entries.push(new_entry);
                old_boundary_to_unlink = Some(seg_meta.filename.clone());
                created_boundary_file = Some(new_filename);
                continue;
            }
            new_entries.push(m_entry.clone());
        }

        updated_manifest.segments = new_entries;
        updated_manifest.epoch = updated_manifest
            .epoch
            .checked_add(1)
            .ok_or_else(|| WalError::new(ErrorCode::ESegLsnOverflow, "manifest epoch overflow"))?;
        // next_lsn strictly preserved unchanged even if updated_manifest.segments is empty!
        updated_manifest.next_lsn = on_disk_manifest.next_lsn;

        // Single atomic commit point
        commit_manifest_atomic(&self.dir, &updated_manifest)?;

        // Unlink obsolete prefix segments in ascending base_lsn order, then S_old
        let mut removed_files = Vec::new();
        for fname in &obsolete_to_unlink {
            let p = self.dir.join(fname);
            fs::remove_file(&p).map_err(|e| {
                WalError::new(
                    ErrorCode::EIoWrite,
                    format!("failed unlinking obsolete segment '{fname}': {e}"),
                )
            })?;
            removed_files.push(fname.clone());
        }
        if let Some(ref old_name) = old_boundary_to_unlink {
            let p = self.dir.join(old_name);
            fs::remove_file(&p).map_err(|e| {
                WalError::new(
                    ErrorCode::EIoWrite,
                    format!("failed unlinking replaced boundary segment '{old_name}': {e}"),
                )
            })?;
            removed_files.push(old_name.clone());
        }
        fsync_dir(&self.dir)?;

        drop(lock);

        let fresh = SegmentSet::open(
            &self.dir,
            &self.schema,
            self.mode,
            self.limits,
            self.index_stride,
        )?;
        let report = CompactionReport {
            dry_run: false,
            applied: true,
            new_epoch: fresh.epoch(),
            new_first_lsn: fresh.first_lsn(),
            next_lsn: fresh.next_lsn(),
            removed_files,
            created_boundary_file,
            quarantined_files,
            plan,
        };
        Ok((fresh, report))
    }
}

#[allow(clippy::too_many_arguments)]
fn rewrite_boundary_segment(
    dir: &Path,
    s_old: &SegmentMeta,
    allocated_seq: u64,
    compact_before_lsn: u64,
    expected_keep: u64,
    new_filename: &str,
    schema: &Schema,
    mode: RecoveryMode,
    limits: StreamingLimits,
) -> Result<(ManifestSegmentEntry, Option<String>), WalError> {
    let vf = open_verified_regular_file(&s_old.path)?;
    if vf.dev != s_old.dev || vf.ino != s_old.ino {
        return Err(WalError::new(
            ErrorCode::ESegChangedSinceOpen,
            format!(
                "boundary segment '{}' (seq={}) changed identity since open",
                s_old.filename, s_old.seq
            ),
        ));
    }
    let on_disk_len = vf.len;
    let len_ok = match s_old.state {
        SegmentState::Sealed => on_disk_len == s_old.file_bytes,
        SegmentState::Active => on_disk_len >= s_old.file_bytes,
    };
    if !len_ok {
        return Err(WalError::new(
            ErrorCode::ESegChangedSinceOpen,
            format!(
                "boundary segment '{}' (seq={}) length changed since open",
                s_old.filename, s_old.seq
            ),
        ));
    }

    let tee = CrcTeeReader::new(vf.file.take(s_old.file_bytes));
    let mut stream = WalRecordStream::new(tee, schema, mode, limits)?;
    let mut encoder = WalEncoder::from_schema(schema);

    let mut cur_lsn = s_old.base_lsn;
    let mut kept_count = 0u64;
    while let Some(rec) = stream.next_borrowed_record()? {
        if cur_lsn >= compact_before_lsn {
            let owned = rec.into_owned();
            let input = RecordInput {
                record_name: owned.record_name,
                fields: owned.fields,
            };
            let logical = encode_logical_record(schema, &input)?;
            encoder.push_logical_record(&logical)?;
            kept_count += 1;
        }
        cur_lsn = cur_lsn.checked_add(1).ok_or_else(|| {
            WalError::new(ErrorCode::ESegLsnOverflow, "LSN overflow during compaction")
        })?;
    }

    let summary = stream.summary().cloned();
    let (old_crc, old_bytes) = stream.into_inner().finalize();
    if old_bytes != s_old.file_bytes
        || old_crc != s_old.crc32c
        || summary.as_ref().map(|s| s.classification) != Some(RecoveryClassification::Clean)
        || kept_count != expected_keep
    {
        return Err(WalError::new(
            ErrorCode::ESegChangedSinceOpen,
            format!(
                "boundary segment '{}' (seq={}) failed verification during rewrite",
                s_old.filename, s_old.seq
            ),
        ));
    }

    // If the active boundary segment holds bytes beyond its manifest-committed prefix,
    // preserve the full original file inside `quarantine/` before staging & replacing it.
    let quarantined = if s_old.state == SegmentState::Active && on_disk_len > s_old.file_bytes {
        let preserved_name = format!("{}.dropped-tail", s_old.filename);
        Some(preserve_file_in_quarantine(
            dir,
            &s_old.path,
            &preserved_name,
        )?)
    } else {
        None
    };

    let new_bytes = encoder.finish();
    let (tmp_path, mut tmp_file) = create_unique_temp_file(dir, ".compact-tmp")?;
    let write_res = (|| -> io::Result<()> {
        tmp_file.write_all(&new_bytes)?;
        tmp_file.flush()?;
        tmp_file.sync_all()?;
        Ok(())
    })();
    drop(tmp_file);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(WalError::new(
            ErrorCode::EIoWrite,
            format!(
                "failed writing compaction staging file '{}': {e}",
                tmp_path.display()
            ),
        ));
    }

    // Re-open & verify staged boundary file before renaming into place
    let staged_vf = match open_verified_regular_file(&tmp_path) {
        Ok(v) => v,
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
    };
    let verify_res = (|| -> Result<u32, WalError> {
        if staged_vf.len != new_bytes.len() as u64 {
            return Err(WalError::new(
                ErrorCode::EIoWrite,
                "staged boundary file length mismatch",
            ));
        }
        let staged_tee = CrcTeeReader::new(staged_vf.file);
        let mut staged_stream =
            WalRecordStream::new(staged_tee, schema, RecoveryMode::Strict, limits)?;
        let mut verified_recs = 0u64;
        while staged_stream.next_borrowed_record()?.is_some() {
            verified_recs += 1;
        }
        let sum = staged_stream.summary().cloned();
        let (staged_crc, staged_bytes) = staged_stream.into_inner().finalize();
        if staged_bytes != new_bytes.len() as u64
            || verified_recs != expected_keep
            || sum.as_ref().map(|s| s.classification) != Some(RecoveryClassification::Clean)
        {
            return Err(WalError::new(
                ErrorCode::EIoWrite,
                "staged boundary file failed post-write verification",
            ));
        }
        Ok(staged_crc)
    })();

    let new_crc = match verify_res {
        Ok(c) => c,
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
    };

    let dest_path = dir.join(new_filename);
    if let Err(e) = fs::rename(&tmp_path, &dest_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(WalError::new(
            ErrorCode::EIoWrite,
            format!("failed renaming staged boundary file to '{new_filename}': {e}"),
        ));
    }
    fsync_dir(dir)?;

    Ok((
        ManifestSegmentEntry {
            seq: allocated_seq,
            base_lsn: compact_before_lsn,
            record_count: expected_keep,
            file_bytes: new_bytes.len() as u64,
            crc32c: new_crc,
            state: s_old.state,
            filename: new_filename.to_string(),
        },
        quarantined,
    ))
}

fn inspect_single_manifested_segment(
    dir: &Path,
    entry: &ManifestSegmentEntry,
    is_final: bool,
    schema: &Schema,
    mode: RecoveryMode,
    limits: StreamingLimits,
) -> SegmentInspectionEntry {
    let mut seg_findings = Vec::new();
    let path = dir.join(&entry.filename);

    let vf = match open_manifested_segment_file(&path, entry.seq, &entry.filename) {
        Ok(v) => v,
        Err(err) => {
            seg_findings.push(SegmentFinding {
                code: err.code,
                segment_seq: Some(entry.seq),
                filename: Some(entry.filename.clone()),
                offset: 0,
                block: 0,
                block_offset: 0,
                detail: err.detail,
                stored_masked_crc: None,
                expected_masked_crc: None,
                expected_raw_crc: None,
            });
            return SegmentInspectionEntry {
                seq: entry.seq,
                filename: entry.filename.clone(),
                base_lsn: entry.base_lsn,
                expected_record_count: entry.record_count,
                expected_file_bytes: entry.file_bytes,
                expected_crc32c: entry.crc32c,
                state: entry.state,
                on_disk_bytes: None,
                uncommitted_tail_bytes: 0,
                actual_crc32c: None,
                summary: None,
                findings: seg_findings,
            };
        }
    };

    let on_disk_bytes = vf.len;
    let uncommitted_tail_bytes = if entry.state == SegmentState::Active && vf.len > entry.file_bytes
    {
        vf.len - entry.file_bytes
    } else {
        0
    };

    match entry.state {
        SegmentState::Sealed if vf.len != entry.file_bytes => {
            seg_findings.push(SegmentFinding {
                code: ErrorCode::ESegManifestMismatch,
                segment_seq: Some(entry.seq),
                filename: Some(entry.filename.clone()),
                offset: 0,
                block: 0,
                block_offset: 0,
                detail: format!(
                    "sealed segment '{}' (seq={}) on-disk length {} != manifested {}",
                    entry.filename, entry.seq, vf.len, entry.file_bytes
                ),
                stored_masked_crc: None,
                expected_masked_crc: None,
                expected_raw_crc: None,
            });
        }
        SegmentState::Active if vf.len < entry.file_bytes => {
            seg_findings.push(SegmentFinding {
                code: ErrorCode::ESegManifestMismatch,
                segment_seq: Some(entry.seq),
                filename: Some(entry.filename.clone()),
                offset: 0,
                block: 0,
                block_offset: 0,
                detail: format!(
                    "active segment '{}' (seq={}) on-disk length {} < manifested committed prefix {}",
                    entry.filename, entry.seq, vf.len, entry.file_bytes
                ),
                stored_masked_crc: None,
                expected_masked_crc: None,
                expected_raw_crc: None,
            });
        }
        _ => {}
    }

    let read_cap = entry.file_bytes.min(vf.len);
    let tee = CrcTeeReader::new(vf.file.take(read_cap));
    let mut stream = match WalRecordStream::new(tee, schema, mode, limits) {
        Ok(s) => s,
        Err(err) => {
            seg_findings.push(SegmentFinding {
                code: err.code,
                segment_seq: Some(entry.seq),
                filename: Some(entry.filename.clone()),
                offset: 0,
                block: 0,
                block_offset: 0,
                detail: err.detail,
                stored_masked_crc: None,
                expected_masked_crc: None,
                expected_raw_crc: None,
            });
            return SegmentInspectionEntry {
                seq: entry.seq,
                filename: entry.filename.clone(),
                base_lsn: entry.base_lsn,
                expected_record_count: entry.record_count,
                expected_file_bytes: entry.file_bytes,
                expected_crc32c: entry.crc32c,
                state: entry.state,
                on_disk_bytes: Some(on_disk_bytes),
                uncommitted_tail_bytes,
                actual_crc32c: None,
                summary: None,
                findings: seg_findings,
            };
        }
    };

    let mut stream_err = None;
    loop {
        match stream.next_borrowed_record() {
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(e) => {
                stream_err = Some(e);
                break;
            }
        }
    }

    let summary = stream.summary().cloned();
    let (actual_crc, _) = stream.into_inner().finalize();

    if actual_crc != entry.crc32c {
        seg_findings.push(SegmentFinding {
            code: ErrorCode::ESegManifestMismatch,
            segment_seq: Some(entry.seq),
            filename: Some(entry.filename.clone()),
            offset: 0,
            block: 0,
            block_offset: 0,
            detail: format!(
                "segment '{}' (seq={}) CRC-32C mismatch: actual 0x{actual_crc:08x} != manifested 0x{:08x}",
                entry.filename, entry.seq, entry.crc32c
            ),
            stored_masked_crc: None,
            expected_masked_crc: None,
            expected_raw_crc: None,
        });
    }

    if let Some(err) = stream_err {
        let code = if err.classification.is_none() {
            err.code
        } else if !is_final {
            ErrorCode::ESegNonFinalFault
        } else if err.classification == Some(RecoveryClassification::CorruptTail) {
            ErrorCode::ESegFinalCorruptTail
        } else {
            ErrorCode::ESegFinalCorruptInterior
        };
        let (off, blk, boff, sm, em, er) = match err.stop_reason {
            Some(ref sr) => (
                sr.offset,
                sr.block,
                sr.block_offset,
                sr.stored_masked_crc,
                sr.expected_masked_crc,
                sr.expected_raw_crc,
            ),
            None => (0, 0, 0, None, None, None),
        };
        seg_findings.push(SegmentFinding {
            code,
            segment_seq: Some(entry.seq),
            filename: Some(entry.filename.clone()),
            offset: off,
            block: blk,
            block_offset: boff,
            detail: err.detail,
            stored_masked_crc: sm,
            expected_masked_crc: em,
            expected_raw_crc: er,
        });
    } else if let Some(ref sum) = summary {
        if sum.classification != RecoveryClassification::Clean {
            seg_findings.push(SegmentFinding {
                code: if !is_final {
                    ErrorCode::ESegNonFinalFault
                } else {
                    ErrorCode::ESegManifestMismatch
                },
                segment_seq: Some(entry.seq),
                filename: Some(entry.filename.clone()),
                offset: sum.stop_reason.as_ref().map_or(0, |s| s.offset),
                block: sum.stop_reason.as_ref().map_or(0, |s| s.block),
                block_offset: sum.stop_reason.as_ref().map_or(0, |s| s.block_offset),
                detail: format!(
                    "segment '{}' (seq={}) recovered as '{}' instead of clean",
                    entry.filename,
                    entry.seq,
                    sum.classification.as_str()
                ),
                stored_masked_crc: sum.stop_reason.as_ref().and_then(|s| s.stored_masked_crc),
                expected_masked_crc: sum.stop_reason.as_ref().and_then(|s| s.expected_masked_crc),
                expected_raw_crc: sum.stop_reason.as_ref().and_then(|s| s.expected_raw_crc),
            });
        } else if sum.records_recovered as u64 != entry.record_count {
            seg_findings.push(SegmentFinding {
                code: ErrorCode::ESegManifestMismatch,
                segment_seq: Some(entry.seq),
                filename: Some(entry.filename.clone()),
                offset: 0,
                block: 0,
                block_offset: 0,
                detail: format!(
                    "segment '{}' (seq={}) record count {} != manifested {}",
                    entry.filename, entry.seq, sum.records_recovered, entry.record_count
                ),
                stored_masked_crc: None,
                expected_masked_crc: None,
                expected_raw_crc: None,
            });
        }
    }

    SegmentInspectionEntry {
        seq: entry.seq,
        filename: entry.filename.clone(),
        base_lsn: entry.base_lsn,
        expected_record_count: entry.record_count,
        expected_file_bytes: entry.file_bytes,
        expected_crc32c: entry.crc32c,
        state: entry.state,
        on_disk_bytes: Some(on_disk_bytes),
        uncommitted_tail_bytes,
        actual_crc32c: Some(actual_crc),
        summary,
        findings: seg_findings,
    }
}

// =========================================================================
// Fail-Closed Cross-Segment `LsnRecordStream`
// =========================================================================

struct ActiveSeekStream<'s> {
    stream: WalRecordStream<'s, CrcTeeReader<io::Take<File>>>,
    start_offset: usize,
    expected_records_from_checkpoint: u64,
    yielded_from_checkpoint: u64,
    expected_bytes_from_checkpoint: u64,
}

fn open_segment_stream_at<'s>(
    seg: &SegmentMeta,
    schema: &'s Schema,
    mode: RecoveryMode,
    limits: StreamingLimits,
    start_offset: usize,
    checkpoint_local_index: usize,
) -> Result<ActiveSeekStream<'s>, WalError> {
    let mut vf = match open_verified_regular_file(&seg.path) {
        Ok(v) => v,
        Err(e) if e.code == ErrorCode::EIoUnsafeInputPath => return Err(e),
        Err(e) => {
            return Err(WalError::new(
                ErrorCode::ESegChangedSinceOpen,
                format!(
                    "segment '{}' (seq={}) became unavailable since open: {}",
                    seg.filename, seg.seq, e.detail
                ),
            ));
        }
    };

    if vf.dev != seg.dev || vf.ino != seg.ino {
        return Err(WalError::new(
            ErrorCode::ESegChangedSinceOpen,
            format!(
                "segment '{}' (seq={}) changed (dev, ino) since open",
                seg.filename, seg.seq
            ),
        ));
    }

    let len_ok = match seg.state {
        SegmentState::Sealed => vf.len == seg.file_bytes,
        SegmentState::Active => vf.len >= seg.file_bytes,
    };
    if !len_ok {
        return Err(WalError::new(
            ErrorCode::ESegChangedSinceOpen,
            format!(
                "segment '{}' (seq={}) on-disk length {} disagrees with opened size {}",
                seg.filename, seg.seq, vf.len, seg.file_bytes
            ),
        ));
    }

    let start_u64 = start_offset as u64;
    if start_u64 > seg.file_bytes {
        return Err(WalError::new(
            ErrorCode::ESegChangedSinceOpen,
            format!(
                "checkpoint offset {start_offset} exceeds segment '{}' (seq={}) size {}",
                seg.filename, seg.seq, seg.file_bytes
            ),
        ));
    }

    vf.file.seek(SeekFrom::Start(start_u64)).map_err(|e| {
        WalError::new(
            ErrorCode::EIoRead,
            format!(
                "seek failed on segment '{}' (seq={}) at offset {start_offset}: {e}",
                seg.filename, seg.seq
            ),
        )
    })?;

    let remaining_committed = seg.file_bytes - start_u64;
    let tee = CrcTeeReader::new(vf.file.take(remaining_committed));
    let stream = WalRecordStream::from_offset(tee, schema, mode, limits, start_offset)?;
    let expected_records = seg
        .record_count
        .saturating_sub(checkpoint_local_index as u64);

    Ok(ActiveSeekStream {
        stream,
        start_offset,
        expected_records_from_checkpoint: expected_records,
        yielded_from_checkpoint: 0,
        expected_bytes_from_checkpoint: remaining_committed,
    })
}

pub struct LsnRecordStream<'a> {
    set: &'a SegmentSet,
    seg_idx: usize,
    current_lsn: u64,
    current: Option<ActiveSeekStream<'a>>,
    finished: bool,
    poisoned: bool,
}

impl LsnRecordStream<'_> {
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    fn poison(&mut self, err: WalError) -> Option<Result<IndexedRecord, WalError>> {
        self.poisoned = true;
        self.finished = true;
        self.current = None;
        Some(Err(err))
    }
}

impl Iterator for LsnRecordStream<'_> {
    type Item = Result<IndexedRecord, WalError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.poisoned || self.finished {
            return None;
        }

        loop {
            let active = self.current.as_mut()?;
            let seg = &self.set.segments[self.seg_idx];

            match active.stream.next_borrowed_record() {
                Ok(Some(borrowed)) => {
                    active.yielded_from_checkpoint += 1;
                    if active.yielded_from_checkpoint > active.expected_records_from_checkpoint {
                        return self.poison(WalError::new(
                            ErrorCode::ESegChangedSinceOpen,
                            format!(
                                "segment '{}' (seq={}) yielded more records than manifested",
                                seg.filename, seg.seq
                            ),
                        ));
                    }
                    let lsn = self.current_lsn;
                    let next_lsn = match self.current_lsn.checked_add(1) {
                        Some(v) => v,
                        None => {
                            return self.poison(WalError::new(
                                ErrorCode::ESegLsnOverflow,
                                "LSN overflow during LsnRecordStream iteration",
                            ));
                        }
                    };
                    self.current_lsn = next_lsn;
                    return Some(Ok(IndexedRecord {
                        lsn,
                        segment_seq: seg.seq,
                        segment_filename: seg.filename.clone(),
                        record: borrowed.into_owned(),
                    }));
                }
                Err(err) => {
                    // Fail closed immediately: poison stream and NEVER open segment k+1
                    return self.poison(err);
                }
                Ok(None) => {
                    let completed = self.current.take().expect("active stream present");
                    let summary = completed.stream.summary().cloned();
                    let (computed_crc, bytes_read) = completed.stream.into_inner().finalize();

                    let clean_ok = summary
                        .as_ref()
                        .is_some_and(|s| s.classification == RecoveryClassification::Clean);
                    let count_ok = completed.yielded_from_checkpoint
                        == completed.expected_records_from_checkpoint;
                    let file_bytes_ok = summary
                        .as_ref()
                        .is_some_and(|s| s.file_bytes as u64 == seg.file_bytes);
                    let read_bytes_ok = bytes_read == completed.expected_bytes_from_checkpoint;
                    let crc_ok = if completed.start_offset == 0 {
                        computed_crc == seg.crc32c
                    } else {
                        true
                    };

                    if !clean_ok || !count_ok || !file_bytes_ok || !read_bytes_ok || !crc_ok {
                        return self.poison(WalError::new(
                            ErrorCode::ESegChangedSinceOpen,
                            format!(
                                "segment '{}' (seq={}) changed on disk since open (clean={clean_ok}, count={count_ok}, bytes={file_bytes_ok}/{read_bytes_ok}, crc={crc_ok})",
                                seg.filename, seg.seq
                            ),
                        ));
                    }

                    if self.seg_idx + 1 >= self.set.segments.len() {
                        self.finished = true;
                        return None;
                    }

                    self.seg_idx += 1;
                    let next_seg = &self.set.segments[self.seg_idx];
                    match open_segment_stream_at(
                        next_seg,
                        &self.set.schema,
                        self.set.mode,
                        self.set.limits,
                        0,
                        0,
                    ) {
                        Ok(next_active) => {
                            self.current = Some(next_active);
                        }
                        Err(e) => return self.poison(e),
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_unit_temp_dir(tag: &str) -> PathBuf {
        let ctr = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let p =
            std::env::temp_dir().join(format!("wfc-seg-unit-{tag}-{}-{ctr}", std::process::id()));
        fs::create_dir_all(&p).expect("create unit temp dir");
        p
    }

    #[test]
    fn stale_lock_guard_refuses_unavailable_procfs_bad_meta_missing_ns_wrong_host_wrong_boot_and_live_pid(
    ) {
        let dir = make_unit_temp_dir("stale-guard");
        let lock_path = dir.join(LOCK_FILENAME);
        let fake_proc = dir.join("fake_proc");
        fs::create_dir_all(fake_proc.join("self")).expect("create fake proc/self");
        fs::create_dir_all(fake_proc.join("4242")).expect("create live fake pid");

        // 1. Platform without procfs -> refuse
        fs::write(
            &lock_path,
            "pid=999999\nhost=alpha\npid_ns=pid:[111]\ncreated_utc_secs=1\n",
        )
        .unwrap();
        let e1 =
            verify_lock_provably_stale(&lock_path, None, Some("alpha"), Some("pid:[111]"), None)
                .expect_err("must refuse when procfs is None");
        assert_eq!(e1.code, ErrorCode::ESegLocked);

        // 2. Procfs path missing /self -> refuse
        let missing_proc = dir.join("no_proc");
        let e2 = verify_lock_provably_stale(
            &lock_path,
            Some(&missing_proc),
            Some("alpha"),
            Some("pid:[111]"),
            None,
        )
        .expect_err("must refuse when procfs/self missing");
        assert_eq!(e2.code, ErrorCode::ESegLocked);

        // 3. Unparseable / missing host / oversized metadata -> refuse
        fs::write(
            &lock_path,
            "pid=999999\npid_ns=pid:[111]\ncreated_utc_secs=1\n",
        )
        .unwrap();
        let e3 = verify_lock_provably_stale(
            &lock_path,
            Some(&fake_proc),
            Some("alpha"),
            Some("pid:[111]"),
            None,
        )
        .expect_err("must refuse lock without host");
        assert_eq!(e3.code, ErrorCode::ESegLocked);

        fs::write(&lock_path, "not-valid-lock-data\n").unwrap();
        let e4 = verify_lock_provably_stale(
            &lock_path,
            Some(&fake_proc),
            Some("alpha"),
            Some("pid:[111]"),
            None,
        )
        .expect_err("must refuse garbage lock");
        assert_eq!(e4.code, ErrorCode::ESegLocked);

        fs::write(&lock_path, vec![b'a'; (MAX_LOCK_FILE_BYTES + 1) as usize]).unwrap();
        let e_big = verify_lock_provably_stale(
            &lock_path,
            Some(&fake_proc),
            Some("alpha"),
            Some("pid:[111]"),
            None,
        )
        .expect_err("must refuse oversized lock file");
        assert_eq!(e_big.code, ErrorCode::ESegLocked);

        // 4. Different hostname -> refuse
        fs::write(
            &lock_path,
            "pid=999999\nhost=other-node\npid_ns=pid:[111]\ncreated_utc_secs=1\n",
        )
        .unwrap();
        let e5 = verify_lock_provably_stale(
            &lock_path,
            Some(&fake_proc),
            Some("alpha"),
            Some("pid:[111]"),
            None,
        )
        .expect_err("must refuse different host");
        assert_eq!(e5.code, ErrorCode::ESegLocked);

        // 5a. Lock missing pid_ns -> refuse when local pid_ns is readable
        fs::write(&lock_path, "pid=999999\nhost=alpha\ncreated_utc_secs=1\n").unwrap();
        let e_no_ns = verify_lock_provably_stale(
            &lock_path,
            Some(&fake_proc),
            Some("alpha"),
            Some("pid:[111]"),
            None,
        )
        .expect_err("must refuse lock missing pid_ns");
        assert_eq!(e_no_ns.code, ErrorCode::ESegLocked);

        // 5b. Unreadable local pid_ns -> refuse
        fs::write(
            &lock_path,
            "pid=999999\nhost=alpha\npid_ns=pid:[111]\ncreated_utc_secs=1\n",
        )
        .unwrap();
        let e_no_local_ns =
            verify_lock_provably_stale(&lock_path, Some(&fake_proc), Some("alpha"), None, None)
                .expect_err("must refuse when local pid_ns is unreadable");
        assert_eq!(e_no_local_ns.code, ErrorCode::ESegLocked);

        // 5c. Different PID namespace -> refuse
        let e6 = verify_lock_provably_stale(
            &lock_path,
            Some(&fake_proc),
            Some("alpha"),
            Some("pid:[222]"),
            None,
        )
        .expect_err("must refuse different pid_ns");
        assert_eq!(e6.code, ErrorCode::ESegLocked);

        // 5d. Different boot_id -> refuse
        fs::write(
            &lock_path,
            "pid=999999\nhost=alpha\npid_ns=pid:[111]\nboot_id=boot-aaa\ncreated_utc_secs=1\n",
        )
        .unwrap();
        let e_boot = verify_lock_provably_stale(
            &lock_path,
            Some(&fake_proc),
            Some("alpha"),
            Some("pid:[111]"),
            Some("boot-bbb"),
        )
        .expect_err("must refuse different boot_id");
        assert_eq!(e_boot.code, ErrorCode::ESegLocked);

        // 6. Live PID -> refuse
        fs::write(
            &lock_path,
            "pid=4242\nhost=alpha\npid_ns=pid:[111]\nboot_id=boot-aaa\ncreated_utc_secs=1\n",
        )
        .unwrap();
        let e7 = verify_lock_provably_stale(
            &lock_path,
            Some(&fake_proc),
            Some("alpha"),
            Some("pid:[111]"),
            Some("boot-aaa"),
        )
        .expect_err("must refuse live pid");
        assert_eq!(e7.code, ErrorCode::ESegLocked);

        // 7. Dead PID on same host, same pid_ns, same boot_id with valid procfs -> allowed
        fs::write(
            &lock_path,
            "pid=999999\nhost=alpha\npid_ns=pid:[111]\nboot_id=boot-aaa\ncreated_utc_secs=1\n",
        )
        .unwrap();
        let ok = verify_lock_provably_stale(
            &lock_path,
            Some(&fake_proc),
            Some("alpha"),
            Some("pid:[111]"),
            Some("boot-aaa"),
        )
        .expect("dead pid on same host, pid_ns, and boot_id should be provably stale");
        assert_eq!(ok.pid, 999999);
        assert_eq!(ok.host, "alpha");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_lock_break_race_and_drop_ownership_are_mutually_exclusive() {
        use std::sync::{Arc, Barrier};
        use std::thread;

        let host = local_lock_hostname().expect("local host");
        let ns = local_lock_pid_namespace().expect("local pid_ns on Linux");
        let boot = local_lock_boot_id().expect("local boot_id on Linux");
        let stale_payload =
            format!("pid=4194300\nhost={host}\npid_ns={ns}\nboot_id={boot}\ncreated_utc_secs=1\n");

        // Race 1: Breaker B verifies stale lock and pauses BEFORE claiming; Breaker A completes
        // full break & holds the live lock; Breaker B resumes and MUST fail closed without
        // touching A's lock file.
        {
            let dir = make_unit_temp_dir("race-after-verify");
            let lock_path = dir.join(LOCK_FILENAME);
            fs::write(&lock_path, &stale_payload).unwrap();

            let b_verified = Arc::new(Barrier::new(2));
            let a_acquired = Arc::new(Barrier::new(2));

            let dir_b = dir.clone();
            let b_verified_c = Arc::clone(&b_verified);
            let a_acquired_c = Arc::clone(&a_acquired);

            let handle_b = thread::spawn(move || {
                WalSetLock::acquire_with_hooks(
                    &dir_b,
                    true,
                    || {
                        b_verified_c.wait();
                        a_acquired_c.wait();
                    },
                    || {},
                )
            });

            // Wait until B has verified the stale lock and is paused right before claiming
            b_verified.wait();

            // A breaks the stale lock and holds it live
            let lock_a = WalSetLock::acquire(&dir, true).expect("A must acquire stale lock");
            let sm_a = fs::symlink_metadata(&lock_path).unwrap();
            #[cfg(unix)]
            let (dev_a, ino_a) = (sm_a.dev(), sm_a.ino());

            // Release B to resume its break attempt
            a_acquired.wait();
            let res_b = handle_b.join().expect("join B");
            let err_b = match res_b {
                Ok(_) => panic!("B must fail closed after A replaced the stale lock"),
                Err(e) => e,
            };
            assert_eq!(err_b.code, ErrorCode::ESegLocked);

            // A's lock file must remain completely intact on disk
            let sm_after = fs::symlink_metadata(&lock_path).expect("A's lock must still exist");
            #[cfg(unix)]
            assert_eq!((sm_after.dev(), sm_after.ino()), (dev_a, ino_a));

            drop(lock_a);
            assert!(
                !lock_path.exists(),
                "A's Drop must cleanly remove A's own lock"
            );
            let _ = fs::remove_dir_all(&dir);
        }

        // Race 2: Breaker B acquires the break claim and pauses BEFORE atomic rename;
        // Breaker A tries to break concurrently and MUST fail immediately on AlreadyExists.
        {
            let dir = make_unit_temp_dir("race-after-claim");
            let lock_path = dir.join(LOCK_FILENAME);
            fs::write(&lock_path, &stale_payload).unwrap();

            let b_claimed = Arc::new(Barrier::new(2));
            let a_attempted = Arc::new(Barrier::new(2));

            let dir_b = dir.clone();
            let b_claimed_c = Arc::clone(&b_claimed);
            let a_attempted_c = Arc::clone(&a_attempted);

            let handle_b = thread::spawn(move || {
                WalSetLock::acquire_with_hooks(
                    &dir_b,
                    true,
                    || {},
                    || {
                        b_claimed_c.wait();
                        a_attempted_c.wait();
                    },
                )
            });

            b_claimed.wait();
            let err_a = match WalSetLock::acquire(&dir, true) {
                Ok(_) => panic!("A must fail closed while B holds the break claim"),
                Err(e) => e,
            };
            assert_eq!(err_a.code, ErrorCode::ESegLocked);
            a_attempted.wait();

            let lock_b = handle_b
                .join()
                .expect("join B")
                .expect("B must succeed after holding the break claim");
            assert!(lock_path.exists());
            drop(lock_b);
            assert!(!lock_path.exists());
            let _ = fs::remove_dir_all(&dir);
        }

        // Ownership-verified Drop: if `.walset.lock` is replaced by another lock instance,
        // dropping the earlier lock MUST leave the newer lock intact.
        {
            let dir = make_unit_temp_dir("drop-ownership");
            let lock_path = dir.join(LOCK_FILENAME);

            let lock_old = WalSetLock::acquire(&dir, false).expect("acquire old lock");
            // Simulate operator removing old lock file while old holder is still alive
            fs::remove_file(&lock_path).unwrap();
            let lock_new = WalSetLock::acquire(&dir, false).expect("acquire new lock");
            let sm_new = fs::symlink_metadata(&lock_path).unwrap();
            #[cfg(unix)]
            let (dev_new, ino_new) = (sm_new.dev(), sm_new.ino());
            let text_new = fs::read_to_string(&lock_path).unwrap();

            // Dropping old lock MUST NOT delete new lock!
            drop(lock_old);
            let sm_still = fs::symlink_metadata(&lock_path)
                .expect("old lock Drop must NOT unlink a lock it does not own");
            #[cfg(unix)]
            assert_eq!((sm_still.dev(), sm_still.ino()), (dev_new, ino_new));
            assert_eq!(fs::read_to_string(&lock_path).unwrap(), text_new);

            // Dropping new lock DOES remove its own lock
            drop(lock_new);
            assert!(!lock_path.exists());
            let _ = fs::remove_dir_all(&dir);
        }
    }
}
