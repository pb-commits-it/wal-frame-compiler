#![forbid(unsafe_code)]

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

use wal_frame_compiler::codec::encode_logical_record;
use wal_frame_compiler::codegen::emit_rust_codec;
use wal_frame_compiler::diagnostics::{
    analyze_repair_dry_run, diff_segments, write_compaction_report_json, write_diff_report_json,
    write_diff_report_sarif, write_error_sarif, write_inspect_sarif, write_recovery_sarif,
    write_repair_plan_json, write_repair_plan_sarif, write_segment_set_json,
    write_segment_set_sarif, RepairPlan,
};
use wal_frame_compiler::error::{ErrorCode, WalError};
use wal_frame_compiler::framing::{
    inspect_segment_stream, is_valid_block_size, FrameInspection, WalEncoder, MAX_SEGMENT_HARD_CAP,
};
use wal_frame_compiler::json_io::{
    parse_ndjson_record_line, read_bounded_line_str, write_error_json, write_fields_object_json,
    write_inspect_entry_json, write_json_str, write_recovery_ndjson, write_recovery_report_json,
    write_validate_schema_json,
};
use wal_frame_compiler::recovery::{
    recover_segment, RecoveryClassification, RecoveryMode, MAX_DECODED_FIELDS_PER_SEGMENT,
    MAX_RECORDS_PER_SEGMENT,
};
use wal_frame_compiler::schema::{
    canonical_schema_text, parse_and_validate_schema_bytes, Schema, MAX_SCHEMA_BYTES,
};
use wal_frame_compiler::segment_set::{CompactionMode, SegmentSet, DEFAULT_INDEX_STRIDE};
use wal_frame_compiler::streaming::StreamingLimits;

const STREAM_BUF_BYTES: usize = 65_536;
static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

const HELP_TEXT: &str = "\
wal-frame-compiler — Offline CRC32C-framed binary WAL schema compiler & recovery CLI

USAGE:
  wal-frame-compiler validate-schema --schema <PATH|-> [--format text|json]
  wal-frame-compiler emit-rust       --schema <PATH|-> [--out <PATH|->]
  wal-frame-compiler encode          --schema <PATH|-> --input <PATH|-> --out <PATH|->
  wal-frame-compiler recover         --schema <PATH|-> --input <PATH|->
                                     [--mode strict|tolerate-corrupt-tail]
                                     [--truncate-out <PATH>] [--format ndjson|json|text|sarif]
  wal-frame-compiler inspect         --input <PATH|-> --block-size <N>
                                     [--format text|json|sarif]
  wal-frame-compiler repair-dry-run  --schema <PATH|-> --input <PATH|->
                                     [--mode strict|tolerate-corrupt-tail]
                                     [--format text|json|sarif]
  wal-frame-compiler diff            --schema <PATH|-> --left <PATH|-> --right <PATH|->
                                     [--mode strict|tolerate-corrupt-tail] [--logical-only]
                                     [--format text|json|sarif]
  wal-frame-compiler segments inspect --schema <PATH|-> --dir <DIR>
                                     [--mode strict|tolerate-corrupt-tail]
                                     [--format text|json|sarif]
  wal-frame-compiler segments seek   --schema <PATH|-> --dir <DIR> --lsn <U64>
                                     [--limit <N>] [--format ndjson|json|text]
  wal-frame-compiler segments compact --schema <PATH|-> --dir <DIR> --before-lsn <U64>
                                     [--mode full-segments|rewrite-boundary]
                                     [--dry-run|--apply] [--break-stale-lock]
                                     [--format text|json]

INTEGRITY & RECOVERY NOTES:
  - Castagnoli CRC-32C (RocksDB masked) with physical and logical recovery checks detects
    all single-bit flips of type, payload, CRC, and trailer bytes, and other corruptions
    except with probability ~2^-32; block-exceeding lengths never masquerade as
    TORN_PAYLOAD_EOF (physical block-bounds check precedes EOF truncation check).
  - --mode tolerate-corrupt-tail modifies only the CRC-32C verification step (CRC mismatch
    with no trailing non-zero bytes -> torn_tail). This applies to the last non-zero block
    (the final block, or any block followed only by zero bytes, e.g., preallocated zero
    blocks).
  - Interior corruption fails closed (exit 11) in every mode.
  - repair-dry-run is strictly read-only and refuses repair on corrupt_tail (exit 10)
    and corrupt_interior (exit 11) in both strict and tolerate-corrupt-tail modes.
  - segments compact defaults to dry-run; pass --apply to mutate the WAL set.
";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputFormat {
    Text,
    Json,
    Ndjson,
    Sarif,
}

fn validate_path_str(p: &str) -> Result<(), WalError> {
    if p.is_empty() || p.as_bytes().contains(&0u8) {
        return Err(WalError::new(
            ErrorCode::EIoInvalidPath,
            "path must be non-empty and contain no NUL bytes",
        ));
    }
    Ok(())
}

fn canonical_path_for_alias_check(path: &Path) -> Option<PathBuf> {
    if let Ok(c) = fs::canonicalize(path) {
        return Some(c);
    }
    let file_name = path.file_name()?;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let canon_parent = fs::canonicalize(parent).ok()?;
    Some(canon_parent.join(file_name))
}

fn check_output_path_safety(out_str: &str, input_paths: &[&str]) -> Result<(), WalError> {
    validate_path_str(out_str)?;
    if out_str == "-" {
        return Ok(());
    }
    let out_path = Path::new(out_str);

    // Check symlink / non-regular target via symlink_metadata
    let out_meta = match fs::symlink_metadata(out_path) {
        Ok(m) => {
            if m.file_type().is_symlink() || !m.file_type().is_file() {
                return Err(WalError::new(
                    ErrorCode::EIoUnsafeOutputPath,
                    format!(
                        "refusing to write to symlink or non-regular path '{}'",
                        out_path.display()
                    ),
                ));
            }
            Some(m)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err(WalError::new(
                ErrorCode::EIoUnsafeOutputPath,
                format!("cannot inspect output path '{}': {e}", out_path.display()),
            ));
        }
    };

    let out_canon = canonical_path_for_alias_check(out_path);

    // Refuse overwriting any input file (same path, canonical path, or same Unix (dev, ino))
    for &in_str in input_paths {
        if in_str == "-" {
            continue;
        }
        if in_str == out_str {
            return Err(WalError::new(
                ErrorCode::EIoUnsafeOutputPath,
                format!("output path '{out_str}' aliases input path '{in_str}'"),
            ));
        }
        let in_path = Path::new(in_str);
        if let (Some(oc), Some(ic)) = (&out_canon, canonical_path_for_alias_check(in_path)) {
            if oc == &ic {
                return Err(WalError::new(
                    ErrorCode::EIoUnsafeOutputPath,
                    format!("output path '{out_str}' resolves to input path '{in_str}'"),
                ));
            }
        }
        #[cfg(unix)]
        if let (Some(om), Ok(im)) = (&out_meta, fs::metadata(in_path)) {
            if om.dev() == im.dev() && om.ino() == im.ino() {
                return Err(WalError::new(
                    ErrorCode::EIoUnsafeOutputPath,
                    format!("output path '{out_str}' shares (dev, ino) with input '{in_str}'"),
                ));
            }
        }
    }

    Ok(())
}

/// Capped-growth bounded read (`Read::take(limit + 1)` with capacity strictly <= `limit + 1`).
fn read_bounded<R: Read>(
    reader: R,
    limit: usize,
    too_large_code: ErrorCode,
) -> Result<Vec<u8>, WalError> {
    let cap_plus_one = limit.saturating_add(1);
    let mut limited = reader.take(cap_plus_one as u64);
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; STREAM_BUF_BYTES];

    loop {
        let n = limited
            .read(&mut chunk)
            .map_err(|e| WalError::new(ErrorCode::EIoRead, format!("read failed: {e}")))?;
        if n == 0 {
            break;
        }
        let new_len = buf.len().saturating_add(n);
        if new_len > limit {
            return Err(WalError::new(
                too_large_code,
                format!("input exceeds hard cap of {limit} bytes"),
            ));
        }
        if new_len > buf.capacity() {
            let doubled = buf.capacity().saturating_mul(2).max(4096);
            let target = doubled.max(new_len).min(cap_plus_one);
            buf.reserve_exact(target - buf.len());
        }
        buf.extend_from_slice(&chunk[..n]);
    }

    Ok(buf)
}

fn open_input_regular_file(path_str: &str) -> Result<File, WalError> {
    validate_path_str(path_str)?;
    let path = Path::new(path_str);
    let meta = fs::metadata(path).map_err(|e| {
        WalError::new(
            ErrorCode::EIoRead,
            format!("cannot stat input '{path_str}': {e}"),
        )
    })?;
    if !meta.is_file() {
        return Err(WalError::new(
            ErrorCode::EIoRead,
            format!("input '{path_str}' is not a regular file"),
        ));
    }
    File::open(path).map_err(|e| {
        WalError::new(
            ErrorCode::EIoRead,
            format!("cannot open input '{path_str}': {e}"),
        )
    })
}

fn read_input_bytes(
    path_str: &str,
    limit: usize,
    too_large_code: ErrorCode,
) -> Result<Vec<u8>, WalError> {
    validate_path_str(path_str)?;
    if path_str == "-" {
        let stdin = io::stdin();
        read_bounded(stdin.lock(), limit, too_large_code)
    } else {
        let file = open_input_regular_file(path_str)?;
        read_bounded(file, limit, too_large_code)
    }
}

/// Atomic file write via `create_new(true)` sibling temp file + `flush` + `sync_all` + `rename`.
fn write_file_atomic(out_str: &str, bytes: &[u8]) -> Result<(), WalError> {
    let out_path = Path::new(out_str);
    let file_name = out_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| {
            WalError::new(
                ErrorCode::EIoUnsafeOutputPath,
                format!("invalid output file name '{out_str}'"),
            )
        })?;
    let parent = match out_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };

    let pid = std::process::id();
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!("{file_name}.wal-tmp.{pid}.{seq}"));

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|e| {
            WalError::new(
                ErrorCode::EIoWrite,
                format!("cannot create temp file '{}': {e}", tmp_path.display()),
            )
        })?;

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

    if let Err(e) = fs::rename(&tmp_path, out_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(WalError::new(
            ErrorCode::EIoWrite,
            format!(
                "failed atomic rename '{}' -> '{}': {e}",
                tmp_path.display(),
                out_path.display()
            ),
        ));
    }

    Ok(())
}

fn load_schema(schema_path: &str) -> Result<Schema, WalError> {
    let raw = read_input_bytes(schema_path, MAX_SCHEMA_BYTES, ErrorCode::ESchemaTooLarge)?;
    parse_and_validate_schema_bytes(&raw)
}

fn next_arg_val(args: &[String], idx: &mut usize, flag: &str) -> Result<String, WalError> {
    *idx += 1;
    args.get(*idx).cloned().ok_or_else(|| {
        WalError::new(
            ErrorCode::ECliUsage,
            format!("missing value for flag '{flag}'"),
        )
    })
}

const MAX_STDERR_DETAIL_BYTES: usize = 256;
const STDERR_TRUNC_SUFFIX: &str = "...";

fn is_stderr_control(ch: char) -> bool {
    let cp = ch as u32;
    cp < 0x20 || cp == 0x7F || (0x80..=0x9F).contains(&cp)
}

fn sanitize_stderr_text(input: &str, max_bytes: usize) -> String {
    use std::fmt::Write as _;

    let limit_with_suffix = max_bytes.saturating_sub(STDERR_TRUNC_SUFFIX.len());
    let mut out = String::with_capacity(input.len().min(max_bytes));
    let mut trunc_len = 0usize;
    let mut piece = String::with_capacity(10);

    for ch in input.chars() {
        piece.clear();
        if is_stderr_control(ch) {
            let cp = ch as u32;
            if cp < 0x80 {
                let _ = write!(piece, "\\x{cp:02x}");
            } else {
                let _ = write!(piece, "\\u{{{cp:04x}}}");
            }
        } else {
            piece.push(ch);
        }

        if out.len() + piece.len() > max_bytes {
            if max_bytes >= STDERR_TRUNC_SUFFIX.len() {
                out.truncate(trunc_len);
                out.push_str(STDERR_TRUNC_SUFFIX);
            }
            return out;
        }

        out.push_str(&piece);
        if out.len() <= limit_with_suffix {
            trunc_len = out.len();
        }
    }

    out
}

fn format_stderr_error(err: &WalError) -> String {
    let detail = sanitize_stderr_text(&err.detail, MAX_STDERR_DETAIL_BYTES);
    format!("[{}] {}", err.code, detail)
}

fn emit_cli_error(err: &WalError, json_stdout: bool, include_limit_fields: bool) -> ExitCode {
    if json_stdout {
        let stdout = io::stdout();
        let mut out = BufWriter::with_capacity(STREAM_BUF_BYTES, stdout.lock());
        let _ = write_error_json(&mut out, err, include_limit_fields);
        let _ = out.flush();
    }
    let mut stderr = io::stderr().lock();
    let _ = writeln!(stderr, "{}", format_stderr_error(err));
    ExitCode::from(err.code.exit_code())
}

fn cmd_validate_schema(args: &[String]) -> ExitCode {
    let mut schema_path: Option<String> = None;
    let mut format = OutputFormat::Text;
    let mut i = 0usize;

    while i < args.len() {
        match args[i].as_str() {
            "--schema" => match next_arg_val(args, &mut i, "--schema") {
                Ok(v) => schema_path = Some(v),
                Err(e) => return emit_cli_error(&e, format == OutputFormat::Json, false),
            },
            "--format" => match next_arg_val(args, &mut i, "--format") {
                Ok(v) if v == "json" => format = OutputFormat::Json,
                Ok(v) if v == "text" => format = OutputFormat::Text,
                Ok(v) => {
                    return emit_cli_error(
                        &WalError::new(
                            ErrorCode::ECliInvalidArg,
                            format!("invalid --format '{v}' (expected json or text)"),
                        ),
                        false,
                        false,
                    );
                }
                Err(e) => return emit_cli_error(&e, format == OutputFormat::Json, false),
            },
            other => {
                return emit_cli_error(
                    &WalError::new(ErrorCode::ECliUsage, format!("unknown argument '{other}'")),
                    format == OutputFormat::Json,
                    false,
                );
            }
        }
        i += 1;
    }

    let Some(sp) = schema_path else {
        return emit_cli_error(
            &WalError::new(ErrorCode::ECliUsage, "missing required --schema <PATH|->"),
            format == OutputFormat::Json,
            false,
        );
    };

    let schema = match load_schema(&sp) {
        Ok(s) => s,
        Err(e) => return emit_cli_error(&e, format == OutputFormat::Json, false),
    };

    let stdout = io::stdout();
    let mut out = BufWriter::with_capacity(STREAM_BUF_BYTES, stdout.lock());
    let res = match format {
        OutputFormat::Json => write_validate_schema_json(&mut out, &schema),
        OutputFormat::Text | OutputFormat::Ndjson | OutputFormat::Sarif => {
            let canon = canonical_schema_text(&schema);
            writeln!(
                out,
                "schema={} version={} block_size={} max_record_bytes={} max_segment_bytes={} canonical_bytes={} schema_crc32c=0x{:08x} records={}",
                schema.name,
                schema.version,
                schema.block_size,
                schema.max_record_bytes,
                schema.max_segment_bytes,
                canon.len(),
                schema.schema_crc32c,
                schema.records.len()
            )
            .map_err(|e| WalError::new(ErrorCode::EIoWrite, format!("stdout write failed: {e}")))
        }
    };
    if let Err(e) = res.and_then(|()| {
        out.flush()
            .map_err(|e| WalError::new(ErrorCode::EIoWrite, format!("stdout flush failed: {e}")))
    }) {
        return emit_cli_error(&e, false, false);
    }

    ExitCode::SUCCESS
}

fn cmd_emit_rust(args: &[String]) -> ExitCode {
    let mut schema_path: Option<String> = None;
    let mut out_path: String = "-".to_string();
    let mut i = 0usize;

    while i < args.len() {
        match args[i].as_str() {
            "--schema" => match next_arg_val(args, &mut i, "--schema") {
                Ok(v) => schema_path = Some(v),
                Err(e) => return emit_cli_error(&e, false, false),
            },
            "--out" => match next_arg_val(args, &mut i, "--out") {
                Ok(v) => out_path = v,
                Err(e) => return emit_cli_error(&e, false, false),
            },
            other => {
                return emit_cli_error(
                    &WalError::new(ErrorCode::ECliUsage, format!("unknown argument '{other}'")),
                    false,
                    false,
                );
            }
        }
        i += 1;
    }

    let Some(sp) = schema_path else {
        return emit_cli_error(
            &WalError::new(ErrorCode::ECliUsage, "missing required --schema <PATH|->"),
            false,
            false,
        );
    };

    if let Err(e) = check_output_path_safety(&out_path, &[&sp]) {
        return emit_cli_error(&e, false, false);
    }

    let schema = match load_schema(&sp) {
        Ok(s) => s,
        Err(e) => return emit_cli_error(&e, false, false),
    };

    let code = emit_rust_codec(&schema);
    if out_path == "-" {
        let stdout = io::stdout();
        let mut out = BufWriter::with_capacity(STREAM_BUF_BYTES, stdout.lock());
        if let Err(e) = out.write_all(code.as_bytes()).and_then(|()| out.flush()) {
            return emit_cli_error(
                &WalError::new(ErrorCode::EIoWrite, format!("stdout write failed: {e}")),
                false,
                false,
            );
        }
    } else if let Err(e) = write_file_atomic(&out_path, code.as_bytes()) {
        return emit_cli_error(&e, false, false);
    }

    ExitCode::SUCCESS
}

fn encode_stream_from_reader<R: io::BufRead>(
    schema: &Schema,
    reader: &mut R,
    out_path: &str,
) -> Result<Vec<u8>, WalError> {
    let mut encoder = WalEncoder::from_schema(schema);
    let mut line_buf: Vec<u8> = Vec::new();
    let mut rec_count: usize = 0;
    let mut field_count: usize = 0;

    let non_atomic_stdout_mutant = {
        #[cfg(feature = "mutants")]
        {
            wal_frame_compiler::mutant::is_active(
                wal_frame_compiler::mutant::Mutant::SkipEncodeSegmentCapAndStream,
            ) && out_path == "-"
        }
        #[cfg(not(feature = "mutants"))]
        {
            let _ = out_path;
            false
        }
    };
    let mut streamed_so_far: usize = 0;

    while let Some(line) = read_bounded_line_str(reader, &mut line_buf)? {
        let input = parse_ndjson_record_line(schema, line)?;

        if rec_count >= MAX_RECORDS_PER_SEGMENT {
            return Err(WalError::new(
                ErrorCode::EIoTooManyRecords,
                format!("encode record count exceeds cap {MAX_RECORDS_PER_SEGMENT}"),
            ));
        }
        let next_fields = field_count
            .checked_add(input.fields.len())
            .filter(|&n| n <= MAX_DECODED_FIELDS_PER_SEGMENT)
            .ok_or_else(|| {
                WalError::new(
                    ErrorCode::EIoTooManyFields,
                    format!("encode field count exceeds cap {MAX_DECODED_FIELDS_PER_SEGMENT}"),
                )
            })?;

        let payload = encode_logical_record(schema, &input)?;
        encoder.push_logical_record(&payload)?;
        rec_count += 1;
        field_count = next_fields;

        if non_atomic_stdout_mutant {
            let bytes = encoder.as_bytes();
            let mut stdout = io::stdout().lock();
            stdout
                .write_all(&bytes[streamed_so_far..])
                .and_then(|()| stdout.flush())
                .map_err(|e| WalError::new(ErrorCode::EIoWrite, format!("stdout write: {e}")))?;
            streamed_so_far = bytes.len();
        }
    }

    if non_atomic_stdout_mutant {
        return Ok(Vec::new());
    }
    Ok(encoder.finish())
}

fn cmd_encode(args: &[String]) -> ExitCode {
    let mut schema_path: Option<String> = None;
    let mut input_path: Option<String> = None;
    let mut out_path: Option<String> = None;
    let mut i = 0usize;

    while i < args.len() {
        match args[i].as_str() {
            "--schema" => match next_arg_val(args, &mut i, "--schema") {
                Ok(v) => schema_path = Some(v),
                Err(e) => return emit_cli_error(&e, false, false),
            },
            "--input" => match next_arg_val(args, &mut i, "--input") {
                Ok(v) => input_path = Some(v),
                Err(e) => return emit_cli_error(&e, false, false),
            },
            "--out" => match next_arg_val(args, &mut i, "--out") {
                Ok(v) => out_path = Some(v),
                Err(e) => return emit_cli_error(&e, false, false),
            },
            other => {
                return emit_cli_error(
                    &WalError::new(ErrorCode::ECliUsage, format!("unknown argument '{other}'")),
                    false,
                    false,
                );
            }
        }
        i += 1;
    }

    let (Some(sp), Some(ip), Some(op)) = (schema_path, input_path, out_path) else {
        return emit_cli_error(
            &WalError::new(
                ErrorCode::ECliUsage,
                "encode requires --schema <PATH|-> --input <PATH|-> --out <PATH|->",
            ),
            false,
            false,
        );
    };

    if sp == "-" && ip == "-" {
        return emit_cli_error(
            &WalError::new(
                ErrorCode::ECliDuplicateStdin,
                "only one of --schema or --input may read from stdin ('-')",
            ),
            false,
            false,
        );
    }

    if let Err(e) = check_output_path_safety(&op, &[&sp, &ip]) {
        return emit_cli_error(&e, false, false);
    }

    let schema = match load_schema(&sp) {
        Ok(s) => s,
        Err(e) => return emit_cli_error(&e, false, false),
    };

    let segment_res = if ip == "-" {
        let stdin = io::stdin();
        let mut reader = BufReader::with_capacity(STREAM_BUF_BYTES, stdin.lock());
        encode_stream_from_reader(&schema, &mut reader, &op)
    } else {
        match open_input_regular_file(&ip) {
            Ok(file) => {
                let mut reader = BufReader::with_capacity(STREAM_BUF_BYTES, file);
                encode_stream_from_reader(&schema, &mut reader, &op)
            }
            Err(e) => Err(e),
        }
    };

    let segment = match segment_res {
        Ok(seg) => seg,
        Err(e) => return emit_cli_error(&e, false, false),
    };

    if op == "-" {
        if !segment.is_empty() {
            let stdout = io::stdout();
            let mut out = BufWriter::with_capacity(STREAM_BUF_BYTES, stdout.lock());
            if let Err(e) = out.write_all(&segment).and_then(|()| out.flush()) {
                return emit_cli_error(
                    &WalError::new(ErrorCode::EIoWrite, format!("stdout write failed: {e}")),
                    false,
                    false,
                );
            }
        }
    } else if let Err(e) = write_file_atomic(&op, &segment) {
        return emit_cli_error(&e, false, false);
    }

    ExitCode::SUCCESS
}

fn cmd_recover(args: &[String]) -> ExitCode {
    let mut schema_path: Option<String> = None;
    let mut input_path: Option<String> = None;
    let mut mode = RecoveryMode::Strict;
    let mut truncate_out: Option<String> = None;
    let mut format = OutputFormat::Ndjson;
    let mut i = 0usize;

    while i < args.len() {
        match args[i].as_str() {
            "--schema" => match next_arg_val(args, &mut i, "--schema") {
                Ok(v) => schema_path = Some(v),
                Err(e) => return emit_cli_error(&e, format == OutputFormat::Json, true),
            },
            "--input" => match next_arg_val(args, &mut i, "--input") {
                Ok(v) => input_path = Some(v),
                Err(e) => return emit_cli_error(&e, format == OutputFormat::Json, true),
            },
            "--mode" => match next_arg_val(args, &mut i, "--mode") {
                Ok(v) if v == "strict" => mode = RecoveryMode::Strict,
                Ok(v) if v == "tolerate-corrupt-tail" => mode = RecoveryMode::TolerateCorruptTail,
                Ok(v) => {
                    return emit_cli_error(
                        &WalError::new(
                            ErrorCode::ECliInvalidArg,
                            format!(
                                "invalid --mode '{v}' (expected strict or tolerate-corrupt-tail)"
                            ),
                        ),
                        format == OutputFormat::Json,
                        true,
                    );
                }
                Err(e) => return emit_cli_error(&e, format == OutputFormat::Json, true),
            },
            "--truncate-out" => match next_arg_val(args, &mut i, "--truncate-out") {
                Ok(v) => truncate_out = Some(v),
                Err(e) => return emit_cli_error(&e, format == OutputFormat::Json, true),
            },
            "--format" => {
                match next_arg_val(args, &mut i, "--format") {
                    Ok(v) if v == "json" => format = OutputFormat::Json,
                    Ok(v) if v == "ndjson" => format = OutputFormat::Ndjson,
                    Ok(v) if v == "text" => format = OutputFormat::Text,
                    Ok(v) if v == "sarif" => format = OutputFormat::Sarif,
                    Ok(v) => {
                        return emit_cli_error(
                        &WalError::new(
                            ErrorCode::ECliInvalidArg,
                            format!("invalid --format '{v}' (expected json, ndjson, text, or sarif)"),
                        ),
                        false,
                        true,
                    );
                    }
                    Err(e) => return emit_cli_error(&e, format == OutputFormat::Json, true),
                }
            }
            other => {
                return emit_cli_error(
                    &WalError::new(ErrorCode::ECliUsage, format!("unknown argument '{other}'")),
                    format == OutputFormat::Json,
                    true,
                );
            }
        }
        i += 1;
    }

    let is_json = format == OutputFormat::Json;

    let (Some(sp), Some(ip)) = (schema_path, input_path) else {
        return emit_cli_error(
            &WalError::new(
                ErrorCode::ECliUsage,
                "recover requires --schema <PATH|-> --input <PATH|->",
            ),
            is_json,
            true,
        );
    };

    if sp == "-" && ip == "-" {
        return emit_cli_error(
            &WalError::new(
                ErrorCode::ECliDuplicateStdin,
                "only one of --schema or --input may read from stdin ('-')",
            ),
            is_json,
            true,
        );
    }

    if let Some(ref tp) = truncate_out {
        if tp == "-" {
            return emit_cli_error(
                &WalError::new(
                    ErrorCode::EIoUnsafeOutputPath,
                    "--truncate-out must be a file path, not '-'",
                ),
                is_json,
                true,
            );
        }
        if let Err(e) = check_output_path_safety(tp, &[&sp, &ip]) {
            return emit_cli_error(&e, is_json, true);
        }
    }

    let schema = match load_schema(&sp) {
        Ok(s) => s,
        Err(e) => return emit_cli_error(&e, is_json, true),
    };

    let wal = match read_input_bytes(&ip, schema.max_segment_bytes, ErrorCode::EIoSegmentTooLarge) {
        Ok(b) => b,
        Err(e) => {
            if format == OutputFormat::Sarif {
                let stdout = io::stdout();
                let mut out = BufWriter::with_capacity(STREAM_BUF_BYTES, stdout.lock());
                let _ = write_error_sarif(&mut out, &e, &ip);
                let _ = out.flush();
            }
            return emit_cli_error(&e, is_json, true);
        }
    };

    let report = match recover_segment(&schema, &wal, mode) {
        Ok(r) => r,
        Err(e) => {
            if format == OutputFormat::Sarif {
                let stdout = io::stdout();
                let mut out = BufWriter::with_capacity(STREAM_BUF_BYTES, stdout.lock());
                let _ = write_error_sarif(&mut out, &e, &ip);
                let _ = out.flush();
            }
            return emit_cli_error(&e, is_json, true);
        }
    };

    // Write --truncate-out ONLY on Clean or TornTail (never on CorruptTail/CorruptInterior/exit 2)
    if let Some(ref tp) = truncate_out {
        if matches!(
            report.classification,
            RecoveryClassification::Clean | RecoveryClassification::TornTail
        ) {
            if let Err(e) = write_file_atomic(tp, &wal[..report.clean_prefix_bytes]) {
                return emit_cli_error(&e, is_json, true);
            }
        }
    }

    let stdout = io::stdout();
    let mut out = BufWriter::with_capacity(STREAM_BUF_BYTES, stdout.lock());
    let write_res = match format {
        OutputFormat::Json => write_recovery_report_json(&mut out, &report),
        OutputFormat::Sarif => write_recovery_sarif(&mut out, &report, &ip),
        OutputFormat::Ndjson => {
            if matches!(
                report.classification,
                RecoveryClassification::Clean | RecoveryClassification::TornTail
            ) {
                write_recovery_ndjson(&mut out, &report)
            } else {
                Ok(())
            }
        }
        OutputFormat::Text => writeln!(
            out,
            "classification={} mode={} file_bytes={} clean_prefix_bytes={} records_recovered={} fragments_read={} trailer_zero_bytes={}",
            report.classification.as_str(),
            report.mode.as_str(),
            report.file_bytes,
            report.clean_prefix_bytes,
            report.records.len(),
            report.fragments_read,
            report.trailer_zero_bytes
        )
        .map_err(|e| WalError::new(ErrorCode::EIoWrite, format!("stdout write failed: {e}"))),
    };

    if let Err(e) = write_res.and_then(|()| {
        out.flush()
            .map_err(|e| WalError::new(ErrorCode::EIoWrite, format!("stdout flush failed: {e}")))
    }) {
        return emit_cli_error(&e, false, true);
    }

    if let Some(ref sr) = report.stop_reason {
        let mut stderr = io::stderr().lock();
        let detail = sanitize_stderr_text(&sr.detail, MAX_STDERR_DETAIL_BYTES);
        let _ = writeln!(
            stderr,
            "[{}] {} (offset={}, block={}, block_offset={})",
            sr.code, detail, sr.offset, sr.block, sr.block_offset
        );
    }

    ExitCode::from(report.classification.exit_code())
}

fn cmd_inspect(args: &[String]) -> ExitCode {
    let mut input_path: Option<String> = None;
    let mut block_size_opt: Option<usize> = None;
    let mut format = OutputFormat::Text;
    let mut i = 0usize;

    while i < args.len() {
        match args[i].as_str() {
            "--input" => match next_arg_val(args, &mut i, "--input") {
                Ok(v) => input_path = Some(v),
                Err(e) => return emit_cli_error(&e, false, false),
            },
            "--block-size" => match next_arg_val(args, &mut i, "--block-size") {
                Ok(v) => match v.parse::<usize>() {
                    Ok(n) if is_valid_block_size(n) => block_size_opt = Some(n),
                    _ => {
                        return emit_cli_error(
                            &WalError::new(
                                ErrorCode::ECliInvalidArg,
                                format!(
                                    "invalid --block-size '{v}' (must be power of two in 32..=65536)"
                                ),
                            ),
                            false,
                            false,
                        );
                    }
                },
                Err(e) => return emit_cli_error(&e, false, false),
            },
            "--format" => match next_arg_val(args, &mut i, "--format") {
                Ok(v) if v == "json" => format = OutputFormat::Json,
                Ok(v) if v == "text" => format = OutputFormat::Text,
                Ok(v) if v == "sarif" => format = OutputFormat::Sarif,
                Ok(v) => {
                    return emit_cli_error(
                        &WalError::new(
                            ErrorCode::ECliInvalidArg,
                            format!("invalid --format '{v}' (expected json, text, or sarif)"),
                        ),
                        false,
                        false,
                    );
                }
                Err(e) => return emit_cli_error(&e, false, false),
            },
            other => {
                return emit_cli_error(
                    &WalError::new(ErrorCode::ECliUsage, format!("unknown argument '{other}'")),
                    false,
                    false,
                );
            }
        }
        i += 1;
    }

    let (Some(ip), Some(bs)) = (input_path, block_size_opt) else {
        return emit_cli_error(
            &WalError::new(
                ErrorCode::ECliUsage,
                "inspect requires --input <PATH|-> --block-size <N>",
            ),
            false,
            false,
        );
    };

    if format == OutputFormat::Sarif {
        let stdout = io::stdout();
        let mut out = BufWriter::with_capacity(STREAM_BUF_BYTES, stdout.lock());
        let res = if ip == "-" {
            let stdin = io::stdin();
            write_inspect_sarif(&mut out, stdin.lock(), bs, MAX_SEGMENT_HARD_CAP, &ip)
        } else {
            match open_input_regular_file(&ip) {
                Ok(file) => {
                    let reader = BufReader::with_capacity(STREAM_BUF_BYTES, file);
                    write_inspect_sarif(&mut out, reader, bs, MAX_SEGMENT_HARD_CAP, &ip)
                }
                Err(e) => Err(e),
            }
        };
        if let Err(e) = res.and_then(|()| {
            out.flush().map_err(|e| {
                WalError::new(ErrorCode::EIoWrite, format!("stdout flush failed: {e}"))
            })
        }) {
            return emit_cli_error(&e, false, false);
        }
        return ExitCode::SUCCESS;
    }

    let wal = match read_input_bytes(&ip, MAX_SEGMENT_HARD_CAP, ErrorCode::EIoSegmentTooLarge) {
        Ok(b) => b,
        Err(e) => return emit_cli_error(&e, false, false),
    };

    let stdout = io::stdout();
    let mut out = BufWriter::with_capacity(STREAM_BUF_BYTES, stdout.lock());

    let stream_res: Result<(), WalError> = match format {
        OutputFormat::Sarif => unreachable!("handled above"),
        OutputFormat::Json => {
            if let Err(e) = write!(
                out,
                "{{\"file_bytes\":{},\"block_size\":{bs},\"entries\":[",
                wal.len()
            ) {
                Err(WalError::new(
                    ErrorCode::EIoWrite,
                    format!("stdout write failed: {e}"),
                ))
            } else {
                let mut first = true;
                let inner = inspect_segment_stream(&wal, bs, |entry| {
                    if !first {
                        out.write_all(b",").map_err(|e| {
                            WalError::new(ErrorCode::EIoWrite, format!("stdout write failed: {e}"))
                        })?;
                    }
                    first = false;
                    write_inspect_entry_json(&mut out, &entry)
                });
                inner.and_then(|()| {
                    out.write_all(b"]}\n").map_err(|e| {
                        WalError::new(ErrorCode::EIoWrite, format!("stdout write failed: {e}"))
                    })
                })
            }
        }
        OutputFormat::Text | OutputFormat::Ndjson => inspect_segment_stream(&wal, bs, |entry| {
            let res = match entry {
                FrameInspection::Fragment {
                    offset,
                    block,
                    block_offset,
                    fragment_type,
                    length,
                    stored_masked_crc,
                    computed_masked_crc,
                    crc_ok,
                    ..
                } => writeln!(
                    out,
                    "offset={offset} blk={block}:{block_offset} FRAG type={} len={length} stored=0x{stored_masked_crc:08x} computed=0x{computed_masked_crc:08x} crc_ok={crc_ok}",
                    fragment_type.as_str()
                ),
                FrameInspection::Trailer {
                    offset,
                    block,
                    block_offset,
                    length,
                    all_zero,
                    partial_eof,
                } => writeln!(
                    out,
                    "offset={offset} blk={block}:{block_offset} TRAILER len={length} all_zero={all_zero} partial_eof={partial_eof}"
                ),
                FrameInspection::TruncatedHeader {
                    offset,
                    block,
                    block_offset,
                    available_bytes,
                } => writeln!(
                    out,
                    "offset={offset} blk={block}:{block_offset} TRUNCATED_HEADER avail={available_bytes}"
                ),
                FrameInspection::TruncatedPayload {
                    offset,
                    block,
                    block_offset,
                    raw_type,
                    declared_length,
                    available_bytes,
                } => writeln!(
                    out,
                    "offset={offset} blk={block}:{block_offset} TRUNCATED_PAYLOAD type={raw_type} declared={declared_length} avail={available_bytes}"
                ),
                FrameInspection::Anomaly {
                    kind,
                    offset,
                    block,
                    block_offset,
                    raw_type,
                    length,
                    ..
                } => writeln!(
                    out,
                    "offset={offset} blk={block}:{block_offset} ANOMALY kind={} raw_type={raw_type} len={length}",
                    kind.as_str()
                ),
            };
            res.map_err(|e| WalError::new(ErrorCode::EIoWrite, format!("stdout write failed: {e}")))
        }),
    };

    if let Err(e) = stream_res.and_then(|()| {
        out.flush()
            .map_err(|e| WalError::new(ErrorCode::EIoWrite, format!("stdout flush failed: {e}")))
    }) {
        return emit_cli_error(&e, false, false);
    }

    ExitCode::SUCCESS
}

fn cmd_repair_dry_run(args: &[String]) -> ExitCode {
    let mut schema_path: Option<String> = None;
    let mut input_path: Option<String> = None;
    let mut mode = RecoveryMode::Strict;
    let mut format = OutputFormat::Text;
    let mut i = 0usize;

    while i < args.len() {
        match args[i].as_str() {
            "--schema" => match next_arg_val(args, &mut i, "--schema") {
                Ok(v) => schema_path = Some(v),
                Err(e) => return emit_cli_error(&e, format == OutputFormat::Json, true),
            },
            "--input" => match next_arg_val(args, &mut i, "--input") {
                Ok(v) => input_path = Some(v),
                Err(e) => return emit_cli_error(&e, format == OutputFormat::Json, true),
            },
            "--mode" => match next_arg_val(args, &mut i, "--mode") {
                Ok(v) if v == "strict" => mode = RecoveryMode::Strict,
                Ok(v) if v == "tolerate-corrupt-tail" => mode = RecoveryMode::TolerateCorruptTail,
                Ok(v) => {
                    return emit_cli_error(
                        &WalError::new(
                            ErrorCode::ECliInvalidArg,
                            format!(
                                "invalid --mode '{v}' (expected strict or tolerate-corrupt-tail)"
                            ),
                        ),
                        format == OutputFormat::Json,
                        true,
                    );
                }
                Err(e) => return emit_cli_error(&e, format == OutputFormat::Json, true),
            },
            "--format" => match next_arg_val(args, &mut i, "--format") {
                Ok(v) if v == "text" => format = OutputFormat::Text,
                Ok(v) if v == "json" => format = OutputFormat::Json,
                Ok(v) if v == "sarif" => format = OutputFormat::Sarif,
                Ok(v) => {
                    return emit_cli_error(
                        &WalError::new(
                            ErrorCode::ECliInvalidArg,
                            format!("invalid --format '{v}' (expected text, json, or sarif)"),
                        ),
                        false,
                        true,
                    );
                }
                Err(e) => return emit_cli_error(&e, format == OutputFormat::Json, true),
            },
            other => {
                return emit_cli_error(
                    &WalError::new(ErrorCode::ECliUsage, format!("unknown argument '{other}'")),
                    format == OutputFormat::Json,
                    true,
                );
            }
        }
        i += 1;
    }

    let is_json = format == OutputFormat::Json;
    let (Some(sp), Some(ip)) = (schema_path, input_path) else {
        return emit_cli_error(
            &WalError::new(
                ErrorCode::ECliUsage,
                "repair-dry-run requires --schema <PATH|-> --input <PATH|->",
            ),
            is_json,
            true,
        );
    };

    if sp == "-" && ip == "-" {
        return emit_cli_error(
            &WalError::new(
                ErrorCode::ECliDuplicateStdin,
                "only one of --schema or --input may read from stdin ('-')",
            ),
            is_json,
            true,
        );
    }

    let schema = match load_schema(&sp) {
        Ok(s) => s,
        Err(e) => return emit_cli_error(&e, is_json, true),
    };

    let plan = match read_input_bytes(&ip, schema.max_segment_bytes, ErrorCode::EIoSegmentTooLarge)
    {
        Ok(wal) => analyze_repair_dry_run(&schema, &wal, mode),
        Err(err) if err.code == ErrorCode::EIoSegmentTooLarge => {
            RepairPlan::refused_for_error(mode, schema.max_segment_bytes.saturating_add(1), &err)
        }
        Err(err) => return emit_cli_error(&err, is_json, true),
    };

    let stdout = io::stdout();
    let mut out = BufWriter::with_capacity(STREAM_BUF_BYTES, stdout.lock());
    let write_res = match format {
        OutputFormat::Json => write_repair_plan_json(&mut out, &plan),
        OutputFormat::Sarif => write_repair_plan_sarif(&mut out, &plan, &ip),
        OutputFormat::Text | OutputFormat::Ndjson => writeln!(
            out,
            "action={} exit_code={} classification={} mode={} original_bytes={} clean_prefix_bytes={} dropped_bytes={} records_preserved={} post_repair_verified={}",
            plan.action.as_str(),
            plan.exit_code,
            plan.classification
                .map_or("none", RecoveryClassification::as_str),
            plan.mode.as_str(),
            plan.original_bytes,
            plan.clean_prefix_bytes,
            plan.dropped_bytes,
            plan.records_preserved,
            plan.post_repair_verified
        )
        .map_err(|e| WalError::new(ErrorCode::EIoWrite, format!("stdout write failed: {e}"))),
    };
    if let Err(e) = write_res.and_then(|()| {
        out.flush()
            .map_err(|e| WalError::new(ErrorCode::EIoWrite, format!("stdout flush failed: {e}")))
    }) {
        return emit_cli_error(&e, false, true);
    }

    if let Some(ref sr) = plan.stop_reason {
        let mut stderr = io::stderr().lock();
        let detail = sanitize_stderr_text(&sr.detail, MAX_STDERR_DETAIL_BYTES);
        let _ = writeln!(
            stderr,
            "[{}] {} (offset={}, block={}, block_offset={})",
            sr.code, detail, sr.offset, sr.block, sr.block_offset
        );
    } else if let Some(code) = plan.error_code {
        let mut stderr = io::stderr().lock();
        let detail = sanitize_stderr_text(&plan.detail, MAX_STDERR_DETAIL_BYTES);
        let _ = writeln!(stderr, "[{code}] {detail}");
    }

    ExitCode::from(plan.exit_code)
}

fn cmd_diff(args: &[String]) -> ExitCode {
    let mut schema_path: Option<String> = None;
    let mut left_path: Option<String> = None;
    let mut right_path: Option<String> = None;
    let mut mode = RecoveryMode::Strict;
    let mut logical_only = false;
    let mut format = OutputFormat::Text;
    let mut i = 0usize;

    while i < args.len() {
        match args[i].as_str() {
            "--schema" => match next_arg_val(args, &mut i, "--schema") {
                Ok(v) => schema_path = Some(v),
                Err(e) => return emit_cli_error(&e, format == OutputFormat::Json, false),
            },
            "--left" => match next_arg_val(args, &mut i, "--left") {
                Ok(v) => left_path = Some(v),
                Err(e) => return emit_cli_error(&e, format == OutputFormat::Json, false),
            },
            "--right" => match next_arg_val(args, &mut i, "--right") {
                Ok(v) => right_path = Some(v),
                Err(e) => return emit_cli_error(&e, format == OutputFormat::Json, false),
            },
            "--mode" => match next_arg_val(args, &mut i, "--mode") {
                Ok(v) if v == "strict" => mode = RecoveryMode::Strict,
                Ok(v) if v == "tolerate-corrupt-tail" => mode = RecoveryMode::TolerateCorruptTail,
                Ok(v) => {
                    return emit_cli_error(
                        &WalError::new(
                            ErrorCode::ECliInvalidArg,
                            format!(
                                "invalid --mode '{v}' (expected strict or tolerate-corrupt-tail)"
                            ),
                        ),
                        format == OutputFormat::Json,
                        false,
                    );
                }
                Err(e) => return emit_cli_error(&e, format == OutputFormat::Json, false),
            },
            "--logical-only" => logical_only = true,
            "--format" => match next_arg_val(args, &mut i, "--format") {
                Ok(v) if v == "text" => format = OutputFormat::Text,
                Ok(v) if v == "json" => format = OutputFormat::Json,
                Ok(v) if v == "sarif" => format = OutputFormat::Sarif,
                Ok(v) => {
                    return emit_cli_error(
                        &WalError::new(
                            ErrorCode::ECliInvalidArg,
                            format!("invalid --format '{v}' (expected text, json, or sarif)"),
                        ),
                        false,
                        false,
                    );
                }
                Err(e) => return emit_cli_error(&e, format == OutputFormat::Json, false),
            },
            other => {
                return emit_cli_error(
                    &WalError::new(ErrorCode::ECliUsage, format!("unknown argument '{other}'")),
                    format == OutputFormat::Json,
                    false,
                );
            }
        }
        i += 1;
    }

    let is_json = format == OutputFormat::Json;
    let (Some(sp), Some(lp), Some(rp)) = (schema_path, left_path, right_path) else {
        return emit_cli_error(
            &WalError::new(
                ErrorCode::ECliUsage,
                "diff requires --schema <PATH|-> --left <PATH|-> --right <PATH|->",
            ),
            is_json,
            false,
        );
    };

    let stdin_count = usize::from(sp == "-") + usize::from(lp == "-") + usize::from(rp == "-");
    if stdin_count > 1 {
        return emit_cli_error(
            &WalError::new(
                ErrorCode::ECliDuplicateStdin,
                "at most one of --schema, --left, or --right may read from stdin ('-')",
            ),
            is_json,
            false,
        );
    }

    let schema = match load_schema(&sp) {
        Ok(s) => s,
        Err(e) => return emit_cli_error(&e, is_json, false),
    };

    let diff_res = match (lp.as_str(), rp.as_str()) {
        ("-", right_file) => match open_input_regular_file(right_file) {
            Ok(rf) => {
                let stdin = io::stdin();
                diff_segments(&schema, stdin.lock(), rf, mode, logical_only)
            }
            Err(e) => Err(e),
        },
        (left_file, "-") => match open_input_regular_file(left_file) {
            Ok(lf) => {
                let stdin = io::stdin();
                diff_segments(&schema, lf, stdin.lock(), mode, logical_only)
            }
            Err(e) => Err(e),
        },
        (left_file, right_file) => {
            match (
                open_input_regular_file(left_file),
                open_input_regular_file(right_file),
            ) {
                (Ok(lf), Ok(rf)) => diff_segments(&schema, lf, rf, mode, logical_only),
                (Err(e), _) | (_, Err(e)) => Err(e),
            }
        }
    };

    let report = match diff_res {
        Ok(r) => r,
        Err(e) => return emit_cli_error(&e, is_json, true),
    };

    let stdout = io::stdout();
    let mut out = BufWriter::with_capacity(STREAM_BUF_BYTES, stdout.lock());
    let write_res = match format {
        OutputFormat::Json => write_diff_report_json(&mut out, &report),
        OutputFormat::Sarif => write_diff_report_sarif(&mut out, &report, &lp, &rp),
        OutputFormat::Text | OutputFormat::Ndjson => {
            let mut r = writeln!(
                out,
                "equal={} logical_only={} mode={} records_compared={} total_differences={} left={} right={}",
                report.equal,
                report.logical_only,
                report.mode.as_str(),
                report.records_compared,
                report.total_differences,
                report.left_summary.classification.as_str(),
                report.right_summary.classification.as_str()
            );
            for d in &report.differences {
                if r.is_ok() {
                    r = writeln!(out, "  [{}] {}", d.kind.as_str(), d.detail);
                }
            }
            r.map_err(|e| WalError::new(ErrorCode::EIoWrite, format!("stdout write failed: {e}")))
        }
    };
    if let Err(e) = write_res.and_then(|()| {
        out.flush()
            .map_err(|e| WalError::new(ErrorCode::EIoWrite, format!("stdout flush failed: {e}")))
    }) {
        return emit_cli_error(&e, false, false);
    }

    if report.equal {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn cmd_segments(args: &[String]) -> ExitCode {
    if args.is_empty() {
        return emit_cli_error(
            &WalError::new(
                ErrorCode::ECliUsage,
                "segments requires a subcommand (inspect, seek, or compact)",
            ),
            false,
            false,
        );
    }
    match args[0].as_str() {
        "inspect" => cmd_segments_inspect(&args[1..]),
        "seek" => cmd_segments_seek(&args[1..]),
        "compact" => cmd_segments_compact(&args[1..]),
        other => emit_cli_error(
            &WalError::new(
                ErrorCode::ECliUsage,
                format!(
                    "unknown segments subcommand '{other}' (expected inspect, seek, or compact)"
                ),
            ),
            false,
            false,
        ),
    }
}

fn cmd_segments_inspect(args: &[String]) -> ExitCode {
    let mut schema_path: Option<String> = None;
    let mut dir_path: Option<String> = None;
    let mut mode = RecoveryMode::Strict;
    let mut format = OutputFormat::Text;
    let mut i = 0usize;

    while i < args.len() {
        match args[i].as_str() {
            "--schema" => match next_arg_val(args, &mut i, "--schema") {
                Ok(v) => schema_path = Some(v),
                Err(e) => return emit_cli_error(&e, format == OutputFormat::Json, false),
            },
            "--dir" => match next_arg_val(args, &mut i, "--dir") {
                Ok(v) => dir_path = Some(v),
                Err(e) => return emit_cli_error(&e, format == OutputFormat::Json, false),
            },
            "--mode" => match next_arg_val(args, &mut i, "--mode") {
                Ok(v) if v == "strict" => mode = RecoveryMode::Strict,
                Ok(v) if v == "tolerate-corrupt-tail" => mode = RecoveryMode::TolerateCorruptTail,
                Ok(v) => {
                    return emit_cli_error(
                        &WalError::new(
                            ErrorCode::ECliInvalidArg,
                            format!(
                                "invalid --mode '{v}' (expected strict or tolerate-corrupt-tail)"
                            ),
                        ),
                        format == OutputFormat::Json,
                        false,
                    );
                }
                Err(e) => return emit_cli_error(&e, format == OutputFormat::Json, false),
            },
            "--format" => match next_arg_val(args, &mut i, "--format") {
                Ok(v) if v == "text" => format = OutputFormat::Text,
                Ok(v) if v == "json" => format = OutputFormat::Json,
                Ok(v) if v == "sarif" => format = OutputFormat::Sarif,
                Ok(v) => {
                    return emit_cli_error(
                        &WalError::new(
                            ErrorCode::ECliInvalidArg,
                            format!("invalid --format '{v}' (expected text, json, or sarif)"),
                        ),
                        false,
                        false,
                    );
                }
                Err(e) => return emit_cli_error(&e, format == OutputFormat::Json, false),
            },
            other => {
                return emit_cli_error(
                    &WalError::new(ErrorCode::ECliUsage, format!("unknown argument '{other}'")),
                    format == OutputFormat::Json,
                    false,
                );
            }
        }
        i += 1;
    }

    let is_json = format == OutputFormat::Json;
    let (Some(sp), Some(dp)) = (schema_path, dir_path) else {
        return emit_cli_error(
            &WalError::new(
                ErrorCode::ECliUsage,
                "segments inspect requires --schema <PATH|-> --dir <DIR>",
            ),
            is_json,
            false,
        );
    };
    if let Err(e) = validate_path_str(&dp) {
        return emit_cli_error(&e, is_json, false);
    }

    let schema = match load_schema(&sp) {
        Ok(s) => s,
        Err(e) => return emit_cli_error(&e, is_json, false),
    };

    let limits = StreamingLimits::for_schema(&schema);
    let insp = match SegmentSet::inspect_dir(Path::new(&dp), &schema, mode, limits) {
        Ok(v) => v,
        Err(e) => return emit_cli_error(&e, is_json, false),
    };

    let stdout = io::stdout();
    let mut out = BufWriter::with_capacity(STREAM_BUF_BYTES, stdout.lock());
    let write_res = match format {
        OutputFormat::Json => write_segment_set_json(&mut out, &insp),
        OutputFormat::Sarif => write_segment_set_sarif(&mut out, &insp),
        OutputFormat::Text | OutputFormat::Ndjson => {
            let mut r = writeln!(
                out,
                "manifest_valid={} set_id={:?} epoch={:?} next_lsn={:?} segments={} findings={} orphans={} quarantined={}",
                insp.manifest_valid,
                insp.set_id,
                insp.epoch,
                insp.next_lsn,
                insp.segments.len(),
                insp.findings.len(),
                insp.orphan_files.len(),
                insp.quarantined_files.len()
            );
            for f in &insp.findings {
                if r.is_ok() {
                    r = writeln!(out, "  [{}] {}", f.code.as_str(), f.detail);
                }
            }
            r.map_err(|e| WalError::new(ErrorCode::EIoWrite, format!("stdout write failed: {e}")))
        }
    };
    if let Err(e) = write_res.and_then(|()| {
        out.flush()
            .map_err(|e| WalError::new(ErrorCode::EIoWrite, format!("stdout flush failed: {e}")))
    }) {
        return emit_cli_error(&e, false, false);
    }

    if insp.manifest_valid && insp.findings.is_empty() {
        ExitCode::SUCCESS
    } else {
        let code = insp
            .findings
            .first()
            .map_or(ErrorCode::ESegManifestCorrupt, |f| f.code);
        ExitCode::from(code.exit_code())
    }
}

fn cmd_segments_seek(args: &[String]) -> ExitCode {
    let mut schema_path: Option<String> = None;
    let mut dir_path: Option<String> = None;
    let mut lsn_opt: Option<u64> = None;
    let mut limit_opt: Option<usize> = None;
    let mut format = OutputFormat::Ndjson;
    let mut i = 0usize;

    while i < args.len() {
        match args[i].as_str() {
            "--schema" => match next_arg_val(args, &mut i, "--schema") {
                Ok(v) => schema_path = Some(v),
                Err(e) => return emit_cli_error(&e, format == OutputFormat::Json, false),
            },
            "--dir" => match next_arg_val(args, &mut i, "--dir") {
                Ok(v) => dir_path = Some(v),
                Err(e) => return emit_cli_error(&e, format == OutputFormat::Json, false),
            },
            "--lsn" => match next_arg_val(args, &mut i, "--lsn") {
                Ok(v) if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) => {
                    match v.parse::<u64>() {
                        Ok(n) if n >= 1 => lsn_opt = Some(n),
                        _ => {
                            return emit_cli_error(
                                &WalError::new(
                                    ErrorCode::ECliInvalidArg,
                                    format!("invalid --lsn '{v}' (must be >= 1)"),
                                ),
                                format == OutputFormat::Json,
                                false,
                            );
                        }
                    }
                }
                Ok(v) => {
                    return emit_cli_error(
                        &WalError::new(
                            ErrorCode::ECliInvalidArg,
                            format!("invalid --lsn '{v}' (must be positive integer)"),
                        ),
                        format == OutputFormat::Json,
                        false,
                    );
                }
                Err(e) => return emit_cli_error(&e, format == OutputFormat::Json, false),
            },
            "--limit" => match next_arg_val(args, &mut i, "--limit") {
                Ok(v) if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) => {
                    match v.parse::<usize>() {
                        Ok(n) => limit_opt = Some(n),
                        Err(_) => {
                            return emit_cli_error(
                                &WalError::new(
                                    ErrorCode::ECliInvalidArg,
                                    format!("invalid --limit '{v}'"),
                                ),
                                format == OutputFormat::Json,
                                false,
                            );
                        }
                    }
                }
                Ok(v) => {
                    return emit_cli_error(
                        &WalError::new(
                            ErrorCode::ECliInvalidArg,
                            format!("invalid --limit '{v}' (must be non-negative integer)"),
                        ),
                        format == OutputFormat::Json,
                        false,
                    );
                }
                Err(e) => return emit_cli_error(&e, format == OutputFormat::Json, false),
            },
            "--format" => match next_arg_val(args, &mut i, "--format") {
                Ok(v) if v == "ndjson" => format = OutputFormat::Ndjson,
                Ok(v) if v == "json" => format = OutputFormat::Json,
                Ok(v) if v == "text" => format = OutputFormat::Text,
                Ok(v) => {
                    return emit_cli_error(
                        &WalError::new(
                            ErrorCode::ECliInvalidArg,
                            format!("invalid --format '{v}' (expected ndjson, json, or text)"),
                        ),
                        false,
                        false,
                    );
                }
                Err(e) => return emit_cli_error(&e, format == OutputFormat::Json, false),
            },
            other => {
                return emit_cli_error(
                    &WalError::new(ErrorCode::ECliUsage, format!("unknown argument '{other}'")),
                    format == OutputFormat::Json,
                    false,
                );
            }
        }
        i += 1;
    }

    let is_json = format == OutputFormat::Json;
    let (Some(sp), Some(dp), Some(target_lsn)) = (schema_path, dir_path, lsn_opt) else {
        return emit_cli_error(
            &WalError::new(
                ErrorCode::ECliUsage,
                "segments seek requires --schema <PATH|-> --dir <DIR> --lsn <U64>",
            ),
            is_json,
            false,
        );
    };
    if let Err(e) = validate_path_str(&dp) {
        return emit_cli_error(&e, is_json, false);
    }

    let schema = match load_schema(&sp) {
        Ok(s) => s,
        Err(e) => return emit_cli_error(&e, is_json, false),
    };

    let limits = StreamingLimits::for_schema(&schema);
    let set = match SegmentSet::open(
        Path::new(&dp),
        &schema,
        RecoveryMode::Strict,
        limits,
        DEFAULT_INDEX_STRIDE,
    ) {
        Ok(s) => s,
        Err(e) => return emit_cli_error(&e, is_json, true),
    };

    // Bounded two-pass streaming atomicity:
    // Pass 1 validates every record in [target_lsn, target_lsn + limit) with zero stdout writes.
    let pass1_stream = match set.seek_lsn(target_lsn) {
        Ok(s) => s,
        Err(e) => return emit_cli_error(&e, is_json, true),
    };
    let mut validated_count = 0usize;
    for item in pass1_stream {
        if let Some(max_n) = limit_opt {
            if validated_count >= max_n {
                break;
            }
        }
        match item {
            Ok(_) => validated_count += 1,
            Err(e) => return emit_cli_error(&e, is_json, true),
        }
    }

    // Pass 2 streams the verified records to stdout
    let pass2_stream = match set.seek_lsn(target_lsn) {
        Ok(s) => s,
        Err(e) => return emit_cli_error(&e, is_json, true),
    };

    let stdout = io::stdout();
    let mut out = BufWriter::with_capacity(STREAM_BUF_BYTES, stdout.lock());
    let write_res: Result<(), WalError> = (|| {
        match format {
            OutputFormat::Json => {
                write!(
                    out,
                    "{{\"start_lsn\":{target_lsn},\"records_emitted\":{validated_count},\"records\":["
                )
                .map_err(|e| WalError::new(ErrorCode::EIoWrite, format!("stdout write: {e}")))?;
                for (emitted, item) in pass2_stream.take(validated_count).enumerate() {
                    let irec = item?;
                    if emitted > 0 {
                        out.write_all(b",").map_err(|e| {
                            WalError::new(ErrorCode::EIoWrite, format!("stdout write: {e}"))
                        })?;
                    }
                    write!(
                        out,
                        "{{\"lsn\":{},\"segment_seq\":{},\"segment\":",
                        irec.lsn, irec.segment_seq
                    )
                    .map_err(|e| {
                        WalError::new(ErrorCode::EIoWrite, format!("stdout write: {e}"))
                    })?;
                    write_json_str(&mut out, &irec.segment_filename)?;
                    write!(
                        out,
                        ",\"start_offset\":{},\"end_offset\":{},\"record\":",
                        irec.record.start_offset, irec.record.end_offset
                    )
                    .map_err(|e| {
                        WalError::new(ErrorCode::EIoWrite, format!("stdout write: {e}"))
                    })?;
                    write_json_str(&mut out, &irec.record.record_name)?;
                    out.write_all(b",\"fields\":").map_err(|e| {
                        WalError::new(ErrorCode::EIoWrite, format!("stdout write: {e}"))
                    })?;
                    write_fields_object_json(&mut out, &irec.record.fields)?;
                    out.write_all(b"}").map_err(|e| {
                        WalError::new(ErrorCode::EIoWrite, format!("stdout write: {e}"))
                    })?;
                }
                out.write_all(b"]}\n").map_err(|e| {
                    WalError::new(ErrorCode::EIoWrite, format!("stdout write: {e}"))
                })?;
            }
            OutputFormat::Ndjson => {
                for item in pass2_stream.take(validated_count) {
                    let irec = item?;
                    write!(out, "{{\"lsn\":{},\"record\":", irec.lsn).map_err(|e| {
                        WalError::new(ErrorCode::EIoWrite, format!("stdout write: {e}"))
                    })?;
                    write_json_str(&mut out, &irec.record.record_name)?;
                    out.write_all(b",\"fields\":").map_err(|e| {
                        WalError::new(ErrorCode::EIoWrite, format!("stdout write: {e}"))
                    })?;
                    write_fields_object_json(&mut out, &irec.record.fields)?;
                    out.write_all(b"}\n").map_err(|e| {
                        WalError::new(ErrorCode::EIoWrite, format!("stdout write: {e}"))
                    })?;
                }
            }
            OutputFormat::Text | OutputFormat::Sarif => {
                for item in pass2_stream.take(validated_count) {
                    let irec = item?;
                    writeln!(
                        out,
                        "lsn={} seq={} seg={} offset={}..{} record={}",
                        irec.lsn,
                        irec.segment_seq,
                        irec.segment_filename,
                        irec.record.start_offset,
                        irec.record.end_offset,
                        irec.record.record_name
                    )
                    .map_err(|e| {
                        WalError::new(ErrorCode::EIoWrite, format!("stdout write: {e}"))
                    })?;
                }
            }
        }
        out.flush()
            .map_err(|e| WalError::new(ErrorCode::EIoWrite, format!("stdout flush: {e}")))
    })();

    if let Err(e) = write_res {
        return emit_cli_error(&e, false, false);
    }

    ExitCode::SUCCESS
}

fn cmd_segments_compact(args: &[String]) -> ExitCode {
    let mut schema_path: Option<String> = None;
    let mut dir_path: Option<String> = None;
    let mut before_lsn_opt: Option<u64> = None;
    let mut mode = CompactionMode::FullSegmentsOnly;
    let mut saw_dry_run = false;
    let mut saw_apply = false;
    let mut break_stale_lock = false;
    let mut format = OutputFormat::Text;
    let mut i = 0usize;

    while i < args.len() {
        match args[i].as_str() {
            "--schema" => match next_arg_val(args, &mut i, "--schema") {
                Ok(v) => schema_path = Some(v),
                Err(e) => return emit_cli_error(&e, format == OutputFormat::Json, false),
            },
            "--dir" => match next_arg_val(args, &mut i, "--dir") {
                Ok(v) => dir_path = Some(v),
                Err(e) => return emit_cli_error(&e, format == OutputFormat::Json, false),
            },
            "--before-lsn" => match next_arg_val(args, &mut i, "--before-lsn") {
                Ok(v) if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) => {
                    match v.parse::<u64>() {
                        Ok(n) if n >= 1 => before_lsn_opt = Some(n),
                        _ => {
                            return emit_cli_error(
                                &WalError::new(
                                    ErrorCode::ECliInvalidArg,
                                    format!("invalid --before-lsn '{v}' (must be >= 1)"),
                                ),
                                format == OutputFormat::Json,
                                false,
                            );
                        }
                    }
                }
                Ok(v) => {
                    return emit_cli_error(
                        &WalError::new(
                            ErrorCode::ECliInvalidArg,
                            format!("invalid --before-lsn '{v}' (must be positive integer)"),
                        ),
                        format == OutputFormat::Json,
                        false,
                    );
                }
                Err(e) => return emit_cli_error(&e, format == OutputFormat::Json, false),
            },
            "--mode" => match next_arg_val(args, &mut i, "--mode") {
                Ok(v) if v == "full-segments" => mode = CompactionMode::FullSegmentsOnly,
                Ok(v) if v == "rewrite-boundary" => mode = CompactionMode::RewriteBoundary,
                Ok(v) => {
                    return emit_cli_error(
                        &WalError::new(
                            ErrorCode::ECliInvalidArg,
                            format!(
                                "invalid --mode '{v}' (expected full-segments or rewrite-boundary)"
                            ),
                        ),
                        format == OutputFormat::Json,
                        false,
                    );
                }
                Err(e) => return emit_cli_error(&e, format == OutputFormat::Json, false),
            },
            "--dry-run" => saw_dry_run = true,
            "--apply" => saw_apply = true,
            "--break-stale-lock" => break_stale_lock = true,
            "--format" => match next_arg_val(args, &mut i, "--format") {
                Ok(v) if v == "text" => format = OutputFormat::Text,
                Ok(v) if v == "json" => format = OutputFormat::Json,
                Ok(v) => {
                    return emit_cli_error(
                        &WalError::new(
                            ErrorCode::ECliInvalidArg,
                            format!("invalid --format '{v}' (expected text or json)"),
                        ),
                        false,
                        false,
                    );
                }
                Err(e) => return emit_cli_error(&e, format == OutputFormat::Json, false),
            },
            other => {
                return emit_cli_error(
                    &WalError::new(ErrorCode::ECliUsage, format!("unknown argument '{other}'")),
                    format == OutputFormat::Json,
                    false,
                );
            }
        }
        i += 1;
    }

    let is_json = format == OutputFormat::Json;
    if saw_dry_run && saw_apply {
        return emit_cli_error(
            &WalError::new(
                ErrorCode::ECliInvalidArg,
                "cannot pass both --dry-run and --apply to segments compact",
            ),
            is_json,
            false,
        );
    }
    let dry_run = !saw_apply;

    let (Some(sp), Some(dp), Some(before_lsn)) = (schema_path, dir_path, before_lsn_opt) else {
        return emit_cli_error(
            &WalError::new(
                ErrorCode::ECliUsage,
                "segments compact requires --schema <PATH|-> --dir <DIR> --before-lsn <U64>",
            ),
            is_json,
            false,
        );
    };
    if let Err(e) = validate_path_str(&dp) {
        return emit_cli_error(&e, is_json, false);
    }

    let schema = match load_schema(&sp) {
        Ok(s) => s,
        Err(e) => return emit_cli_error(&e, is_json, false),
    };

    let limits = StreamingLimits::for_schema(&schema);
    let set = match SegmentSet::open(
        Path::new(&dp),
        &schema,
        RecoveryMode::Strict,
        limits,
        DEFAULT_INDEX_STRIDE,
    ) {
        Ok(s) => s,
        Err(e) => return emit_cli_error(&e, is_json, false),
    };

    let (_, report) =
        match set.compact_through_lsn_with_options(before_lsn, mode, dry_run, break_stale_lock) {
            Ok(v) => v,
            Err(e) => return emit_cli_error(&e, is_json, false),
        };

    let stdout = io::stdout();
    let mut out = BufWriter::with_capacity(STREAM_BUF_BYTES, stdout.lock());
    let write_res = match format {
        OutputFormat::Json => write_compaction_report_json(&mut out, &report),
        OutputFormat::Text | OutputFormat::Ndjson | OutputFormat::Sarif => writeln!(
            out,
            "dry_run={} applied={} mode={} compact_before_lsn={} new_epoch={} new_first_lsn={:?} next_lsn={} records_removed={} records_kept={} removed_files={} quarantined_files={}",
            report.dry_run,
            report.applied,
            report.plan.mode.as_str(),
            report.plan.compact_before_lsn,
            report.new_epoch,
            report.new_first_lsn,
            report.next_lsn,
            report.plan.records_removed,
            report.plan.records_kept,
            report.removed_files.len(),
            report.quarantined_files.len()
        )
        .map_err(|e| WalError::new(ErrorCode::EIoWrite, format!("stdout write failed: {e}"))),
    };
    if let Err(e) = write_res.and_then(|()| {
        out.flush()
            .map_err(|e| WalError::new(ErrorCode::EIoWrite, format!("stdout flush failed: {e}")))
    }) {
        return emit_cli_error(&e, false, false);
    }

    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let mut raw_args = std::env::args_os();
    let _program = raw_args.next();

    let mut args = Vec::new();
    for os_arg in raw_args {
        match os_arg.to_str() {
            Some(s) => args.push(s.to_string()),
            None => {
                return emit_cli_error(
                    &WalError::new(
                        ErrorCode::ECliInvalidArg,
                        "command-line argument is not valid UTF-8",
                    ),
                    false,
                    false,
                );
            }
        }
    }

    if args.is_empty() {
        return emit_cli_error(
            &WalError::new(
                ErrorCode::ECliUsage,
                "missing subcommand (expected validate-schema, emit-rust, encode, recover, inspect, repair-dry-run, diff, or segments)",
            ),
            false,
            false,
        );
    }

    match args[0].as_str() {
        "-h" | "--help" | "help" => {
            let stdout = io::stdout();
            let mut out = BufWriter::with_capacity(STREAM_BUF_BYTES, stdout.lock());
            if let Err(e) = out
                .write_all(HELP_TEXT.as_bytes())
                .and_then(|()| out.flush())
            {
                return emit_cli_error(
                    &WalError::new(ErrorCode::EIoWrite, format!("stdout write failed: {e}")),
                    false,
                    false,
                );
            }
            ExitCode::SUCCESS
        }
        "validate-schema" => cmd_validate_schema(&args[1..]),
        "emit-rust" => cmd_emit_rust(&args[1..]),
        "encode" => cmd_encode(&args[1..]),
        "recover" => cmd_recover(&args[1..]),
        "inspect" => cmd_inspect(&args[1..]),
        "repair-dry-run" => cmd_repair_dry_run(&args[1..]),
        "diff" => cmd_diff(&args[1..]),
        "segments" => cmd_segments(&args[1..]),
        other => emit_cli_error(
            &WalError::new(
                ErrorCode::ECliUsage,
                format!("unknown subcommand '{other}'"),
            ),
            false,
            false,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stderr_sanitizer_escapes_c0_del_and_c1_control_chars() {
        // Terminal OSC sequence (ESC ... BEL) + DEL + C1 CSI (U+009B) + C0 line/tab/NUL
        let raw = "\u{001b}]0;pwned\u{0007}\x7f\u{0080}\u{009b}\u{009f}\n\r\t\0";
        let sanitized = sanitize_stderr_text(raw, MAX_STDERR_DETAIL_BYTES);
        assert_eq!(
            sanitized,
            "\\x1b]0;pwned\\x07\\x7f\\u{0080}\\u{009b}\\u{009f}\\x0a\\x0d\\x09\\x00"
        );
        assert!(
            !sanitized.chars().any(is_stderr_control),
            "no raw control char may remain: {sanitized:?}"
        );

        // Exhaustively verify every C0 (0x00..=0x1F), DEL (0x7F), and C1 (U+0080..=U+009F)
        for cp in (0x00u32..=0x1F)
            .chain(std::iter::once(0x7F))
            .chain(0x80..=0x9F)
        {
            let ch = char::from_u32(cp).unwrap();
            let out = sanitize_stderr_text(&ch.to_string(), MAX_STDERR_DETAIL_BYTES);
            assert!(
                out.starts_with('\\') && !out.chars().any(is_stderr_control),
                "control char U+{cp:04X} not escaped: {out:?}"
            );
        }

        // Normal printable ASCII and non-control UTF-8 pass through intact
        let normal = "caf\u{00e9} \u{65e5}\u{672c}\u{8a9e} \u{1F600} \u{00a0}";
        assert_eq!(
            sanitize_stderr_text(normal, MAX_STDERR_DETAIL_BYTES),
            normal
        );
    }

    #[test]
    fn stderr_sanitizer_truncates_on_valid_utf8_char_boundary_at_256_bytes() {
        // Exact 256 bytes (64 x 4-byte emoji) -> not truncated
        let exact = "\u{1F600}".repeat(64);
        assert_eq!(exact.len(), 256);
        let out_exact = sanitize_stderr_text(&exact, MAX_STDERR_DETAIL_BYTES);
        assert_eq!(out_exact, exact);
        assert_eq!(out_exact.len(), 256);

        // 65 x 4-byte emoji (260 bytes) -> truncated cleanly to 63 emoji (252 B) + "..." (3 B) = 255 B
        let over_emoji = "\u{1F600}".repeat(65);
        let out_emoji = sanitize_stderr_text(&over_emoji, MAX_STDERR_DETAIL_BYTES);
        assert!(out_emoji.len() <= MAX_STDERR_DETAIL_BYTES);
        assert_eq!(out_emoji.len(), 63 * 4 + 3);
        assert!(out_emoji.ends_with("..."));
        assert_eq!(out_emoji.chars().count(), 66);

        // 2-byte, 3-byte, and 4-byte UTF-8 chars straddling byte 256
        for (prefix_len, ch) in [(255, '\u{00e9}'), (254, '\u{4e2d}'), (254, '\u{1F600}')] {
            let mut s = "a".repeat(prefix_len);
            s.push(ch);
            assert!(s.len() > MAX_STDERR_DETAIL_BYTES);
            let out = sanitize_stderr_text(&s, MAX_STDERR_DETAIL_BYTES);
            assert!(out.len() <= MAX_STDERR_DETAIL_BYTES);
            assert_eq!(out.len(), 256);
            assert!(out.ends_with("..."));
        }

        // Control-char escape sequence straddling byte 256 is never split mid-escape
        let mut esc_edge = "a".repeat(252);
        esc_edge.push('\u{001b}'); // 4 escaped bytes -> reaches 256
        esc_edge.push('z'); // forces truncation
        let out_esc = sanitize_stderr_text(&esc_edge, MAX_STDERR_DETAIL_BYTES);
        assert!(out_esc.len() <= MAX_STDERR_DETAIL_BYTES);
        assert_eq!(out_esc, format!("{}...", "a".repeat(252)));

        // format_stderr_error preserves [ERROR_CODE] and bounds detail to <= 256 bytes
        let huge = WalError::new(
            ErrorCode::EInputSchemaMismatch,
            format!("unknown record name '\u{001b}{}'", "x".repeat(100_000)),
        );
        let formatted = format_stderr_error(&huge);
        let detail = formatted
            .strip_prefix("[E_INPUT_SCHEMA_MISMATCH] ")
            .expect("must keep error code prefix");
        assert!(detail.len() <= MAX_STDERR_DETAIL_BYTES);
        assert!(detail.ends_with("..."));
        assert!(detail.contains("\\x1b"));
        assert!(!detail.chars().any(is_stderr_control));
    }
}
