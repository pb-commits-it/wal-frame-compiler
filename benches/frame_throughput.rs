#![forbid(unsafe_code)]

//! Offline, CPU-only, zero-dependency WAL framing & recovery throughput benchmark.
//!
//! Accepts Cargo's injected `--bench` argument alongside `--smoke`, `--json`,
//! and `--iterations <N>` (clamped to `1..=1_000_000`). Fails closed on unknown
//! arguments or self-validation mismatches. JSON schema, key ordering, and
//! workload corpus are deterministic; timings naturally vary across hardware.

use std::fs;
use std::hint::black_box;
use std::io::{self, Cursor, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use wal_frame_compiler::codec::{encode_logical_record, FieldValue, RecordInput};
use wal_frame_compiler::crc32c::{crc32c, mask_crc};
use wal_frame_compiler::framing::WalEncoder;
use wal_frame_compiler::recovery::{recover_segment, RecoveryClassification, RecoveryMode};
use wal_frame_compiler::schema::{parse_and_validate_schema, Schema};
use wal_frame_compiler::segment_set::{
    RotationPolicy, SegmentSet, SegmentedWalWriter, WriterOpenOptions,
};
use wal_frame_compiler::streaming::{BorrowedFieldValue, StreamingLimits, WalRecordStream};

const MIN_ITERATIONS: usize = 1;
const MAX_ITERATIONS: usize = 1_000_000;
static BENCH_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct BenchTempDir {
    path: PathBuf,
}

impl BenchTempDir {
    fn new(prefix: &str) -> io::Result<Self> {
        let id = BENCH_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("wfc-bench-{prefix}-{pid}-{id}"));
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for BenchTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct BenchMetrics {
    name: &'static str,
    iterations: usize,
    total_bytes: u64,
    total_records: u64,
    elapsed_ns: u64,
    mib_per_sec: f64,
    records_per_sec: f64,
    ns_per_record: f64,
    checksum: u64,
}

impl BenchMetrics {
    fn compute(
        name: &'static str,
        iterations: usize,
        total_bytes: u64,
        total_records: u64,
        elapsed: std::time::Duration,
        checksum: u64,
    ) -> Self {
        let elapsed_ns = elapsed.as_nanos().max(1) as u64;
        let secs = (elapsed_ns as f64) / 1_000_000_000.0;
        let mib = (total_bytes as f64) / (1024.0 * 1024.0);
        let mib_per_sec = mib / secs;
        let recs_f = total_records.max(1) as f64;
        let records_per_sec = recs_f / secs;
        let ns_per_record = (elapsed_ns as f64) / recs_f;
        assert!(mib_per_sec.is_finite() && mib_per_sec >= 0.0);
        assert!(records_per_sec.is_finite() && records_per_sec > 0.0);
        assert!(ns_per_record.is_finite() && ns_per_record > 0.0);
        Self {
            name,
            iterations,
            total_bytes,
            total_records,
            elapsed_ns,
            mib_per_sec,
            records_per_sec,
            ns_per_record,
            checksum,
        }
    }
}

fn bench_schema() -> Schema {
    parse_and_validate_schema(
        "schema bench_wal;\nversion 1;\nblock_size 32768;\n\
         max_record_bytes 131072;\nmax_segment_bytes 67108864;\n\
         record Small @1 { seq: u64; tag_id: u32; ok: bool; payload: bytes(max=128); }\n\
         record Large @2 { seq: u64; blob: bytes(max=102400); }\n",
    )
    .expect("valid bench schema")
}

fn bench_crc32c_32k_block(iterations: usize) -> Result<BenchMetrics, String> {
    let mut buf = vec![0u8; 32_768];
    for (i, b) in buf.iter_mut().enumerate() {
        *b = ((i * 131 + 17) & 0xFF) as u8;
    }
    let expected = mask_crc(crc32c(&buf));
    let mut acc = 0u64;

    let start = Instant::now();
    for _ in 0..iterations {
        let masked = mask_crc(crc32c(black_box(&buf)));
        if masked != expected {
            return Err("crc32c_32k_block self-validation mismatch".to_string());
        }
        acc = acc.wrapping_add(u64::from(masked));
    }
    let elapsed = start.elapsed();

    Ok(BenchMetrics::compute(
        "crc32c_32k_block",
        iterations,
        (iterations as u64).saturating_mul(buf.len() as u64),
        iterations as u64,
        elapsed,
        black_box(acc),
    ))
}

fn bench_frame_encode_small_64b(
    schema: &Schema,
    iterations: usize,
) -> Result<BenchMetrics, String> {
    let input = RecordInput {
        record_name: "Small".to_string(),
        fields: vec![
            ("seq".to_string(), FieldValue::U64(42)),
            ("tag_id".to_string(), FieldValue::U32(7)),
            ("ok".to_string(), FieldValue::Bool(true)),
            ("payload".to_string(), FieldValue::Bytes(vec![0x5Au8; 43])),
        ],
    };
    let batch = 64usize;
    let mut total_bytes = 0u64;
    let mut acc = 0u64;

    let start = Instant::now();
    for _ in 0..iterations {
        let mut enc = WalEncoder::from_schema(schema);
        for _ in 0..batch {
            let wire = encode_logical_record(schema, black_box(&input))
                .map_err(|e| format!("encode_logical_record failed: {e}"))?;
            enc.push_logical_record(&wire)
                .map_err(|e| format!("push_logical_record failed: {e}"))?;
        }
        let seg = enc.finish();
        if seg.is_empty() {
            return Err("frame_encode_small_64b produced empty segment".to_string());
        }
        total_bytes = total_bytes.saturating_add(seg.len() as u64);
        acc = acc.wrapping_add(u64::from(crc32c(&seg)));
    }
    let elapsed = start.elapsed();

    Ok(BenchMetrics::compute(
        "frame_encode_small_64b",
        iterations,
        total_bytes,
        (iterations as u64).saturating_mul(batch as u64),
        elapsed,
        black_box(acc),
    ))
}

fn bench_frame_encode_multiblock_96k(
    schema: &Schema,
    iterations: usize,
) -> Result<BenchMetrics, String> {
    let mut blob = vec![0u8; 98_304];
    for (i, b) in blob.iter_mut().enumerate() {
        *b = ((i * 37 + 5) & 0xFF) as u8;
    }
    let input = RecordInput {
        record_name: "Large".to_string(),
        fields: vec![
            ("seq".to_string(), FieldValue::U64(99)),
            ("blob".to_string(), FieldValue::Bytes(blob)),
        ],
    };

    let mut total_bytes = 0u64;
    let mut acc = 0u64;
    let start = Instant::now();
    for _ in 0..iterations {
        let wire = encode_logical_record(schema, black_box(&input))
            .map_err(|e| format!("encode Large failed: {e}"))?;
        let mut enc = WalEncoder::from_schema(schema);
        enc.push_logical_record(&wire)
            .map_err(|e| format!("push Large failed: {e}"))?;
        let seg = enc.finish();
        if seg.len() < 98_304 {
            return Err("frame_encode_multiblock_96k output shorter than payload".to_string());
        }
        total_bytes = total_bytes.saturating_add(seg.len() as u64);
        acc = acc.wrapping_add(seg.len() as u64);
    }
    let elapsed = start.elapsed();

    // Self-validate one round-trip
    let check_wire = encode_logical_record(schema, &input).map_err(|e| e.to_string())?;
    let mut check_enc = WalEncoder::from_schema(schema);
    check_enc
        .push_logical_record(&check_wire)
        .map_err(|e| e.to_string())?;
    let rep = recover_segment(schema, &check_enc.finish(), RecoveryMode::Strict)
        .map_err(|e| e.to_string())?;
    if rep.classification != RecoveryClassification::Clean
        || rep.records.len() != 1
        || rep.records[0].fragment_count < 3
    {
        return Err("frame_encode_multiblock_96k round-trip validation failed".to_string());
    }

    Ok(BenchMetrics::compute(
        "frame_encode_multiblock_96k",
        iterations,
        total_bytes,
        iterations as u64,
        elapsed,
        black_box(acc),
    ))
}

fn bench_recover_in_memory_vs_streaming(
    schema: &Schema,
    iterations: usize,
    smoke: bool,
) -> Result<BenchMetrics, String> {
    let rec_count: usize = if smoke { 4_000 } else { 20_000 };
    let mut enc = WalEncoder::from_schema(schema);
    let mut expected_seq_sum = 0u64;
    for i in 0..rec_count {
        let seq = (i + 1) as u64;
        expected_seq_sum = expected_seq_sum.wrapping_add(seq);
        let input = RecordInput {
            record_name: "Small".to_string(),
            fields: vec![
                ("seq".to_string(), FieldValue::U64(seq)),
                ("tag_id".to_string(), FieldValue::U32(1)),
                ("ok".to_string(), FieldValue::Bool(i % 2 == 0)),
                ("payload".to_string(), FieldValue::Bytes(vec![0x33u8; 96])),
            ],
        };
        let wire = encode_logical_record(schema, &input).map_err(|e| e.to_string())?;
        enc.push_logical_record(&wire).map_err(|e| e.to_string())?;
    }
    let segment = enc.finish();
    let limits = StreamingLimits::for_schema(schema);

    let mut acc = 0u64;
    let start = Instant::now();
    for _ in 0..iterations {
        // 1. In-memory recovery
        let rep = recover_segment(schema, black_box(&segment), RecoveryMode::Strict)
            .map_err(|e| format!("recover_segment failed: {e}"))?;
        if rep.classification != RecoveryClassification::Clean || rep.records.len() != rec_count {
            return Err("in-memory recovery count mismatch".to_string());
        }
        let mut mem_sum = 0u64;
        for r in &rep.records {
            if let (_, FieldValue::U64(s)) = r.fields[0] {
                mem_sum = mem_sum.wrapping_add(s);
            }
        }
        if mem_sum != expected_seq_sum {
            return Err("in-memory checksum mismatch".to_string());
        }

        // 2. Zero-copy borrowed streaming recovery
        let mut stream = WalRecordStream::new(
            Cursor::new(black_box(&segment)),
            schema,
            RecoveryMode::Strict,
            limits,
        )
        .map_err(|e| format!("WalRecordStream::new failed: {e}"))?;
        let mut stream_count = 0usize;
        let mut stream_sum = 0u64;
        while let Some(rec) = stream
            .next_borrowed_record()
            .map_err(|e| format!("next_borrowed_record failed: {e}"))?
        {
            stream_count += 1;
            if let (_, BorrowedFieldValue::U64(s)) = rec.fields[0] {
                stream_sum = stream_sum.wrapping_add(s);
            }
        }
        if stream_count != rec_count || stream_sum != expected_seq_sum {
            return Err("streaming recovery count/checksum mismatch".to_string());
        }
        acc = acc.wrapping_add(mem_sum ^ stream_sum);
    }
    let elapsed = start.elapsed();

    Ok(BenchMetrics::compute(
        "recover_in_memory_vs_streaming",
        iterations,
        (iterations as u64)
            .saturating_mul(segment.len() as u64)
            .saturating_mul(2),
        (iterations as u64)
            .saturating_mul(rec_count as u64)
            .saturating_mul(2),
        elapsed,
        black_box(acc),
    ))
}

fn bench_segmented_lsn_seek_sparse_index(
    schema: &Schema,
    iterations: usize,
) -> Result<BenchMetrics, String> {
    let tmp = BenchTempDir::new("lsn-seek").map_err(|e| format!("tempdir failed: {e}"))?;
    let total_records: u64 = 240;
    let policy = RotationPolicy {
        max_segment_bytes: 32_768,
        max_records_per_segment: 40,
    };

    let mut writer = SegmentedWalWriter::open(
        tmp.path(),
        schema.clone(),
        policy,
        WriterOpenOptions::default(),
    )
    .map_err(|e| format!("writer open failed: {e}"))?;
    for lsn in 1..=total_records {
        let rec = RecordInput {
            record_name: "Small".to_string(),
            fields: vec![
                ("seq".to_string(), FieldValue::U64(lsn * 10)),
                ("tag_id".to_string(), FieldValue::U32(lsn as u32)),
                ("ok".to_string(), FieldValue::Bool(lsn % 2 == 0)),
                ("payload".to_string(), FieldValue::Bytes(vec![0x77u8; 32])),
            ],
        };
        writer.append(&rec).map_err(|e| e.to_string())?;
    }
    writer.finish().map_err(|e| e.to_string())?;

    let set = SegmentSet::open(
        tmp.path(),
        schema,
        RecoveryMode::Strict,
        StreamingLimits::for_schema(schema),
        16,
    )
    .map_err(|e| format!("SegmentSet::open failed: {e}"))?;

    let mut total_bytes = 0u64;
    let mut acc = 0u64;
    let start = Instant::now();
    for iter in 0..iterations {
        let target_lsn = ((iter as u64 * 37) % total_records) + 1;
        let mut stream = set
            .seek_lsn(target_lsn)
            .map_err(|e| format!("seek_lsn({target_lsn}) failed: {e}"))?;
        let first = stream
            .next()
            .ok_or_else(|| format!("seek_lsn({target_lsn}) yielded None"))?
            .map_err(|e| format!("seek_lsn({target_lsn}) error: {e}"))?;
        if first.lsn != target_lsn {
            return Err(format!(
                "seek_lsn returned lsn {} != target {target_lsn}",
                first.lsn
            ));
        }
        if first.record.fields[0].1 != FieldValue::U64(target_lsn * 10) {
            return Err(format!("seek_lsn payload mismatch at lsn {target_lsn}"));
        }
        total_bytes = total_bytes
            .saturating_add((first.record.end_offset - first.record.start_offset) as u64);
        acc = acc.wrapping_add(first.lsn);
    }
    let elapsed = start.elapsed();

    Ok(BenchMetrics::compute(
        "segmented_lsn_seek_sparse_index",
        iterations,
        total_bytes,
        iterations as u64,
        elapsed,
        black_box(acc),
    ))
}

fn main() -> ExitCode {
    let mut smoke = false;
    let mut json = false;
    let mut custom_iters: Option<usize> = None;

    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            // Cargo automatically passes `--bench` to `harness = false` bench binaries
            "--bench" => {}
            "--smoke" => smoke = true,
            "--json" => json = true,
            "--iterations" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("error: missing value for --iterations");
                    return ExitCode::from(2);
                };
                match val.parse::<usize>() {
                    Ok(n) if (MIN_ITERATIONS..=MAX_ITERATIONS).contains(&n) => {
                        custom_iters = Some(n);
                    }
                    _ => {
                        eprintln!(
                            "error: invalid --iterations '{val}' (must be in {MIN_ITERATIONS}..={MAX_ITERATIONS})"
                        );
                        return ExitCode::from(2);
                    }
                }
            }
            other => {
                eprintln!("error: unknown benchmark argument '{other}'");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let schema = bench_schema();
    let crc_iters = custom_iters.unwrap_or(if smoke { 16 } else { 2_000 });
    let small_iters = custom_iters.unwrap_or(if smoke { 8 } else { 500 });
    let big_iters = custom_iters.unwrap_or(if smoke { 4 } else { 200 });
    let rec_iters = custom_iters.unwrap_or(if smoke { 2 } else { 10 });
    let seek_iters = custom_iters.unwrap_or(if smoke { 16 } else { 500 });

    let results = vec![
        bench_crc32c_32k_block(crc_iters),
        bench_frame_encode_small_64b(&schema, small_iters),
        bench_frame_encode_multiblock_96k(&schema, big_iters),
        bench_recover_in_memory_vs_streaming(&schema, rec_iters, smoke),
        bench_segmented_lsn_seek_sparse_index(&schema, seek_iters),
    ];

    let mut metrics = Vec::with_capacity(results.len());
    for res in results {
        match res {
            Ok(m) => metrics.push(m),
            Err(err) => {
                eprintln!("benchmark validation error: {err}");
                return ExitCode::from(1);
            }
        }
    }

    let stdout = io::stdout();
    let mut out = stdout.lock();
    if json {
        let _ = write!(
            out,
            "{{\"tool\":\"wal-frame-compiler\",\"version\":\"{}\",\"smoke\":{},\"benchmarks\":[",
            env!("CARGO_PKG_VERSION"),
            smoke
        );
        for (idx, m) in metrics.iter().enumerate() {
            if idx > 0 {
                let _ = out.write_all(b",");
            }
            let _ = write!(
                out,
                "{{\"name\":\"{}\",\"iterations\":{},\"total_bytes\":{},\"total_records\":{},\"elapsed_ns\":{},\"mib_per_sec\":{:.3},\"records_per_sec\":{:.3},\"ns_per_record\":{:.3},\"checksum\":{}}}",
                m.name,
                m.iterations,
                m.total_bytes,
                m.total_records,
                m.elapsed_ns,
                m.mib_per_sec,
                m.records_per_sec,
                m.ns_per_record,
                m.checksum
            );
        }
        let _ = out.write_all(b"]}\n");
    } else {
        let _ = writeln!(
            out,
            "wal-frame-compiler v{} offline throughput benchmarks (smoke={smoke})",
            env!("CARGO_PKG_VERSION")
        );
        for m in &metrics {
            let _ = writeln!(
                out,
                "  {:<32} iters={:<6} bytes={:<10} elapsed_ns={:<10} MiB/s={:<9.2} rec/s={:<11.1} ns/rec={:.1}",
                m.name,
                m.iterations,
                m.total_bytes,
                m.elapsed_ns,
                m.mib_per_sec,
                m.records_per_sec,
                m.ns_per_record
            );
        }
    }
    let _ = out.flush();
    ExitCode::SUCCESS
}
