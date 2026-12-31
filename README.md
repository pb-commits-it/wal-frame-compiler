# `wal-frame-compiler`

Offline, deterministic, stdlib-only Rust (`2021` edition, MSRV `1.85`, `#![forbid(unsafe_code)]`, zero external crates) binary WAL schema compiler, RocksDB legacy Castagnoli CRC-32C fixed-block framing encoder, zero-copy streaming recovery engine, manifest-backed multi-segment WAL manager, deterministic fault injector & clean-room oracle, and SARIF 2.1.0 forensic inspector.

![WAL Framing and Manifested Segment Architecture](assets/wal-framing-architecture.svg)

## Subcommands

```text
wal-frame-compiler validate-schema --schema <PATH|-> [--format text|json]
wal-frame-compiler emit-rust       --schema <PATH|-> [--out <PATH|->]
wal-frame-compiler encode          --schema <PATH|-> --input <PATH|-> --out <PATH|->
wal-frame-compiler recover         --schema <PATH|-> --input <PATH|-> [--mode strict|tolerate-corrupt-tail] [--truncate-out <PATH>] [--format ndjson|json|text|sarif]
wal-frame-compiler inspect         --input <PATH|-> --block-size <N> [--format text|json|sarif]
wal-frame-compiler repair-dry-run  --schema <PATH|-> --input <PATH|-> [--mode strict|tolerate-corrupt-tail] [--format text|json|sarif]
wal-frame-compiler diff            --schema <PATH|-> --left <PATH|-> --right <PATH|-> [--mode strict|tolerate-corrupt-tail] [--logical-only] [--format text|json|sarif]
wal-frame-compiler segments inspect --schema <PATH|-> --dir <DIR> [--mode strict|tolerate-corrupt-tail] [--format text|json|sarif]
wal-frame-compiler segments seek    --schema <PATH|-> --dir <DIR> --lsn <U64> [--limit <N>] [--format ndjson|json|text]
wal-frame-compiler segments compact --schema <PATH|-> --dir <DIR> --before-lsn <U64> [--mode full-segments|rewrite-boundary] [--dry-run|--apply] [--break-stale-lock] [--format text|json]
```

## Wire, Streaming & Two-Tier Integrity Guarantees

![Recovery Classification and Two-Tier Integrity Matrix](assets/recovery-and-fault-matrix.svg)

- **Checksums & Framing:** Castagnoli CRC-32C (RFC 3720 / iSCSI, reflected polynomial `0x82F63B78`) over `[record_type] || payload` with RocksDB masking (`rotate_right(15).wrapping_add(0xA282EAD8)`). Physical and logical recovery checks detect all single-bit flips of type, payload, CRC, and trailer bytes, and other corruptions except with probability `~2^-32`; block-exceeding lengths never masquerade as `TORN_PAYLOAD_EOF` (physical block-bounds check precedes EOF truncation check).
- **Observational Limits of Raw Unmanifested v0.1 Single Segments:** Because the legacy 7-byte RocksDB header CRC covers `[record_type] || payload` and omits `length`, segment offset, LSN, salt, and epoch:
  - A final-block corrupted `length` fitting inside the block whose declared end exceeds EOF is observationally indistinguishable from `TORN_PAYLOAD_EOF` in every mode (see vector `WAL-T07` in `tests/fixtures.json`).
  - Swaps that violate the fragment state machine (`FIRST <-> LAST`, `FIRST <-> MIDDLE`, `FULL <-> LAST`, orphan `MIDDLE`/`LAST`) are deterministically rejected with `E_FRAME_BAD_SEQUENCE`, whereas **swapping two equal-length fragments of the same type (`FULL <-> FULL`, `MIDDLE <-> MIDDLE`)** or **deleting/duplicating whole self-contained blocks** remains valid under standalone unmanifested single-segment CRC rules.
  - `--mode tolerate-corrupt-tail` modifies only the CRC-32C verification step (CRC mismatch with no trailing non-zero bytes -> `torn_tail` / `TORN_TAIL_CRC_MISMATCH`). This applies to **the last non-zero block (the final block, or any block followed only by zero bytes, such as preallocated zero blocks)**.
  - Any fault classified as `corrupt_interior` fails closed (`exit 11`) in every mode; `--truncate-out` is written only on `clean` (`0`) or `torn_tail` (`4`).
- **Manifest-Backed Multi-File WAL Sets (`MANIFEST.walset`):**
  - Individual `.wal` segment files (`seg-<seq:06>-lsn-<base_lsn:020>.wal`) keep 100% v0.1 single-segment wire compatibility while `MANIFEST.walset` atomically binds every sealed and active segment to its committed `file_bytes`, `record_count`, whole-prefix Castagnoli `crc32c`, per-set derived `set_id`, monotonic `epoch`, strictly non-decreasing `next_lsn`, and uniform monotonic `next_seq`.
  - Across manifested sets, equal-length `FULL` or `MIDDLE` swaps, whole-block deletion or duplication, active-segment truncation inside committed bytes, and cross-WAL segment transplants deterministically fail closed with `E_SEG_MANIFEST_MISMATCH` (`exit 11`).
  - **Durability & Cost Model:** `SegmentedWalWriter::append` buffers encoded bytes in memory until `sync()`, rotation sealing, or `finish()`. Each `sync()`, rotation seal, and `RewriteBoundary` compaction follows a single atomic commit protocol (`write temp -> fsync file -> rename -> fsync dir -> write MANIFEST.walset temp -> fsync file -> rename -> fsync dir`), so `sync()` cost is `O(active_segment_bytes)`. `SegmentSet::open` validates the manifest and streams segments once (`O(total_bytes)`), after which `seek_lsn` is `O(log S + log(N/stride) + stride)` within the `MAX_SPARSE_INDEX_ENTRIES` (`65,536`) sparse-index budget (segments past the budget stream from offset `0`) with `(dev, ino)`, boundary, and offset-0 running CRC-32C verification (`E_SEG_CHANGED_SINCE_OPEN`, `exit 11`). If a concurrent writer syncs or compacts while a `SegmentSet` is open, `seek_lsn` fails closed with `E_SEG_CHANGED_SINCE_OPEN` and the reader should reopen `SegmentSet::open`.
  - **Single-Writer Lock & Stale Recovery:** Writer opens and live compactions atomically publish `<dir>/.walset.lock` recording `pid`, `host`, `token`, `created_utc_secs`, and (on Linux) `pid_ns` and `boot_id`; read-only `SegmentSet::open` and `inspect_dir` never take the lock. `Drop` unlinks `.walset.lock` only when on-disk `(dev, ino)` and `token` still match the owning handle. After a writer crash, operators may confirm the holder exited and either remove `.walset.lock` manually (`rm <dir>/.walset.lock`) or pass `--break-stale-lock`, which verifies the lock through a single open file descriptor, refuses whenever PID liveness cannot be proven (missing procfs / non-Linux platforms, unparseable or oversized lock metadata, missing or differing `pid_ns`, differing hostname, differing recorded `boot_id`, or live PID), serializes concurrent breakers via an atomic inode-keyed `.walset.break.<dev>.<ino>` claim while keeping the stale inode open, and replaces `.walset.lock` atomically via `rename`.
  - **Safe Orphan & Dropped-Tail Preservation (`quarantine/`):** Whenever `SegmentedWalWriter::open` or live `compact_through_lsn` (`FullSegmentsOnly` or `RewriteBoundary`) truncates, rewrites, or unlinks an active segment holding bytes past `manifest.file_bytes`, or when writer open encounters unreferenced `.wal` files at or above the committed LSN floor (or non-canonical `.wal` filenames), it preserves the full original bytes inside `<dir>/quarantine/` before modifying or removing the file — protecting committed records even after restoring an older backup manifest. `<dir>/quarantine/` is never emptied automatically, and a crash between a new segment's rename and its first manifest commit routinely leaves an entry there for operator inspection.
- **Zero-Copy Streaming & Diagnostics:**
  - `FrameStreamReader` and `WalRecordStream` operate over a single reusable `block_size` read window (`<= 64 KiB`) and one capped reassembly buffer (`<= max_record_bytes`). `WalRecordStream` and `OwnedWalRecordIter` fail closed with a terminal `Err(WalError)` and poison the stream on `CorruptTail` or `CorruptInterior`. CLI `segments seek` performs a bounded two-pass streaming scan so zero stdout bytes are emitted on corruption of a quiescent WAL set (if a concurrent writer replaces segments between passes, the seek fails closed with `E_SEG_CHANGED_SINCE_OPEN`).
  - `repair-dry-run` is strictly read-only (zero write flags) and refuses repair (`action = "refuse"`) on `corrupt_tail` (`exit 10`) in **both** `strict` and `tolerate-corrupt-tail` modes, on `corrupt_interior` (`exit 11`), and on resource-cap faults (`exit 2`).
  - `diff` streams left and right segments in lockstep (including corrupt inputs), exiting `0` when equal, `1` when differences are found, and `2`/`3` on CLI/IO/schema errors.
  - `--format sarif` emits deterministic OASIS SARIF 2.1.0 with lexicographically sorted `rules[]` and RFC 3986 percent-encoded caller paths (never canonicalized; `"stdin"` for `-`; Unix `\` encoded as `%5C`). `inspect --format sarif` streams via `FrameStreamReader` and caps retained findings at `MAX_SARIF_INSPECT_FINDINGS` (`4,096`), emitting explicit truncation counts in `run.properties` and a `SARIF_FINDINGS_TRUNCATED` tool execution notification so hostile `64 MiB` inputs stay well under `1 GiB` address space.
- **Resource & DoS Caps:**
  - Schema: `<= 256 KiB`, `<= 4,096` lines, `<= 128` records, `<= 64` fields/record; user identifiers screened against all 15 `.walschema` DSL keywords and all 52 Rust strict/reserved keywords.
  - Segment: `<= schema.max_segment_bytes <= 64 MiB`; `<= 524,288` records (`E_IO_TOO_MANY_RECORDS`, `exit 2`); `<= 2,097,152` decoded fields (`E_IO_TOO_MANY_FIELDS`, `exit 2`); `<= 1,024` segments/set (`E_SEG_TOO_MANY_SEGMENTS`, `exit 2`); `<= 256 KiB` `MANIFEST.walset`.
  - NDJSON line cap (`encode`): `36,700,160` bytes (`35 MiB`), sized for worst-case `16 MiB` hex-encoded `bytes` fields plus JSON envelope (`E_INPUT_LINE_TOO_LARGE`, `exit 5`).
  - Output & input path safety: `--out` and `--truncate-out` refuse symlinks, non-regular targets, and any path aliasing an input file; segmented WAL input opens reject symlinks, non-regular files, and `(dev, ino)` swaps (`E_IO_UNSAFE_INPUT_PATH`, `exit 2`).

## Offline Benchmarks

Run the CPU-only zero-dependency throughput benchmark offline (full or smoke JSON mode):

```bash
cargo bench --offline --locked --bench frame_throughput -- --smoke --json
cargo bench --offline --locked --bench frame_throughput -- --iterations 200
```

JSON schema, key ordering, and workload corpus are deterministic; measured throughput naturally varies across hardware and system load.

## Offline Verification

Run the full offline verification suite via the wrapper script:

```bash
./scripts/verify.sh
```

For strict clean-archive tree allowlist enforcement and MSRV (`1.85.0`) checks:

```bash
WAL_STRICT_TREE=1 WAL_VERIFY_MSRV=1 ./scripts/verify.sh
```

Or invoke the underlying offline `cargo` checks directly:

```bash
cargo fmt --check
cargo clippy --offline --locked --all-targets -- -D warnings
cargo clippy --offline --locked --all-targets --features mutants -- -D warnings
cargo test --offline --locked
cargo test --offline --locked --features mutants
cargo test --offline --locked --release
cargo build --offline --locked --release
cargo bench --offline --locked --bench frame_throughput -- --smoke --json
```
