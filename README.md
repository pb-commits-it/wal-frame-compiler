# `wal-frame-compiler`

Offline, deterministic, stdlib-only Rust (`2021` edition, `#![forbid(unsafe_code)]`, zero external crates) binary WAL schema compiler, RocksDB legacy Castagnoli CRC-32C fixed-block framing encoder, strict torn-tail prefix recovery engine, and physical block forensic inspector.

## Subcommands

```text
wal-frame-compiler validate-schema --schema <PATH|-> [--format text|json]
wal-frame-compiler emit-rust       --schema <PATH|-> [--out <PATH|->]
wal-frame-compiler encode          --schema <PATH|-> --input <PATH|-> --out <PATH|->
wal-frame-compiler recover         --schema <PATH|-> --input <PATH|-> [--mode strict|tolerate-corrupt-tail] [--truncate-out <PATH>] [--format ndjson|json|text]
wal-frame-compiler inspect         --input <PATH|-> --block-size <N> [--format text|json]
```

## Wire & Integrity Guarantees

- **Checksums & Framing:** Castagnoli CRC-32C (RFC 3720 / iSCSI, reflected polynomial `0x82F63B78`) over `[record_type] || payload` with RocksDB masking (`rotate_right(15).wrapping_add(0xA282EAD8)`). Physical and logical recovery checks detect all single-bit flips of type, payload, CRC, and trailer bytes, and other corruptions except with probability `~2^-32`; block-exceeding lengths never masquerade as `TORN_PAYLOAD_EOF` (physical block-bounds check precedes EOF truncation check).
- **Observational RocksDB Legacy Header Boundary:** Because the legacy 7-byte header CRC covers `[type] || payload` and omits `length`:
  - A final-block corrupted `length` fitting inside the block whose declared end exceeds EOF is observationally indistinguishable from `TORN_PAYLOAD_EOF` in every mode (see vector `WAL-T07` in `tests/fixtures.json`).
  - `--mode tolerate-corrupt-tail` modifies only the CRC-32C verification step (CRC mismatch with no trailing non-zero bytes -> `torn_tail` / `TORN_TAIL_CRC_MISMATCH`). This applies to **the last non-zero block (the final block, or any block followed only by zero bytes, such as preallocated zero blocks)**.
  - Any fault classified as `corrupt_interior` fails closed (`exit 11`) in every mode; `--truncate-out` is written only on `clean` (`0`) or `torn_tail` (`4`).
- **Resource & DoS Caps:**
  - Schema: `<= 256 KiB`, `<= 4,096` lines, `<= 128` records, `<= 64` fields/record; user identifiers screened against all 15 `.walschema` DSL keywords (including `version`) and all 52 Rust strict/reserved keywords.
  - Segment: `<= schema.max_segment_bytes <= 64 MiB`; `<= 524,288` records (`E_IO_TOO_MANY_RECORDS`, exit `2`); `<= 2,097,152` decoded fields (`E_IO_TOO_MANY_FIELDS`, exit `2`). On exit-2 record/field cap halts, `stop_offset` is pinned to the rejected record's `record_start_offset`.
  - NDJSON line cap (`encode`): `36,700,160` bytes (`35 MiB`), sized for worst-case `16 MiB` hex-encoded `bytes` fields plus JSON envelope. A near-`16 MiB` `utf8` value composed heavily of JSON-escaped control characters (`\u0000`, up to 6x expansion) can exceed `35 MiB` and fails cleanly with `E_INPUT_LINE_TOO_LARGE` (exit `5`).
  - Memory discipline: exact-capacity copies (`reserve_exact`) for decoded `Bytes`/`Utf8` values and field vectors, bounded capped-growth reads, and `64 KiB` `BufWriter` streamed JSON output keep simultaneous worst-case peak address space comfortably under `1 GiB` (`ulimit -v 1048576`).
  - Output path safety: `--out` and `--truncate-out` refuse symlinks, non-regular targets, and any path aliasing an input file (exact path, canonical path, or Unix `(dev, ino)`), and write atomically via `create_new` temp file + `sync_all` + `rename` with zero output written on error.

## Offline Verification

Run the full offline verification suite via the wrapper script:

```bash
./scripts/verify.sh
```

Or invoke the 7 underlying offline `cargo` checks directly:

```bash
cargo fmt --check
cargo clippy --offline --locked --all-targets -- -D warnings
cargo clippy --offline --locked --all-targets --features mutants -- -D warnings
cargo test --offline --locked
cargo test --offline --locked --features mutants
cargo test --offline --locked --release
cargo build --offline --locked --release
```
