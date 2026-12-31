#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

export CARGO_NET_OFFLINE=true

# Static root-file invariants (compatible with git checkouts, worktrees, and archive exports)
if [[ -e .github || -L .github ]]; then
    echo "error: forbidden .github entry present in repository root" >&2
    exit 1
fi
if [[ -e build.rs || -L build.rs ]]; then
    echo "error: forbidden build.rs entry present in repository root" >&2
    exit 1
fi
if [[ -L LICENSE ]]; then
    echo "error: LICENSE must be a regular file, not a symlink" >&2
    exit 1
fi
if [[ -f LICENSE ]]; then
    :
else
    echo "error: required regular LICENSE file missing in repository root" >&2
    exit 1
fi

# Optional strict top-level tree allowlist for clean-archive / release verification
if [[ "${WAL_STRICT_TREE:-0}" == "1" ]]; then
    shopt -s dotglob nullglob
    for entry in "$REPO_ROOT"/*; do
        name="$(basename "$entry")"
        case "$name" in
            .|..|.git|.gitignore|Cargo.toml|Cargo.lock|LICENSE|README.md|assets|benches|scripts|src|tests|target)
                ;;
            *)
                echo "error: unexpected top-level repository entry: ${name}" >&2
                exit 1
                ;;
        esac
    done
    shopt -u dotglob nullglob
fi

# Respect caller-supplied CARGO_TARGET_DIR without modifying or deleting it
cargo fmt --check
cargo clippy --offline --locked --all-targets -- -D warnings
cargo clippy --offline --locked --all-targets --features mutants -- -D warnings
cargo test --offline --locked
cargo test --offline --locked --features mutants
cargo test --offline --locked --release
cargo build --offline --locked --release
cargo bench --offline --locked --bench frame_throughput -- --smoke --json

# Optional MSRV (Rust 1.85.0) verification gate
if [[ "${WAL_VERIFY_MSRV:-0}" == "1" ]]; then
    if command -v rustup >/dev/null 2>&1; then
        :
    else
        echo "error: WAL_VERIFY_MSRV=1 requires rustup on PATH" >&2
        exit 1
    fi
    INSTALLED_TOOLCHAINS="$(rustup toolchain list)"
    if [[ "$INSTALLED_TOOLCHAINS" == *"1.85.0"* ]]; then
        :
    else
        echo "error: WAL_VERIFY_MSRV=1 requires Rust 1.85.0 toolchain installed" >&2
        exit 1
    fi
    cargo +1.85.0 clippy --offline --locked --all-targets -- -D warnings
    cargo +1.85.0 clippy --offline --locked --all-targets --features mutants -- -D warnings
    cargo +1.85.0 test --offline --locked
    cargo +1.85.0 test --offline --locked --features mutants
    cargo +1.85.0 bench --offline --locked --bench frame_throughput -- --smoke --json
fi
