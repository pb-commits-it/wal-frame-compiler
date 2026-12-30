#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

export CARGO_NET_OFFLINE=true

# Static root-file invariants (compatible with both git checkouts and archive exports)
if [[ -e .github || -L .github ]]; then
    echo "error: forbidden .github entry present in repository root" >&2
    exit 1
fi
if [[ -e build.rs || -L build.rs ]]; then
    echo "error: forbidden build.rs entry present in repository root" >&2
    exit 1
fi
if [[ ! -f LICENSE || -L LICENSE ]]; then
    echo "error: required regular LICENSE file missing in repository root" >&2
    exit 1
fi

# Respect caller-supplied CARGO_TARGET_DIR without modifying or deleting it
cargo fmt --check
cargo clippy --offline --locked --all-targets -- -D warnings
cargo clippy --offline --locked --all-targets --features mutants -- -D warnings
cargo test --offline --locked
cargo test --offline --locked --features mutants
cargo test --offline --locked --release
cargo build --offline --locked --release
