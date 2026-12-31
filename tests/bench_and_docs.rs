#![forbid(unsafe_code)]

mod common;

use std::fs;

use common::manifest_dir;

#[test]
fn release_metadata_cargo_toml_and_v3_lockfile_invariants() {
    let root = manifest_dir();

    // Cargo.toml checks
    let manifest = fs::read_to_string(root.join("Cargo.toml")).expect("read Cargo.toml");
    assert!(manifest.contains("name = \"wal-frame-compiler\""));
    assert!(manifest.contains("version = \"0.2.0\""));
    assert!(manifest.contains("edition = \"2021\""));
    assert!(manifest.contains("rust-version = \"1.85\""));
    assert!(manifest.contains("publish = false"));
    assert!(manifest.contains("license = \"MIT\""));
    assert!(manifest.contains("[[bench]]"));
    assert!(manifest.contains("name = \"frame_throughput\""));
    assert!(manifest.contains("harness = false"));

    // Cargo.lock checks: version = 3, single root package 0.2.0, 0 external crates
    let lock = fs::read_to_string(root.join("Cargo.lock")).expect("read Cargo.lock");
    assert!(
        lock.lines().any(|l| l.trim() == "version = 3"),
        "Cargo.lock must remain version = 3 for MSRV 1.85 compatibility"
    );
    let pkgs: Vec<&str> = lock.lines().filter(|l| l.trim() == "[[package]]").collect();
    assert_eq!(pkgs.len(), 1, "Cargo.lock must contain exactly 1 package");
    assert!(lock.contains("name = \"wal-frame-compiler\""));
    assert!(lock.contains("version = \"0.2.0\""));
}

#[test]
fn benchmark_source_and_verify_script_invariants() {
    let root = manifest_dir();

    // Benchmark file exists as regular file with safety and CLI compatibility guarantees
    let bench_path = root.join("benches/frame_throughput.rs");
    let bench_meta = fs::symlink_metadata(&bench_path).expect("benches/frame_throughput.rs");
    assert!(bench_meta.file_type().is_file() && !bench_meta.file_type().is_symlink());
    let bench_src = fs::read_to_string(&bench_path).expect("read bench");
    assert!(bench_src.contains("#![forbid(unsafe_code)]"));
    assert!(bench_src.contains("\"--bench\""));
    assert!(bench_src.contains("\"--smoke\""));
    assert!(bench_src.contains("\"--json\""));
    assert!(bench_src.contains("\"--iterations\""));
    assert!(bench_src.contains("as_nanos().max(1)"));
    for workload in [
        "crc32c_32k_block",
        "frame_encode_small_64b",
        "frame_encode_multiblock_96k",
        "recover_in_memory_vs_streaming",
        "segmented_lsn_seek_sparse_index",
    ] {
        assert!(
            bench_src.contains(workload),
            "benches/frame_throughput.rs missing workload '{workload}'"
        );
    }

    // Hardened scripts/verify.sh invariants
    let verify_src =
        fs::read_to_string(root.join("scripts/verify.sh")).expect("read scripts/verify.sh");
    assert!(verify_src.contains("set -euo pipefail"));
    assert!(verify_src.contains("CARGO_NET_OFFLINE=true"));
    assert!(verify_src.contains("WAL_STRICT_TREE"));
    assert!(verify_src.contains("WAL_VERIFY_MSRV"));
    assert!(verify_src.contains("frame_throughput -- --smoke --json"));
    assert!(
        !verify_src.contains("| grep -q"),
        "verify.sh must not pipe into grep -q under pipefail"
    );
    assert!(
        !verify_src.contains(") ||"),
        "verify.sh must not use subshell ') ||' set -e bypass"
    );
    for line in verify_src.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        assert!(
            !trimmed.starts_with("! "),
            "verify.sh must not use bare '! cmd' negation: {trimmed}"
        );
    }
}

#[test]
fn standalone_svg_plates_are_safe_self_contained_and_embedded_in_readme() {
    let root = manifest_dir();
    let readme = fs::read_to_string(root.join("README.md")).expect("read README.md");

    for rel in [
        "assets/wal-framing-architecture.svg",
        "assets/recovery-and-fault-matrix.svg",
    ] {
        let path = root.join(rel);
        let meta =
            fs::symlink_metadata(&path).unwrap_or_else(|e| panic!("missing SVG plate {rel}: {e}"));
        assert!(
            meta.file_type().is_file() && !meta.file_type().is_symlink(),
            "{rel} must be a regular file"
        );
        let text = fs::read_to_string(&path).expect("read SVG");
        let lower = text.to_ascii_lowercase();

        assert!(
            text.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"),
            "{rel} must start with UTF-8 XML declaration"
        );
        assert!(text.contains("<svg "), "{rel} must contain <svg> root");
        assert!(
            text.contains("viewBox=\""),
            "{rel} must declare explicit viewBox"
        );
        assert!(
            text.trim_end().ends_with("</svg>"),
            "{rel} must close </svg>"
        );
        assert!(
            !lower.contains("<script"),
            "{rel} must contain zero <script> elements"
        );

        // Zero inline event handler attributes (on*=)
        for forbidden_attr in [
            "onload=",
            "onclick=",
            "onerror=",
            "onmouseover=",
            "onfocus=",
            "onanimation",
        ] {
            assert!(
                !lower.contains(forbidden_attr),
                "{rel} contains forbidden event handler {forbidden_attr}"
            );
        }

        // Zero external http:// or https:// loads (only standard SVG xmlns allowed)
        let stripped_xmlns = text.replace("xmlns=\"http://www.w3.org/2000/svg\"", "");
        let stripped_lower = stripped_xmlns.to_ascii_lowercase();
        assert!(
            !stripped_lower.contains("http://") && !stripped_lower.contains("https://"),
            "{rel} must not reference external http(s) resources"
        );

        assert!(
            readme.contains(rel),
            "README.md must reference SVG plate {rel}"
        );
    }

    // README honestly documents raw single-segment limits beside WAL-T07 and MANIFEST.walset protection
    assert!(readme.contains("WAL-T07"));
    assert!(readme.contains("MANIFEST.walset"));
    assert!(readme.contains("E_SEG_MANIFEST_MISMATCH"));
    assert!(readme.contains("quarantine/"));
    assert!(readme.contains("--break-stale-lock"));
    assert!(readme.contains("SARIF 2.1.0"));
}
