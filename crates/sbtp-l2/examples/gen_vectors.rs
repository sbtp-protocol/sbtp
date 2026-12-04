//! Generator of the layer 2 test vectors: `docs/test-vectors/l2-v1/` (`GRAMMAR.md`) and
//! `docs/test-vectors/takedown-v1/` (`TAKEDOWN.md` §3).
//!
//! ```text
//! cargo run -p sbtp-l2 --features vector-gen --example gen_vectors            # write missing files
//! cargo run -p sbtp-l2 --features vector-gen --example gen_vectors -- --check # verify, write nothing
//! ```
//!
//! The cases, their expected results and their repaired twins are in `tests/common/mod.rs` and
//! `tests/common/takedown.rs`, shared with the tests. Before writing or checking, every case is run
//! through `sbtp-l2`: the vector must give its expected result and its repaired twin its own
//! (valid, but for one step-order case); any disagreement aborts. In write mode an existing file that differs is an error, never overwritten (a published
//! vector never changes, `docs/test-vectors/README.md`). `--check` also fails on a missing or an
//! extra file. Tooling: it reads no network input.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    missing_docs,
    clippy::arithmetic_side_effects,
    clippy::case_sensitive_file_extension_comparisons
)]

#[path = "../tests/common/mod.rs"]
mod common;

use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let check = match std::env::args().nth(1).as_deref() {
        None => false,
        Some("--check") => true,
        Some(other) => panic!("unknown argument {other}; usage: gen_vectors [--check]"),
    };
    let sets = [
        ("l2-v1", common::cases(), common::files()),
        (
            "takedown-v1",
            common::takedown::cases(),
            common::takedown::files(),
        ),
    ];
    let mut failures = 0;
    for (set, cases, files) in &sets {
        failures += run_set(set, cases, files, check);
    }
    if failures == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn result(parents: &[[u8; 32]], payload: &[u8]) -> String {
    sbtp_l2::validate(parents, payload).map_or_else(|e| e.to_string(), |_| "valid".into())
}

/// Checks the cases of one set against `sbtp-l2`, then writes or checks its files. Returns the
/// number of file failures.
fn run_set(set: &str, cases: &[common::Case], files: &[(String, String)], check: bool) -> usize {
    for c in cases {
        let bad = (c.build)(true);
        let got = result(&bad.parents, &bad.payload);
        assert_eq!(got, c.expected, "{}: library disagrees", c.name);
        if c.expected != "valid" {
            let good = (c.build)(false);
            let got = result(&good.parents, &good.payload);
            assert_eq!(got, c.twin, "{}: the repaired payload gives {got}", c.name);
        }
    }
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/test-vectors")
        .join(set);
    let mut failures = 0;
    for (name, text) in files {
        let path = dir.join(name);
        match std::fs::read_to_string(&path) {
            Ok(existing) if existing == *text => {}
            Ok(_) => {
                eprintln!("DIFFERS: {set}/{name}");
                failures += 1;
            }
            Err(_) if check => {
                eprintln!("MISSING: {set}/{name}");
                failures += 1;
            }
            Err(_) => {
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::write(&path, text).unwrap();
                println!("wrote {set}/{name}");
            }
        }
    }
    for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with(".json") && !files.iter().any(|(n, _)| *n == name) {
            eprintln!("EXTRA: {set}/{name}");
            failures += 1;
        }
    }
    println!("{set}: {} vectors, {failures} failure(s)", files.len());
    failures
}
