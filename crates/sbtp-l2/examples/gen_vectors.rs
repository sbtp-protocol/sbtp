//! Generator of the layer 2 grammar test vectors, `docs/test-vectors/l2-v1/` (`GRAMMAR.md`).
//!
//! ```text
//! cargo run -p sbtp-l2 --features vector-gen --example gen_vectors            # write missing files
//! cargo run -p sbtp-l2 --features vector-gen --example gen_vectors -- --check # verify, write nothing
//! ```
//!
//! The cases, their expected results and their repaired twins are in `tests/common/mod.rs`, shared
//! with `tests/vectors.rs`. Before writing or checking, every case is run through `sbtp-l2`: the
//! vector must give its expected result and its repaired twin must be valid; any disagreement
//! aborts. In write mode an existing file that differs is an error, never overwritten (a published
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
    for c in common::cases() {
        let bad = (c.build)(true);
        let got = sbtp_l2::validate(&bad.parents, &bad.payload).map(|_| ());
        let got = got.map_or_else(|e| e.to_string(), |()| "valid".into());
        assert_eq!(got, c.expected, "{}: library disagrees", c.name);
        if c.expected != "valid" {
            let good = (c.build)(false);
            assert!(
                sbtp_l2::validate(&good.parents, &good.payload).is_ok(),
                "{}: the repaired payload is not valid",
                c.name
            );
        }
    }
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/test-vectors/l2-v1");
    let files = common::files();
    let mut failures = 0;
    for (name, text) in &files {
        let path = dir.join(name);
        match std::fs::read_to_string(&path) {
            Ok(existing) if existing == *text => {}
            Ok(_) => {
                eprintln!("DIFFERS: {name}");
                failures += 1;
            }
            Err(_) if check => {
                eprintln!("MISSING: {name}");
                failures += 1;
            }
            Err(_) => {
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::write(&path, text).unwrap();
                println!("wrote {name}");
            }
        }
    }
    for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with(".json") && !files.iter().any(|(n, _)| *n == name) {
            eprintln!("EXTRA: {name}");
            failures += 1;
        }
    }
    println!("{} vectors, {failures} failure(s)", files.len());
    if failures == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
