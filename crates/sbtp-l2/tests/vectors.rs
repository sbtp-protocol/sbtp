//! Replays `docs/test-vectors/l2-v1/` (format: `docs/test-vectors/README.md`, layer 2 section) and
//! checks that the files are exactly what the generator writes, that each negative vector
//! discriminates its rule, and that every error of `GRAMMAR.md` §6 has a vector.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    missing_docs,
    clippy::case_sensitive_file_extension_comparisons
)]

mod common;

use std::collections::BTreeSet;
use std::path::PathBuf;

use common::{cases, files, unhex};
use sbtp_l2::{slice_span, validate};

/// The error names of GRAMMAR §6, in order.
const ERRORS: [&str; 30] = [
    "ZeroParent",
    "Truncated",
    "TrailingBytes",
    "Malformed",
    "NonShortestForm",
    "IndefiniteLength",
    "Float",
    "Tag",
    "SimpleValue",
    "MapKeyNotText",
    "MapKeysUnsorted",
    "DuplicateMapKey",
    "InvalidUtf8",
    "TooDeep",
    "BadEnvelope",
    "UnsupportedGrammarVersion",
    "InvalidKind",
    "BadEdges",
    "TooManyEdges",
    "EdgeShape",
    "EdgeTargetValue",
    "ParentIndexOutOfRange",
    "BlockTargetIsParent",
    "BadMeta",
    "InvalidVerb",
    "TargetFormNotAllowed",
    "BadSpan",
    "EdgeOrder",
    "UncoveredParent",
    "BadNoteBody",
];

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/test-vectors/l2-v1")
}

fn parents_of(v: &serde_json::Value) -> Vec<[u8; 32]> {
    v["parents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| unhex(p.as_str().unwrap()).try_into().unwrap())
        .collect()
}

#[test]
fn files_are_what_the_generator_writes() {
    let expected = files();
    let mut on_disk: Vec<String> = std::fs::read_dir(dir())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".json"))
        .collect();
    on_disk.sort();
    let names: Vec<String> = expected.iter().map(|(n, _)| n.clone()).collect();
    assert_eq!(on_disk, names);
    for (name, text) in expected {
        let disk = std::fs::read_to_string(dir().join(&name)).unwrap();
        assert_eq!(disk, text, "{name} differs from the generator");
    }
    // GRAMMAR §8 / README: 70 vectors, 13 valid, 1 reader vector, 56 negative.
    assert_eq!(names.len(), 70);
}

#[test]
fn every_vector_gives_its_expected_result() {
    for entry in std::fs::read_dir(dir()).unwrap() {
        let path = entry.unwrap().path();
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let name = v["name"].as_str().unwrap();
        assert_eq!(path.file_stem().unwrap().to_str().unwrap(), name);
        let parents = parents_of(&v);
        let payload = unhex(v["payload_hex"].as_str().unwrap());
        let result = validate(&parents, &payload);
        if let Some(slice) = v["expected"]["slice_hex"].as_str() {
            // Reader vector: the span of the first edge, applied to the raw target payload.
            let envelope = result.expect("span_raw_text payload is valid");
            let span = envelope.edges().next().unwrap().span.unwrap();
            let target = unhex(v["target_hex"].as_str().unwrap());
            assert_eq!(slice_span(&target, span).unwrap(), unhex(slice), "{name}");
            assert!(std::str::from_utf8(&unhex(slice)).is_ok());
            continue;
        }
        let got = result.map_or_else(|e| e.to_string(), |_| "valid".into());
        assert_eq!(got, v["expected"].as_str().unwrap(), "{name}");
    }
}

#[test]
fn every_negative_vector_discriminates_its_rule() {
    for c in cases() {
        if c.expected == "valid" {
            continue;
        }
        let (bad, good) = ((c.build)(true), (c.build)(false));
        assert_ne!(bad, good, "{}", c.name);
        let err = validate(&bad.parents, &bad.payload).unwrap_err();
        assert_eq!(err.to_string(), c.expected, "{}", c.name);
        assert!(
            validate(&good.parents, &good.payload).is_ok(),
            "{}: repaired payload rejected: {:?}",
            c.name,
            validate(&good.parents, &good.payload)
        );
    }
}

#[test]
fn every_error_has_a_vector() {
    let tested: BTreeSet<&str> = cases()
        .iter()
        .map(|c| c.expected)
        .filter(|e| *e != "valid")
        .collect();
    let all: BTreeSet<&str> = ERRORS.into_iter().collect();
    assert_eq!(tested, all);
}
