//! Replays `docs/test-vectors/takedown-v1/` (`TAKEDOWN.md` §3), checks that the files are exactly
//! what the generator writes and that each negative vector discriminates its rule, and tests the
//! read API of the two kinds (`Envelope::erase_targets`, `Envelope::notice`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    missing_docs,
    clippy::case_sensitive_file_extension_comparisons
)]

mod common;

use std::path::PathBuf;

use common::takedown::{ERASE, NOTICE, cases, files, key};
use common::{Built, a, be, blk, built, env, m, parents, pe, pm, t, u, unhex};
use sbtp_l2::{Action, BlockTarget, Envelope, L2Error, validate};

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/test-vectors/takedown-v1")
}

fn result(b: &Built) -> String {
    validate(&b.parents, &b.payload).map_or_else(|e| e.to_string(), |_| "valid".into())
}

fn case(name: &str) -> Built {
    let c = cases().into_iter().find(|c| c.name == name).unwrap();
    (c.build)(true)
}

fn valid(b: &Built) -> Envelope<'_> {
    validate(&b.parents, &b.payload).unwrap()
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
    // README: 47 vectors, 15 valid, 31 single-defect negative, 1 step-order case.
    assert_eq!(names.len(), 47);
}

#[test]
fn every_vector_gives_its_expected_result() {
    for entry in std::fs::read_dir(dir()).unwrap() {
        let path = entry.unwrap().path();
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let name = v["name"].as_str().unwrap();
        assert_eq!(path.file_stem().unwrap().to_str().unwrap(), name);
        let parents: Vec<[u8; 32]> = v["parents"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| unhex(p.as_str().unwrap()).try_into().unwrap())
            .collect();
        let payload = unhex(v["payload_hex"].as_str().unwrap());
        let got = validate(&parents, &payload).map_or_else(|e| e.to_string(), |_| "valid".into());
        assert_eq!(got, v["expected"].as_str().unwrap(), "{name}");
    }
}

#[test]
fn every_negative_vector_discriminates_its_rule() {
    let mut errors = std::collections::BTreeSet::new();
    for c in cases() {
        if c.expected == "valid" {
            continue;
        }
        let (bad, good) = ((c.build)(true), (c.build)(false));
        assert_ne!(bad, good, "{}", c.name);
        assert_eq!(result(&bad), c.expected, "{}", c.name);
        assert_eq!(result(&good), c.twin, "{}: repaired twin", c.name);
        errors.insert(c.expected);
    }
    assert!(errors.contains("BadEraseRequest") && errors.contains("BadNotice"));
}

#[test]
fn erase_targets_are_every_parent() {
    let b = case("erase_eight_targets");
    let targets: Vec<u8> = valid(&b).erase_targets().unwrap().collect();
    assert_eq!(targets, (0..8).collect::<Vec<u8>>());
    assert!(valid(&b).notice().is_none());
    let b = case("erase_one_target");
    assert_eq!(valid(&b).erase_targets().unwrap().collect::<Vec<_>>(), [0]);
}

#[test]
fn notice_reads_its_fields() {
    let b = case("notice_block_targets");
    let n = valid(&b).notice().unwrap();
    assert!(valid(&b).erase_targets().is_none());
    assert_eq!(
        (n.action, n.category, n.reference),
        (Action::Deny, "illegal", Some("case-1"))
    );
    assert_eq!(n.keys().count(), 0);
    let targets: Vec<_> = n.block_targets().collect();
    assert_eq!(
        targets,
        [BlockTarget::Parent(1), BlockTarget::Block(blk(1))]
    );

    let b = case("notice_key_only");
    let n = valid(&b).notice().unwrap();
    assert_eq!(
        (n.action, n.category, n.reference),
        (Action::Undeny, "other", None)
    );
    assert_eq!(
        n.keys().collect::<Vec<_>>(),
        [<[u8; 32]>::try_from(key(0)).unwrap()]
    );
    assert_eq!(n.block_targets().count(), 0);

    let b = case("notice_unknown_category");
    assert_eq!(valid(&b).notice().unwrap().category, "other");
    let b = case("notice_63_block_edges");
    assert_eq!(valid(&b).notice().unwrap().block_targets().count(), 63);
    let note = built(vec![], &env("sbtp.note", vec![], common::note("hi")));
    assert!(valid(&note).notice().is_none() && valid(&note).erase_targets().is_none());
}

/// TAKEDOWN N1 with G8: `meta` on the feed edge is accepted; an identical repeat is one edge;
/// two `in` edges that differ in `meta` are two edges naming the feed root.
#[test]
fn feed_edge_meta_and_repeats() {
    let body = || m(vec![("action", t("deny")), ("category", t("illegal"))]);
    let tagged = || pm(0, "in", m(vec![("x", u(1))]));
    let build = |edges| built(parents(1), &env(NOTICE, edges, body()));
    let target = || be(blk(1), "cites");
    assert_eq!(result(&build(vec![tagged(), target()])), "valid");
    assert_eq!(
        result(&build(vec![pe(0, "in"), pe(0, "in"), target()])),
        "valid"
    );
    let two = build(vec![pe(0, "in"), tagged(), target()]);
    assert_eq!(result(&two), L2Error::BadNotice.to_string());
}

/// Edge cases of N4 the vectors do not pin.
#[test]
fn notice_body_bounds() {
    let build = |extra: Vec<(&str, common::C)>| {
        let mut entries = vec![("action", t("deny")), ("category", t("illegal"))];
        entries.extend(extra);
        built(
            parents(1),
            &env(NOTICE, vec![pe(0, "in"), be(blk(1), "cites")], m(entries)),
        )
    };
    let bad = L2Error::BadNotice.to_string();
    assert_eq!(result(&build(vec![("ref", t(""))])), bad);
    assert_eq!(result(&build(vec![("keys", a(vec![]))])), bad);
    assert_eq!(result(&build(vec![("ref", u(1))])), bad);
    let long = "c".repeat(33);
    let b = built(
        parents(1),
        &env(
            NOTICE,
            vec![pe(0, "in"), be(blk(1), "cites")],
            m(vec![("action", t("deny")), ("category", t(&long))]),
        ),
    );
    assert_eq!(result(&b), bad);
    let no_action = built(
        parents(1),
        &env(
            NOTICE,
            vec![pe(0, "in"), be(blk(1), "cites")],
            m(vec![("category", t("illegal"))]),
        ),
    );
    assert_eq!(result(&no_action), bad);
    let repeat = build(vec![(
        "keys",
        a(vec![common::C::B(key(1)), common::C::B(key(1))]),
    )]);
    assert_eq!(result(&repeat), "valid");
    // An erase request over 9 parents breaks E1 (1 to 8), even though layer 0 caps parents at 8.
    let edges = (0..9).map(|i| pe(i, "retracts")).collect();
    assert_eq!(
        result(&built(parents(9), &env(ERASE, edges, m(vec![])))),
        "BadEraseRequest"
    );
}
