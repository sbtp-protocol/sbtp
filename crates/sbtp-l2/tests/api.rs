//! Targeted tests of the API and of the profile details the vectors do not pin.
//!
//! Which error is reported for a payload with several defects inside one step of GRAMMAR §6 is an
//! implementation choice, not an interoperability requirement (GRAMMAR §6); the tests below that
//! pin such a choice (`head_level_profile_details`, `step_6_reports_edge_order_before_coverage`)
//! only keep this implementation stable.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

use sbtp_l2::cbor::{Value, check_profile};
use sbtp_l2::{L2Error, NewEdge, Rel, Span, Target, encode, slice_span, validate};

const P0: [u8; 32] = [0x11; 32];
const P1: [u8; 32] = [0x22; 32];

fn edge(p: usize, rel: &str) -> NewEdge<'_> {
    NewEdge {
        target: Target::Parent(p),
        rel: Rel::Core(rel),
        meta: vec![],
    }
}

#[test]
fn head_level_profile_details() {
    for (bytes, err) in [
        (&[0xf8, 0x10][..], L2Error::Malformed), // two-byte simple value below 32
        (&[0xf8, 0x20], L2Error::SimpleValue),
        (&[0xf8], L2Error::Truncated),
        (&[0xff], L2Error::Malformed), // a lone break
        (&[0x1f], L2Error::Malformed), // indefinite unsigned integer
        (&[0xdf], L2Error::Malformed), // indefinite tag
        (&[0x5f, 0xff], L2Error::IndefiniteLength),
        (&[0xbf, 0xff], L2Error::IndefiniteLength),
        (&[0xf9, 0x00], L2Error::Truncated), // a float cut short
        (&[0xfb, 0, 0, 0, 0, 0, 0, 0, 0], L2Error::Float),
        (&[0xf0], L2Error::SimpleValue),
        (&[0x1d], L2Error::Malformed),
        (&[0x19, 0x00, 0xff], L2Error::NonShortestForm),
        (&[0x1a, 0x00, 0x00, 0xff, 0xff], L2Error::NonShortestForm),
        (
            &[0x1b, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff],
            L2Error::NonShortestForm,
        ),
        (
            &[0x3b, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff],
            L2Error::NonShortestForm,
        ),
        (
            &[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            L2Error::Truncated,
        ),
        (
            &[0xbb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            L2Error::Truncated,
        ),
        (
            &[0x7b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            L2Error::Truncated,
        ),
        (&[0xa1, 0x61, 0xff, 0x00], L2Error::InvalidUtf8), // a key that is not UTF-8
        (&[0x82, 0x00], L2Error::Truncated),
    ] {
        assert_eq!(check_profile(bytes), Err(err), "{bytes:02x?}");
    }
    for ok in [
        &[0xf4][..],
        &[0xf5],
        &[0xf6],
        &[0x1b, 0, 0, 0, 1, 0, 0, 0, 0],
        &[0x80],
    ] {
        assert_eq!(check_profile(ok), Ok(()), "{ok:02x?}");
    }
}

#[test]
fn depth_counts_empty_containers_and_maps() {
    // 16 nested arrays then an empty map at depth 17.
    let mut deep = vec![0x81; 16];
    deep.push(0xa0);
    assert_eq!(check_profile(&deep), Err(L2Error::TooDeep));
    deep.truncate(15);
    deep.push(0xa0);
    assert_eq!(check_profile(&deep), Ok(()));
    // Siblings do not add depth: [[...15...], [...15...]] at depth 16 each.
    let mut wide = vec![0x82];
    for _ in 0..2 {
        wide.extend([0x81; 14]);
        wide.push(0x80);
    }
    assert_eq!(check_profile(&wide), Ok(()));
}

#[test]
fn encode_round_trips_and_reads_back() {
    let span = Value::Array(vec![Value::Uint(0), Value::Uint(5)]);
    let edges = [
        edge(0, "derived_from"),
        NewEdge {
            meta: vec![("span", span)],
            ..edge(0, "cites")
        },
        edge(1, "in"),
        NewEdge {
            target: Target::Block(&[0xb0; 32]),
            ..edge(1, "cites")
        },
    ];
    let body = Value::Map(vec![("text", Value::Text("hello"))]);
    let payload = encode(&[P0, P1], "sbtp.note", &edges, &body).unwrap();
    assert_eq!(payload[..4], [0xa4, 0x61, 0x76, 0x01]);
    let env = validate(&[P0, P1], &payload).unwrap();
    assert_eq!(env.kind, "sbtp.note");
    assert_eq!(env.note_text(), Some("hello"));
    let read: Vec<_> = env.edges().collect();
    assert_eq!(read.len(), 4);
    assert_eq!(read[1].rel, Rel::Core("cites"));
    assert_eq!(
        read[1].span,
        Some(Span {
            start: 0,
            length: 5
        })
    );
    assert_eq!(read[3].target, Target::Block(&[0xb0; 32]));
    assert_eq!(read[3].span, None);
}

#[test]
fn encode_refuses_what_validate_refuses() {
    let dup = Value::Map(vec![("a", Value::Uint(0)), ("a", Value::Uint(1))]);
    assert_eq!(
        encode(&[], "ex.doc", &[], &dup),
        Err(L2Error::DuplicateMapKey)
    );
    assert_eq!(
        encode(&[P0], "ex.doc", &[], &Value::Null),
        Err(L2Error::UncoveredParent)
    );
    assert_eq!(
        encode(&[], "Doc", &[], &Value::Null),
        Err(L2Error::InvalidKind)
    );
    let note = Value::Map(vec![("txt", Value::Text("x"))]);
    assert_eq!(
        encode(&[], "sbtp.note", &[], &note),
        Err(L2Error::BadNoteBody)
    );
}

#[test]
fn repeated_edges_are_one_edge() {
    let edges = [
        edge(0, "in"),
        edge(0, "in"),
        edge(0, "replies_to"),
        edge(0, "in"),
    ];
    let payload = encode(&[P0], "ex.doc", &edges, &Value::Null).unwrap();
    let env = validate(&[P0], &payload).unwrap();
    let rels: Vec<_> = env.edges().map(|e| e.rel).collect();
    assert_eq!(rels, [Rel::Core("in"), Rel::Core("replies_to")]);
}

#[test]
fn rel_forms() {
    let rels = [
        Rel::Unknown("endorses"),
        Rel::Unknown("sbtp"),
        Rel::Extension("ex.a_b.c9"),
        Rel::Block(&[7; 32]),
    ];
    for rel in rels {
        let e = NewEdge {
            rel,
            ..edge(0, "in")
        };
        let payload = encode(&[P0], "ex.doc", &[e], &Value::Null).unwrap();
        assert_eq!(
            validate(&[P0], &payload)
                .unwrap()
                .edges()
                .next()
                .unwrap()
                .rel,
            rel
        );
    }
    for bad in ["sbtp.x", "ex.", ".ex", "ex..a", "1ex.a", "ex.a-b", "ex.é"] {
        let e = NewEdge {
            rel: Rel::Extension(bad),
            ..edge(0, "in")
        };
        assert_eq!(
            encode(&[P0], "ex.doc", &[e], &Value::Null),
            Err(L2Error::InvalidVerb),
            "{bad}"
        );
    }
    // A core verb outside its row (G10), and a block target that is a parent (G6).
    let e = NewEdge {
        target: Target::Block(&[9; 32]),
        ..edge(0, "supersedes")
    };
    assert_eq!(
        encode(&[], "ex.doc", &[e], &Value::Null),
        Err(L2Error::TargetFormNotAllowed)
    );
}

#[test]
fn step_6_reports_edge_order_before_coverage() {
    // [p1, p0] with N = 2 breaks the order and, read in edge order, the coverage start.
    let edges = [edge(1, "in"), edge(0, "in")];
    assert_eq!(
        encode(&[P0, P1], "ex.doc", &edges, &Value::Null),
        Err(L2Error::EdgeOrder)
    );
}

#[test]
fn step_5_errors_come_before_step_6() {
    // An out-of-order edge first, then an edge with an invalid verb: the verb wins.
    let edges = [
        edge(1, "in"),
        edge(0, "in"),
        NewEdge {
            rel: Rel::Core("x.Y"),
            ..edge(0, "in")
        },
    ];
    assert_eq!(
        encode(&[P0, P1], "ex.doc", &edges, &Value::Null),
        Err(L2Error::InvalidVerb)
    );
}

#[test]
fn huge_parent_index() {
    let payload = encode(&[P0], "ex.doc", &[edge(0, "in")], &Value::Null).unwrap();
    // Replace `p: 0` (61 70 00) with `p: 2^64 - 1`.
    let at = payload
        .windows(3)
        .position(|w| w == [0x61, 0x70, 0x00])
        .unwrap();
    let mut big = payload[..at + 2].to_vec();
    big.extend([0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
    big.extend(&payload[at + 3..]);
    assert_eq!(validate(&[P0], &big), Err(L2Error::ParentIndexOutOfRange));
}

#[test]
fn span_reader_rule() {
    let target = b"0123456789";
    assert_eq!(
        slice_span(
            target,
            Span {
                start: 2,
                length: 3
            }
        ),
        Some(&b"234"[..])
    );
    assert_eq!(
        slice_span(
            target,
            Span {
                start: 7,
                length: 3
            }
        ),
        Some(&b"789"[..])
    );
    assert_eq!(
        slice_span(
            target,
            Span {
                start: 8,
                length: 3
            }
        ),
        None
    );
    assert_eq!(
        slice_span(
            target,
            Span {
                start: u16::MAX,
                length: u16::MAX
            }
        ),
        None
    );
}

#[test]
fn error_names_are_the_variant_names() {
    assert_eq!(
        L2Error::UnsupportedGrammarVersion.to_string(),
        "UnsupportedGrammarVersion"
    );
}
