//! Property tests: encode-then-validate round-trips; validation never panics on any input.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    missing_docs,
    clippy::arithmetic_side_effects,
    clippy::type_complexity
)]

use proptest::prelude::*;
use sbtp_l2::cbor::{self, Value};
use sbtp_l2::{NewEdge, Rel, Span, Target, encode, validate};

/// An owned CBOR value, borrowed as a [`Value`] for encoding.
#[derive(Clone, Debug)]
enum Owned {
    Uint(u64),
    Nint(u64),
    Bytes(Vec<u8>),
    Text(String),
    Bool(bool),
    Null,
    Array(Vec<Owned>),
    Map(Vec<(String, Owned)>),
}

impl Owned {
    fn value(&self) -> Value<'_> {
        match self {
            Owned::Uint(n) => Value::Uint(*n),
            Owned::Nint(n) => Value::Nint(*n),
            Owned::Bytes(b) => Value::Bytes(b),
            Owned::Text(s) => Value::Text(s),
            Owned::Bool(b) => Value::Bool(*b),
            Owned::Null => Value::Null,
            Owned::Array(items) => Value::Array(items.iter().map(Owned::value).collect()),
            Owned::Map(entries) => Value::Map(
                entries
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.value()))
                    .collect(),
            ),
        }
    }
}

fn owned() -> impl Strategy<Value = Owned> {
    let leaf = prop_oneof![
        any::<u64>().prop_map(Owned::Uint),
        any::<u64>().prop_map(Owned::Nint),
        proptest::collection::vec(any::<u8>(), 0..40).prop_map(Owned::Bytes),
        ".{0,20}".prop_map(Owned::Text),
        any::<bool>().prop_map(Owned::Bool),
        Just(Owned::Null),
    ];
    leaf.prop_recursive(4, 32, 6, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..6).prop_map(Owned::Array),
            // Distinct keys: a map with two equal keys is no valid body.
            proptest::collection::btree_map(".{0,8}", inner, 0..6)
                .prop_map(|m| Owned::Map(m.into_iter().collect())),
        ]
    })
}

/// One edge: (target is a block?, rel choice, span).
#[derive(Clone, Debug)]
enum RelChoice {
    Core(usize),
    Unknown(String),
    Extension(String),
    Block([u8; 32]),
}

fn rel_choice() -> BoxedStrategy<RelChoice> {
    prop_oneof![
        (0usize..8).prop_map(RelChoice::Core),
        "[a-z][a-z0-9_]{0,10}".prop_map(RelChoice::Unknown),
        "[a-rt-z][a-z0-9_]{0,6}(\\.[a-z][a-z0-9_]{0,6}){1,3}".prop_map(RelChoice::Extension),
        any::<[u8; 32]>().prop_map(RelChoice::Block),
    ]
    .boxed()
}

#[derive(Clone, Debug)]
struct Plan {
    n: usize,
    /// For each parent, the rels of its causal edges (at least one).
    causal: Vec<Vec<(RelChoice, Option<(u16, u16)>)>>,
    blocks: Vec<([u8; 32], RelChoice)>,
    kind: String,
    body: Owned,
}

fn plan() -> impl Strategy<Value = Plan> {
    let edge = (rel_choice(), proptest::option::of((0u16..1000, 1u16..1000)));
    (0usize..=8).prop_flat_map(move |n| {
        (
            Just(n),
            proptest::collection::vec(proptest::collection::vec(edge.clone(), 1..3), n),
            proptest::collection::vec((any::<[u8; 32]>(), rel_choice()), 0..8),
            "[a-z][a-z0-9_]{0,6}(\\.[a-z][a-z0-9_]{0,6}){1,3}",
            owned(),
        )
            .prop_map(|(n, causal, blocks, kind, body)| Plan {
                n,
                causal,
                blocks,
                kind,
                body,
            })
    })
}

const CORE: [&str; 8] = sbtp_l2::CORE_VERBS;

fn rel(choice: &RelChoice, block_target: bool) -> Rel<'_> {
    match choice {
        // A block target allows only `cites` and `derived_from` among the core verbs (G10).
        RelChoice::Core(i) if block_target => {
            Rel::Core(if i % 2 == 0 { "cites" } else { "derived_from" })
        }
        RelChoice::Core(i) => Rel::Core(CORE[*i]),
        // A generated single label may be a core verb: it then reads back as one.
        RelChoice::Unknown(s) if CORE.contains(&s.as_str()) => {
            Rel::Core(if block_target { "cites" } else { s })
        }
        RelChoice::Unknown(s) => Rel::Unknown(s),
        RelChoice::Extension(s) => Rel::Extension(s),
        RelChoice::Block(id) => Rel::Block(id),
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn encode_then_validate_round_trips(plan in plan()) {
        let parents: Vec<[u8; 32]> = (0..plan.n).map(|i| [u8::try_from(i).unwrap() + 1; 32]).collect();
        let mut edges = Vec::new();
        let mut spans = Vec::new();
        for (p, list) in plan.causal.iter().enumerate() {
            for (choice, span) in list {
                let r = rel(choice, false);
                let span = span.filter(|_| matches!(r, Rel::Core("cites" | "refutes")));
                let meta = span.map(|(s, l)| ("span", Value::Array(vec![Value::Uint(s.into()), Value::Uint(l.into())])));
                edges.push(NewEdge { target: Target::Parent(p), rel: r, meta: meta.into_iter().collect() });
                spans.push(span.map(|(start, length)| Span { start, length }));
            }
        }
        for (id, choice) in &plan.blocks {
            // A block target never equals a parent; parents are [i + 1; 32], ids are random.
            prop_assume!(!parents.contains(id));
            edges.push(NewEdge { target: Target::Block(id), rel: rel(choice, true), meta: vec![] });
            spans.push(None);
        }
        prop_assume!(plan.kind != "sbtp.note");
        let body = plan.body.value();
        let payload = encode(&parents, &plan.kind, &edges, &body).unwrap();
        let env = validate(&parents, &payload).unwrap();
        prop_assert_eq!(env.kind, plan.kind.as_str());
        let mut body_bytes = Vec::new();
        cbor::encode(&body, &mut body_bytes);
        prop_assert_eq!(env.body, &body_bytes[..]);
        // Edges read back in order, repeats of an equal encoding once.
        let mut expected: Vec<(&NewEdge<'_>, Option<Span>)> = Vec::new();
        for (e, s) in edges.iter().zip(&spans) {
            if !expected.iter().any(|(x, _)| *x == e) {
                expected.push((e, *s));
            }
        }
        let read: Vec<_> = env.edges().collect();
        prop_assert_eq!(read.len(), expected.len());
        for (got, (want, span)) in read.iter().zip(expected) {
            prop_assert_eq!(got.target, want.target);
            prop_assert_eq!(got.rel, want.rel);
            prop_assert_eq!(got.span, span);
        }
        // Deterministic: re-encoding gives the same bytes.
        prop_assert_eq!(encode(&parents, &plan.kind, &edges, &body).unwrap(), payload);
    }

    #[test]
    fn validate_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..300), n in 0usize..4, zero in any::<bool>()) {
        let mut parents: Vec<[u8; 32]> = (0..n).map(|i| [u8::try_from(i).unwrap() + 1; 32]).collect();
        if zero && n > 0 {
            parents[0] = [0; 32];
        }
        if let Ok(env) = validate(&parents, &bytes) {
            for e in env.edges() {
                let _ = e.span.map(|s| sbtp_l2::slice_span(&bytes, s));
            }
            let _ = env.note_text();
        }
    }

    #[test]
    fn mutated_payloads_never_panic(plan in plan(), at in any::<usize>(), byte in any::<u8>(), op in 0u8..3) {
        prop_assume!(plan.kind != "sbtp.note");
        let parents: Vec<[u8; 32]> = (0..plan.n).map(|i| [u8::try_from(i).unwrap() + 1; 32]).collect();
        let edges: Vec<NewEdge<'_>> = plan.causal.iter().enumerate().map(|(p, list)| NewEdge {
            target: Target::Parent(p), rel: rel(&list[0].0, false), meta: vec![],
        }).collect();
        let mut payload = encode(&parents, &plan.kind, &edges, &plan.body.value()).unwrap();
        let at = at % payload.len();
        match op {
            0 => payload[at] = byte,
            1 => payload.insert(at, byte),
            _ => { payload.remove(at); }
        }
        if let Ok(env) = validate(&parents, &payload) {
            prop_assert!(env.edges().count() <= 64);
        }
    }
}
