//! The layer 2 test vector cases (`docs/test-vectors/l2-v1/`), shared by the generator
//! (`examples/gen_vectors.rs`) and the tests (`tests/vectors.rs`).
//!
//! Payloads are built with a CBOR writer of their own, independent of `sbtp-l2`: it writes maps in
//! the order given (so that unsorted keys can be written) and accepts pre-encoded items with their
//! diagnostic notation (for the encodings the profile rejects). The expected result of every case
//! is stated here by construction; `sbtp-l2` is checked against it, never the other way round.
//!
//! Every negative case is a function of one switch, `bad`: `build(true)` is the vector,
//! `build(false)` the same payload with the single defect repaired, which MUST be valid. That is
//! the discrimination check: a vector cannot fail on any rule but its target (`tests/vectors.rs`).
//!
//! Parent and block identifiers are fixed byte patterns, not real blocks: the grammar treats them
//! as opaque 32-byte values. No key is involved.

#![allow(
    dead_code,
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::fn_params_excessive_bools,
    clippy::too_many_lines,
    clippy::missing_panics_doc,
    clippy::bool_to_int_with_if,
    clippy::decimal_bitwise_operands,
    clippy::needless_for_each
)]

use std::fmt::Write as _;

pub mod takedown;

/// A CBOR item as the generator writes it.
#[derive(Clone, Debug)]
pub enum C {
    U(u64),
    /// The negative integer `-1 - n`.
    N(u64),
    B(Vec<u8>),
    T(String),
    A(Vec<C>),
    /// Entries in the order given, keys of any type.
    M(Vec<(C, C)>),
    /// A simple value: 20 false, 21 true, 22 null, 23 undefined.
    S(u8),
    /// Pre-encoded bytes and their diagnostic notation.
    Raw(Vec<u8>, String),
}

fn head(out: &mut Vec<u8>, major: u8, arg: u64) {
    let m = major << 5;
    match arg {
        0..=23 => out.push(m | arg as u8),
        24..=0xff => out.extend([m | 24, arg as u8]),
        0x100..=0xffff => {
            out.push(m | 25);
            out.extend((arg as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(m | 26);
            out.extend((arg as u32).to_be_bytes());
        }
        _ => {
            out.push(m | 27);
            out.extend(arg.to_be_bytes());
        }
    }
}

impl C {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write(&mut out);
        out
    }

    fn write(&self, out: &mut Vec<u8>) {
        match self {
            C::U(n) => head(out, 0, *n),
            C::N(n) => head(out, 1, *n),
            C::B(b) => {
                head(out, 2, b.len() as u64);
                out.extend(b);
            }
            C::T(s) => {
                head(out, 3, s.len() as u64);
                out.extend(s.as_bytes());
            }
            C::A(items) => {
                head(out, 4, items.len() as u64);
                items.iter().for_each(|i| i.write(out));
            }
            C::M(entries) => {
                head(out, 5, entries.len() as u64);
                for (k, v) in entries {
                    k.write(out);
                    v.write(out);
                }
            }
            C::S(v) => out.push(0xe0 | v),
            C::Raw(bytes, _) => out.extend(bytes),
        }
    }

    /// CBOR diagnostic notation (RFC 8949 §8).
    pub fn diag(&self) -> String {
        match self {
            C::U(n) => n.to_string(),
            C::N(n) => format!("-{}", u128::from(*n) + 1),
            C::B(b) => format!("h'{}'", hex(b)),
            C::T(s) => format!("{s:?}"),
            C::A(items) => {
                let items: Vec<_> = items.iter().map(C::diag).collect();
                format!("[{}]", items.join(", "))
            }
            C::M(entries) => {
                let entries: Vec<_> = entries
                    .iter()
                    .map(|(k, v)| format!("{}: {}", k.diag(), v.diag()))
                    .collect();
                format!("{{{}}}", entries.join(", "))
            }
            C::S(20) => "false".into(),
            C::S(21) => "true".into(),
            C::S(22) => "null".into(),
            C::S(23) => "undefined".into(),
            C::S(v) => format!("simple({v})"),
            C::Raw(_, diag) => diag.clone(),
        }
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        write!(s, "{b:02x}").unwrap();
        s
    })
}

pub fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

pub fn u(n: u64) -> C {
    C::U(n)
}

pub fn t(s: &str) -> C {
    C::T(s.into())
}

pub fn raw(bytes: &[u8], diag: &str) -> C {
    C::Raw(bytes.to_vec(), diag.into())
}

pub fn a(items: Vec<C>) -> C {
    C::A(items)
}

/// A map with text keys, sorted in the bytewise order of their encodings (GRAMMAR §1).
pub fn m(entries: Vec<(&str, C)>) -> C {
    let mut entries: Vec<(C, C)> = entries.into_iter().map(|(k, v)| (t(k), v)).collect();
    entries.sort_by_key(|(k, _)| k.encode());
    C::M(entries)
}

/// A map written in the order given.
pub fn m_raw(entries: Vec<(C, C)>) -> C {
    C::M(entries)
}

/// Header parent `i` (0-based): 32 bytes of `0x11 * (i + 1)`.
pub fn parent(i: u8) -> [u8; 32] {
    [0x11 * (i + 1); 32]
}

pub fn parents(n: u8) -> Vec<[u8; 32]> {
    (0..n).map(parent).collect()
}

/// A non-parent block identifier: 31 bytes of `0xb0`, then `i`.
pub fn blk(i: u8) -> [u8; 32] {
    let mut id = [0xb0; 32];
    id[31] = i;
    id
}

/// The envelope `{v: 1, body, kind, edges}`.
pub fn env(kind: &str, edges: Vec<C>, body: C) -> C {
    m(vec![
        ("v", u(1)),
        ("body", body),
        ("kind", t(kind)),
        ("edges", a(edges)),
    ])
}

/// A causal edge `{p, rel}`.
pub fn pe(p: u64, rel: &str) -> C {
    m(vec![("p", u(p)), ("rel", t(rel))])
}

/// A causal edge with `meta`.
pub fn pm(p: u64, rel: &str, meta: C) -> C {
    m(vec![("p", u(p)), ("rel", t(rel)), ("meta", meta)])
}

/// A `block` edge `{rel, block}`.
pub fn be(id: [u8; 32], rel: &str) -> C {
    m(vec![("rel", t(rel)), ("block", C::B(id.to_vec()))])
}

/// `n` nested arrays, the innermost empty.
pub fn nest(n: usize) -> C {
    (1..n).fold(a(vec![]), |inner, _| a(vec![inner]))
}

pub const KIND: &str = "ex.doc";

pub fn note(text: &str) -> C {
    m(vec![("text", t(text))])
}

/// What a case builds: header parents, payload, diagnostic notation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Built {
    pub parents: Vec<[u8; 32]>,
    pub payload: Vec<u8>,
    pub diag: String,
}

pub fn built(parents: Vec<[u8; 32]>, item: &C) -> Built {
    Built {
        parents,
        payload: item.encode(),
        diag: item.diag(),
    }
}

/// `{v: 1, body, kind: "ex.doc", edges: []}` with no parent: the base of the §1 cases.
pub fn body_case(body: C) -> Built {
    built(vec![], &env(KIND, vec![], body))
}

/// The base of most edge cases: one parent, the given edges.
pub fn edges_case(n: u8, edges: Vec<C>) -> Built {
    built(parents(n), &env(KIND, edges, u(0)))
}

pub struct Case {
    pub name: &'static str,
    /// `"valid"` or the error name of GRAMMAR §6.
    pub expected: &'static str,
    pub build: fn(bool) -> Built,
    /// The expected result of the repaired twin `build(false)`: `"valid"`, except for a case
    /// that pins the order of two steps.
    pub twin: &'static str,
}

pub const fn case(name: &'static str, expected: &'static str, build: fn(bool) -> Built) -> Case {
    Case {
        name,
        expected,
        build,
        twin: "valid",
    }
}

pub fn pick(bad: bool, bad_value: C, good_value: C) -> C {
    if bad { bad_value } else { good_value }
}

fn base_text() -> C {
    env(KIND, vec![], t("hello"))
}

fn edges_n(n: u8) -> Vec<C> {
    let mut edges = vec![pe(0, "in")];
    edges.extend((1..n).map(|i| be(blk(i), "cites")));
    edges
}

/// The text of the `note_claim` and `span_raw_text` notes.
pub const CLAIM: &str = "Water boils at 100 degrees Celsius at sea level.";

pub fn cases() -> Vec<Case> {
    vec![
        // ---- valid ----
        case("no_parents_no_edges", "valid", |_| {
            built(vec![], &env("sbtp.note", vec![], note("hello")))
        }),
        case("one_in", "valid", |_| edges_case(1, vec![pe(0, "in")])),
        case("note_claim", "valid", |_| {
            let span = m(vec![("span", a(vec![u(120), u(48)]))]);
            let edges = vec![
                pe(0, "derived_from"),
                pm(0, "cites", span),
                pe(1, "in"),
                be(blk(7), "cites"),
            ];
            built(parents(2), &env("sbtp.note", edges, note(CLAIM)))
        }),
        case("edges_64", "valid", |_| edges_case(1, edges_n(64))),
        case("extension_verb", "valid", |_| {
            edges_case(1, vec![pe(0, "ex.endorses")])
        }),
        case("unknown_single_label_verb", "valid", |_| {
            edges_case(1, vec![pe(0, "endorses")])
        }),
        case("rel_32_bytes", "valid", |_| {
            let edge = m(vec![("p", u(0)), ("rel", C::B(vec![0x5a; 32]))]);
            edges_case(1, vec![edge])
        }),
        case("unknown_meta_key", "valid", |_| {
            edges_case(1, vec![pm(0, "in", m(vec![("weight", u(3))]))])
        }),
        case("span_on_refutes", "valid", |_| {
            let span = m(vec![("span", a(vec![u(0), u(5)]))]);
            edges_case(1, vec![pm(0, "refutes", span)])
        }),
        case("span_on_in_ignored", "valid", |_| {
            // `span` is undefined on `in`: ignored, even with a length of 0.
            let span = m(vec![("span", a(vec![u(0), u(0)]))]);
            edges_case(1, vec![pm(0, "in", span)])
        }),
        case("note_extra_body_key", "valid", |_| {
            let body = m(vec![("lang", t("en")), ("text", t("hello"))]);
            built(vec![], &env("sbtp.note", vec![], body))
        }),
        case("unknown_sbtp_kind", "valid", |_| {
            built(vec![], &env("sbtp.future", vec![], a(vec![u(1), u(2)])))
        }),
        case("depth_16", "valid", |_| body_case(nest(15))),
        case("kind_64_bytes", "valid", |_| {
            built(
                vec![],
                &env(&format!("ex.{}", "a".repeat(61)), vec![], u(0)),
            )
        }),
        case("rel_64_bytes", "valid", |_| {
            edges_case(1, vec![pe(0, &format!("ex.{}", "a".repeat(61)))])
        }),
        case("rel_single_label_64_bytes", "valid", |_| {
            edges_case(1, vec![pe(0, &"a".repeat(64))])
        }),
        case("span_ends_at_65535", "valid", |_| {
            span_case(a(vec![u(65_534), u(1)]))
        }),
        case("derived_from_block", "valid", |_| {
            edges_case(0, vec![be(blk(1), "derived_from")])
        }),
        case("note_text_leading_bom", "valid", |_| {
            built(vec![], &env("sbtp.note", vec![], note("\u{feff}hello")))
        }),
        case("rel_sbtp_single_label", "valid", |_| {
            edges_case(1, vec![pe(0, "sbtp")])
        }),
        // ---- step 1, G11 ----
        case("zero_parent", "ZeroParent", |bad| {
            let p = if bad { [0; 32] } else { parent(0) };
            built(vec![p], &env(KIND, vec![pe(0, "in")], u(0)))
        }),
        // ---- step 2, GRAMMAR §1 ----
        case("empty", "Truncated", |bad| {
            let base = base_text();
            if bad {
                Built {
                    parents: vec![],
                    payload: vec![],
                    diag: "<empty payload>".into(),
                }
            } else {
                built(vec![], &base)
            }
        }),
        case("truncated", "Truncated", |bad| {
            let mut b = built(vec![], &base_text());
            if bad {
                b.payload.pop();
                b.diag = format!("{} <last byte cut>", b.diag);
            }
            b
        }),
        case("trailing_byte", "TrailingBytes", |bad| {
            let mut b = built(vec![], &base_text());
            if bad {
                b.payload.push(0x00);
                b.diag = format!("{} <then byte 0x00>", b.diag);
            }
            b
        }),
        case("reserved_info_28", "Malformed", |bad| {
            body_case(pick(
                bad,
                raw(&[0x1c], "<0x1c: reserved additional information 28>"),
                u(0),
            ))
        }),
        case("non_shortest_int", "NonShortestForm", |bad| {
            body_case(pick(bad, raw(&[0x18, 0x01], "1_0"), u(1)))
        }),
        case("non_shortest_length", "NonShortestForm", |bad| {
            body_case(pick(
                bad,
                raw(&[0x78, 0x02, b'h', b'i'], "\"hi\"_0"),
                t("hi"),
            ))
        }),
        case("indefinite_array", "IndefiniteLength", |bad| {
            body_case(pick(bad, raw(&[0x9f, 0x01, 0xff], "[_ 1]"), a(vec![u(1)])))
        }),
        case("float", "Float", |bad| {
            body_case(pick(bad, raw(&[0xf9, 0x3c, 0x00], "1.0_1"), u(1)))
        }),
        case("tag", "Tag", |bad| {
            body_case(pick(bad, raw(&[0xc1, 0x00], "1(0)"), u(0)))
        }),
        case("undefined", "SimpleValue", |bad| {
            body_case(pick(bad, C::S(23), C::S(22)))
        }),
        case("non_text_key", "MapKeyNotText", |bad| {
            body_case(m_raw(vec![(pick(bad, u(1), t("a")), u(0))]))
        }),
        case("unsorted_keys", "MapKeysUnsorted", |bad| {
            let (x, y) = ((t("a"), u(0)), (t("b"), u(1)));
            body_case(m_raw(if bad { vec![y, x] } else { vec![x, y] }))
        }),
        case("duplicate_key", "DuplicateMapKey", |bad| {
            body_case(m_raw(vec![
                (t("a"), u(0)),
                (pick(bad, t("a"), t("b")), u(1)),
            ]))
        }),
        case("invalid_utf8", "InvalidUtf8", |bad| {
            body_case(pick(
                bad,
                raw(&[0x61, 0xff], "<text string h'ff', not UTF-8>"),
                t("a"),
            ))
        }),
        case("lone_break", "Malformed", |bad| {
            body_case(pick(
                bad,
                raw(&[0xff], "<0xff: break outside an indefinite item>"),
                u(0),
            ))
        }),
        case("simple_f8_10", "Malformed", |bad| {
            body_case(pick(
                bad,
                raw(&[0xf8, 0x10], "<f8 10: two-byte simple value 16>"),
                C::S(22),
            ))
        }),
        case("utf8_surrogate", "InvalidUtf8", |bad| {
            let s = raw(
                &[0x63, 0xed, 0xa0, 0x80],
                "<text string h'eda080', surrogate U+D800>",
            );
            body_case(pick(bad, s, t("abc")))
        }),
        case("utf8_overlong", "InvalidUtf8", |bad| {
            let s = raw(
                &[0x62, 0xc0, 0x80],
                "<text string h'c080', overlong U+0000>",
            );
            body_case(pick(bad, s, t("ab")))
        }),
        case("depth_17", "TooDeep", |bad| {
            body_case(nest(if bad { 16 } else { 15 }))
        }),
        // ---- step 3, G1 to G3 ----
        case("not_a_map", "BadEnvelope", |bad| {
            if bad {
                built(vec![], &a(vec![u(1), u(0), t(KIND), a(vec![])]))
            } else {
                body_case(u(0))
            }
        }),
        case("missing_key", "BadEnvelope", |bad| {
            let mut entries = vec![("v", u(1)), ("kind", t(KIND)), ("edges", a(vec![]))];
            if !bad {
                entries.push(("body", u(0)));
            }
            built(vec![], &m(entries))
        }),
        case("extra_key", "BadEnvelope", |bad| {
            let mut entries = vec![
                ("v", u(1)),
                ("body", u(0)),
                ("kind", t(KIND)),
                ("edges", a(vec![])),
            ];
            if bad {
                entries.push(("x", u(0)));
            }
            built(vec![], &m(entries))
        }),
        case("v_2", "UnsupportedGrammarVersion", |bad| {
            let entries = vec![
                ("v", u(if bad { 2 } else { 1 })),
                ("body", u(0)),
                ("kind", t(KIND)),
                ("edges", a(vec![])),
            ];
            built(vec![], &m(entries))
        }),
        case("kind_one_label", "InvalidKind", |bad| {
            built(
                vec![],
                &env(if bad { "doc" } else { "ex.doc" }, vec![], u(0)),
            )
        }),
        case("kind_uppercase", "InvalidKind", |bad| {
            built(
                vec![],
                &env(if bad { "ex.Doc" } else { "ex.doc" }, vec![], u(0)),
            )
        }),
        case("kind_leading_bom", "InvalidKind", |bad| {
            built(
                vec![],
                &env(if bad { "\u{feff}ex.doc" } else { "ex.doc" }, vec![], u(0)),
            )
        }),
        case("kind_65_bytes", "InvalidKind", |bad| {
            let kind = format!("ex.{}", "a".repeat(if bad { 62 } else { 61 }));
            built(vec![], &env(&kind, vec![], u(0)))
        }),
        // ---- step 4, G4 ----
        case("edges_map", "BadEdges", |bad| {
            let entries = vec![
                ("v", u(1)),
                ("body", u(0)),
                ("kind", t(KIND)),
                ("edges", if bad { m(vec![]) } else { a(vec![]) }),
            ];
            built(vec![], &m(entries))
        }),
        case("edges_65", "TooManyEdges", |bad| {
            edges_case(1, edges_n(if bad { 65 } else { 64 }))
        }),
        // ---- step 5, G6 ----
        case("p_and_block", "EdgeShape", |bad| {
            let mut entries = vec![("p", u(0)), ("rel", t("cites"))];
            if bad {
                entries.push(("block", C::B(blk(1).to_vec())));
            }
            edges_case(1, vec![m(entries)])
        }),
        case("no_target", "EdgeShape", |bad| {
            let mut entries = vec![("rel", t("in"))];
            if !bad {
                entries.push(("p", u(0)));
            }
            edges_case(1, vec![m(entries)])
        }),
        case("no_rel", "EdgeShape", |bad| {
            let mut entries = vec![("p", u(0))];
            if !bad {
                entries.push(("rel", t("in")));
            }
            edges_case(1, vec![m(entries)])
        }),
        case("extra_edge_key", "EdgeShape", |bad| {
            let mut entries = vec![("p", u(0)), ("rel", t("in"))];
            if bad {
                entries.push(("x", u(0)));
            }
            edges_case(1, vec![m(entries)])
        }),
        case("p_non_shortest_8_bytes", "NonShortestForm", |bad| {
            let p = pick(bad, raw(&[0x1b, 0, 0, 0, 0, 0, 0, 0, 0], "0_3"), u(0));
            edges_case(1, vec![m(vec![("p", p), ("rel", t("in"))])])
        }),
        case("p_negative", "EdgeTargetValue", |bad| {
            let edge = m(vec![("p", pick(bad, C::N(0), u(0))), ("rel", t("in"))]);
            edges_case(1, vec![edge])
        }),
        case("block_31_bytes", "EdgeTargetValue", |bad| {
            let id = blk(1);
            let block = C::B(id[..if bad { 31 } else { 32 }].to_vec());
            edges_case(0, vec![m(vec![("rel", t("cites")), ("block", block)])])
        }),
        case("p_equals_n", "ParentIndexOutOfRange", |bad| {
            edges_case(1, vec![pe(0, "in"), pe(if bad { 1 } else { 0 }, "cites")])
        }),
        case("block_is_parent", "BlockTargetIsParent", |bad| {
            let id = if bad { parent(0) } else { blk(1) };
            edges_case(1, vec![pe(0, "in"), be(id, "cites")])
        }),
        // ---- step 5, G8 ----
        case("meta_empty", "BadMeta", |bad| {
            let meta = if bad { m(vec![]) } else { m(vec![("k", u(1))]) };
            edges_case(1, vec![pm(0, "in", meta)])
        }),
        case("meta_not_map", "BadMeta", |bad| {
            let meta = if bad { u(1) } else { m(vec![("k", u(1))]) };
            edges_case(1, vec![pm(0, "in", meta)])
        }),
        // ---- step 5, G9 ----
        case("rel_empty", "InvalidVerb", |bad| {
            edges_case(1, vec![pe(0, if bad { "" } else { "in" })])
        }),
        case("rel_65_bytes", "InvalidVerb", |bad| {
            let rel = format!("ex.{}", "a".repeat(if bad { 62 } else { 61 }));
            edges_case(1, vec![pe(0, &rel)])
        }),
        case("rel_single_label_65_bytes", "InvalidVerb", |bad| {
            edges_case(1, vec![pe(0, &"a".repeat(if bad { 65 } else { 64 }))])
        }),
        case("rel_bad_label", "InvalidVerb", |bad| {
            edges_case(
                1,
                vec![pe(0, if bad { "ex.Endorses" } else { "ex.endorses" })],
            )
        }),
        case("rel_sbtp_prefix", "InvalidVerb", |bad| {
            edges_case(
                1,
                vec![pe(0, if bad { "sbtp.endorses" } else { "ex.endorses" })],
            )
        }),
        case("rel_bytes_31", "InvalidVerb", |bad| {
            let rel = C::B(vec![0x5a; if bad { 31 } else { 32 }]);
            edges_case(1, vec![m(vec![("p", u(0)), ("rel", rel)])])
        }),
        // ---- step 5, G10 ----
        case("in_block", "TargetFormNotAllowed", |bad| {
            edges_case(0, vec![be(blk(1), if bad { "in" } else { "cites" })])
        }),
        case("retracts_block", "TargetFormNotAllowed", |bad| {
            edges_case(0, vec![be(blk(1), if bad { "retracts" } else { "cites" })])
        }),
        case("refutes_block", "TargetFormNotAllowed", |bad| {
            edges_case(0, vec![be(blk(1), if bad { "refutes" } else { "cites" })])
        }),
        // ---- step 5, span ----
        case("span_length_0", "BadSpan", |bad| {
            span_case(a(vec![u(5), u(if bad { 0 } else { 1 })]))
        }),
        case("span_negative", "BadSpan", |bad| {
            span_case(a(vec![pick(bad, C::N(0), u(0)), u(5)]))
        }),
        case("span_3_elements", "BadSpan", |bad| {
            let mut items = vec![u(0), u(5)];
            if bad {
                items.push(u(0));
            }
            span_case(a(items))
        }),
        case("span_past_65535", "BadSpan", |bad| {
            span_case(a(vec![u(if bad { 65_535 } else { 65_534 }), u(1)]))
        }),
        // ---- step 6, G7 ----
        case("p_decreasing", "EdgeOrder", |bad| {
            edges_case(
                2,
                vec![
                    pe(0, "in"),
                    pe(1, "in"),
                    pe(if bad { 0 } else { 1 }, "cites"),
                    pe(1, "replies_to"),
                ],
            )
        }),
        case("causal_after_block", "EdgeOrder", |bad| {
            let (causal, block) = (pe(0, "in"), be(blk(1), "cites"));
            edges_case(
                1,
                if bad {
                    vec![block, causal]
                } else {
                    vec![causal, block]
                },
            )
        }),
        case("first_p_not_0", "UncoveredParent", |bad| {
            edges_case(2, vec![pe(if bad { 1 } else { 0 }, "in"), pe(1, "cites")])
        }),
        case("p_skips", "UncoveredParent", |bad| {
            edges_case(
                3,
                vec![
                    pe(0, "in"),
                    pe(if bad { 2 } else { 1 }, "cites"),
                    pe(2, "in"),
                ],
            )
        }),
        case("last_parent_missing", "UncoveredParent", |bad| {
            edges_case(2, vec![pe(0, "in"), pe(if bad { 0 } else { 1 }, "cites")])
        }),
        case("edges_empty_with_parent", "UncoveredParent", |bad| {
            edges_case(1, if bad { vec![] } else { vec![pe(0, "in")] })
        }),
        // ---- step 7, GRAMMAR §5 ----
        case("note_text_missing", "BadNoteBody", |bad| {
            let body = m(vec![(if bad { "txt" } else { "text" }, t("hello"))]);
            built(vec![], &env("sbtp.note", vec![], body))
        }),
        case("note_text_bytes", "BadNoteBody", |bad| {
            let text = pick(bad, C::B(b"hello".to_vec()), t("hello"));
            built(vec![], &env("sbtp.note", vec![], m(vec![("text", text)])))
        }),
        case("note_body_array", "BadNoteBody", |bad| {
            let body = pick(bad, a(vec![t("hello")]), note("hello"));
            built(vec![], &env("sbtp.note", vec![], body))
        }),
    ]
}

/// One `cites` edge on parent 0 with the given `span`.
fn span_case(span: C) -> Built {
    edges_case(1, vec![pm(0, "cites", m(vec![("span", span)]))])
}

/// The reader vector `span_raw_text`: a note citing a span of parent 0, a raw UTF-8 text payload
/// (not a grammar payload). Returns the citing payload, the target payload and the slice.
pub const SPAN_TARGET: &str = "Caf\u{e9} opens at 7.";

pub fn span_raw_text() -> (Built, Vec<u8>, Vec<u8>) {
    let span = m(vec![("span", a(vec![u(0), u(5)]))]);
    let item = env(
        "sbtp.note",
        vec![pm(0, "cites", span)],
        note("It is a caf\u{e9}."),
    );
    let target = SPAN_TARGET.as_bytes().to_vec();
    let slice = target[0..5].to_vec();
    (built(parents(1), &item), target, slice)
}

fn json_str(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if u32::from(c) < 0x20 => write!(out, "\\u{:04x}", u32::from(c)).unwrap(),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json(name: &str, b: &Built, extra: &str, expected: &str) -> String {
    let parents: Vec<_> = b.parents.iter().map(|p| json_str(&hex(p))).collect();
    format!(
        "{{\n  \"name\": {},\n  \"parents\": [{}],\n  \"payload_hex\": {},\n  \"diag\": {},\n{}  \"expected\": {}\n}}\n",
        json_str(name),
        parents.join(", "),
        json_str(&hex(&b.payload)),
        json_str(&b.diag),
        extra,
        expected,
    )
}

/// Every vector file of `docs/test-vectors/l2-v1/`: (file name, content).
pub fn files() -> Vec<(String, String)> {
    let mut files = case_files(&cases());
    let (b, target, slice) = span_raw_text();
    let extra = format!("  \"target_hex\": {},\n", json_str(&hex(&target)));
    let expected = format!("{{\"slice_hex\": {}}}", json_str(&hex(&slice)));
    files.push((
        "span_raw_text.json".into(),
        json("span_raw_text", &b, &extra, &expected),
    ));
    files.sort();
    files
}

/// One vector file per case: (file name, content), unsorted.
pub fn case_files(cases: &[Case]) -> Vec<(String, String)> {
    cases
        .iter()
        .map(|c| {
            let text = json(c.name, &(c.build)(true), "", &json_str(c.expected));
            (format!("{}.json", c.name), text)
        })
        .collect()
}
