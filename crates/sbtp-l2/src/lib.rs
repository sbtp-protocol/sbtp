//! # sbtp-l2
//!
//! The SBTP v1 layer 2 grammar (`GRAMMAR.md`): payloads `{v, kind, edges, body}` in deterministic
//! CBOR. [`validate`] reads a payload and its block's header parents and returns the decoded
//! [`Envelope`] or the first [`L2Error`] of `GRAMMAR.md` §6; [`encode`] builds a valid payload;
//! [`slice_span`] applies the reader rule of a `span`. In this crate, "GRAMMAR §x" and "Gx" name a
//! section or rule of `GRAMMAR.md`.
//!
//! A payload that fails is not a grammar payload, and the block stays a valid layer 0 block.
//! Nothing here panics on input or recurses on it; validation allocates nothing.
//!
//! `no_std` with `alloc` (the encoder only).

#![no_std]

extern crate alloc;

pub mod cbor;
mod error;

use alloc::vec::Vec;

use L2Error as E;
use cbor::{ARRAY, MAP, Reader, UINT, Value};
pub use error::L2Error;
use error::fail_if;

/// The neutral claim kind of GRAMMAR §5.
pub const NOTE_KIND: &str = "sbtp.note";
/// Most edges in one payload (G4).
pub const MAX_EDGES: u64 = 64;
/// Longest `kind` and text `rel`, in bytes (G3, G9).
pub const MAX_NAME_LEN: usize = 64;

/// The eight core verbs of GRAMMAR §4. Only `cites` and `derived_from` accept a `block` target;
/// only `cites` and `refutes` define the `meta` key `span`.
#[rustfmt::skip]
pub const CORE_VERBS: [&str; 8] = [
    "in", "follows", "replies_to", "cites", "derived_from", "refutes", "supersedes", "retracts",
];

/// The `rel` of an edge (G9).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Rel<'a> {
    /// (1) A core verb, one of [`CORE_VERBS`].
    Core(&'a str),
    /// (2) Another single label: a later core verb, ignored by readers.
    Unknown(&'a str),
    /// (3) An extension verb: two or more labels, the first not `sbtp`.
    Extension(&'a str),
    /// (4) 32 bytes, reserved for verbs defined by blocks: accepted and ignored.
    Block(&'a [u8; 32]),
}

/// The target of an edge (G6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Target<'a> {
    /// `p`: the header parent at this index. The edge is causal.
    Parent(usize),
    /// `block`: a `block_id` that is not a header parent. Not causal.
    Block(&'a [u8; 32]),
}

/// A `span` (GRAMMAR §4): a byte range of the target's Payload field.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Span {
    /// Offset of the first byte.
    pub start: u16,
    /// Number of bytes, at least 1.
    pub length: u16,
}

/// One decoded edge, borrowed from the payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Edge<'a> {
    /// `p` or `block`.
    pub target: Target<'a>,
    /// `rel`.
    pub rel: Rel<'a>,
    /// The encoded `meta` map, when present. A reader ignores keys its verb does not define (G8).
    pub meta: Option<&'a [u8]>,
    /// The `span` of a `cites` or `refutes` edge, when present.
    pub span: Option<Span>,
    /// The edge's encoding. Two edges with equal encodings are one edge (G8).
    pub raw: &'a [u8],
}

/// A valid grammar payload, borrowed from the payload bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Envelope<'a> {
    /// `kind` (G3).
    pub kind: &'a str,
    /// The encoded `body` item (G5). A reader that does not know the kind MUST NOT interpret it.
    pub body: &'a [u8],
    edges: &'a [u8],
    edge_count: u64,
}

impl<'a> Envelope<'a> {
    /// The edges in payload order, each repeat of an equal encoding left out (G8).
    #[must_use]
    pub fn edges(&self) -> Edges<'a> {
        Edges {
            r: Reader::new(self.edges),
            left: self.edge_count,
        }
    }

    /// The `text` of an `sbtp.note` body (GRAMMAR §5); `None` for another kind.
    #[must_use]
    pub fn note_text(&self) -> Option<&'a str> {
        let text = map_get(self.body, "text").filter(|_| self.kind == NOTE_KIND)?;
        Reader::new(text).text(E::BadNoteBody).ok()
    }
}

/// Iterator over the distinct edges of an [`Envelope`].
#[derive(Clone, Debug)]
pub struct Edges<'a> {
    r: Reader<'a>,
    left: u64,
}

impl<'a> Iterator for Edges<'a> {
    type Item = Edge<'a>;

    fn next(&mut self) -> Option<Edge<'a>> {
        loop {
            self.left = self.left.checked_sub(1)?;
            let start = self.r.pos;
            // Already validated: parents only feed checks that passed, so none are needed here.
            let edge = decode_edge(&mut self.r, None).ok()?;
            let mut earlier = Reader::new(self.r.buf.get(..start)?);
            if !core::iter::from_fn(|| earlier.skip().ok()).any(|e| e == edge.raw) {
                return Some(edge);
            }
        }
    }
}

/// G3, G9: `[a-z][a-z0-9_]*`.
fn is_label(s: &str) -> bool {
    let mut bytes = s.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_lowercase())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// G3, G9: at most 64 bytes, two or more labels.
fn is_name(s: &str) -> bool {
    s.len() <= MAX_NAME_LEN && s.contains('.') && s.split('.').all(is_label)
}

/// The value of `key` in the encoded map `item`; `None` if `item` is not a map or lacks `key`.
fn map_get<'a>(item: &'a [u8], key: &str) -> Option<&'a [u8]> {
    let mut r = Reader::new(item);
    let n = r.expect(MAP, E::BadEnvelope).ok()?;
    for _ in 0..n {
        let k = r.text(E::BadEnvelope).ok()?;
        let v = r.skip().ok()?;
        if k == key {
            return Some(v);
        }
    }
    None
}

/// Decodes one edge of a profile-checked payload and applies, in order, G6, G8, G9, G10 and the
/// `span` rule. `parents` is `None` when re-reading edges already validated.
fn decode_edge<'a>(r: &mut Reader<'a>, parents: Option<&[[u8; 32]]>) -> Result<Edge<'a>, L2Error> {
    let start = r.pos;
    // G6: a map with `rel`, exactly one of `p` and `block`, and optionally `meta`.
    let n = r.expect(MAP, E::EdgeShape)?;
    let (mut index, mut rel, mut meta, mut block) = (None, None, None, None);
    for _ in 0..n {
        let slot = match r.text(E::EdgeShape)? {
            "p" => &mut index,
            "rel" => &mut rel,
            "meta" => &mut meta,
            "block" => &mut block,
            _ => return Err(E::EdgeShape),
        };
        *slot = Some(r.skip()?);
    }
    let rel = rel.ok_or(E::EdgeShape)?;
    let raw = r.buf.get(start..r.pos).unwrap_or_default();
    let target = match (index, block) {
        (Some(v), None) => {
            let i = Reader::new(v).expect(UINT, E::EdgeTargetValue)?;
            let i = usize::try_from(i).map_err(|_| E::ParentIndexOutOfRange)?;
            // G6: `p` lower than the Parents Count.
            let out = parents.is_some_and(|ps| i >= ps.len());
            fail_if(out, E::ParentIndexOutOfRange)?;
            Target::Parent(i)
        }
        (None, Some(v)) => {
            let id = Reader::new(v).id32(E::EdgeTargetValue)?;
            // G6: a `block` target never equals a header parent.
            let is_parent = parents.is_some_and(|ps| ps.contains(id));
            fail_if(is_parent, E::BlockTargetIsParent)?;
            Target::Block(id)
        }
        _ => return Err(E::EdgeShape),
    };
    // G8: `meta` is a non-empty map.
    if let Some(m) = meta {
        let count = Reader::new(m).expect(MAP, E::BadMeta)?;
        fail_if(count == 0, E::BadMeta)?;
    }
    // G9: the four forms of `rel`.
    let rel = if let Ok(s) = Reader::new(rel).text(E::InvalidVerb) {
        match s {
            _ if s.len() > MAX_NAME_LEN => return Err(E::InvalidVerb),
            _ if CORE_VERBS.contains(&s) => Rel::Core(s),
            _ if is_label(s) => Rel::Unknown(s),
            _ if is_name(s) && !s.starts_with("sbtp.") => Rel::Extension(s),
            _ => return Err(E::InvalidVerb),
        }
    } else {
        Rel::Block(Reader::new(rel).id32(E::InvalidVerb)?)
    };
    let mut span = None;
    if let Rel::Core(verb) = rel {
        // G10: the target form is in the verb's row of GRAMMAR §4.
        let p_only = !matches!(verb, "cites" | "derived_from");
        let to_block = matches!(target, Target::Block(_));
        fail_if(p_only && to_block, E::TargetFormNotAllowed)?;
        // GRAMMAR §4: `span` on `cites` and `refutes`.
        if matches!(verb, "cites" | "refutes")
            && let Some(s) = meta.and_then(|m| map_get(m, "span"))
        {
            span = Some(decode_span(s).ok_or(E::BadSpan)?);
        }
    }
    Ok(Edge {
        target,
        rel,
        meta,
        span,
        raw,
    })
}

/// GRAMMAR §4: `[start, length]`, two unsigned integers, `length ≥ 1`, `start + length ≤ 65,535`.
fn decode_span(item: &[u8]) -> Option<Span> {
    let mut r = Reader::new(item);
    let n = r.expect(ARRAY, E::BadSpan).ok()?;
    let start = u16::try_from(r.expect(UINT, E::BadSpan).ok()?).ok()?;
    let length = u16::try_from(r.expect(UINT, E::BadSpan).ok()?).ok()?;
    start.checked_add(length)?; // `start + length ≤ 65,535`
    (n == 2 && length > 0).then_some(Span { start, length })
}

/// Validates a grammar payload (GRAMMAR §6) against its block's header parents, in time linear in
/// the payload size, and returns the decoded envelope or the first error.
///
/// # Errors
///
/// The [`L2Error`] of the first failing check, in the order of GRAMMAR §6.
pub fn validate<'a>(parents: &[[u8; 32]], payload: &'a [u8]) -> Result<Envelope<'a>, L2Error> {
    // Step 1, G11: no header parent is 32 zero bytes.
    fail_if(parents.contains(&[0; 32]), E::ZeroParent)?;
    // Step 2, GRAMMAR §1.
    cbor::check_profile(payload)?;
    // Step 3, G1: exactly the keys `v`, `kind`, `edges`, `body`, here in wire order.
    let mut r = Reader::new(payload);
    fail_if(r.expect(MAP, E::BadEnvelope)? != 4, E::BadEnvelope)?;
    let mut items: [&[u8]; 4] = [&[]; 4];
    for (key, item) in ["v", "body", "kind", "edges"].iter().zip(items.iter_mut()) {
        fail_if(r.text(E::BadEnvelope)? != *key, E::BadEnvelope)?;
        *item = r.skip()?;
    }
    let [v, body, kind, edges] = items;
    // G2: `v` is the unsigned integer 1, whose only encoding is 0x01.
    fail_if(v != [0x01], E::UnsupportedGrammarVersion)?;
    // G3: a text string of at most 64 bytes, two or more labels.
    let kind = Reader::new(kind).text(E::InvalidKind)?;
    fail_if(!is_name(kind), E::InvalidKind)?;
    // Step 4, G4: an array of 0 to 64 edges.
    let mut er = Reader::new(edges);
    let edge_count = er.expect(ARRAY, E::BadEdges)?;
    fail_if(edge_count > MAX_EDGES, E::TooManyEdges)?;
    let edges = edges.get(er.pos..).ok_or(E::BadEdges)?;
    // Step 5, each edge in order; step 6 (G7) is computed on the way and reported after it.
    let mut er = Reader::new(edges);
    let (mut out_of_order, mut gap, mut block_seen) = (false, false, false);
    let (mut prev, mut next) = (0, 0);
    for _ in 0..edge_count {
        match decode_edge(&mut er, Some(parents))?.target {
            Target::Block(_) => block_seen = true,
            Target::Parent(p) => {
                // G7: causal edges first, `p` non-decreasing, each a step of 0 or 1 from 0.
                out_of_order |= block_seen || p < prev;
                gap |= p > next;
                next = next.saturating_add(usize::from(p == next));
                prev = p;
            }
        }
    }
    // Step 6, G7: `EdgeOrder` over all edges first, then coverage (the last `p` is N − 1).
    fail_if(out_of_order, E::EdgeOrder)?;
    fail_if(gap || next != parents.len(), E::UncoveredParent)?;
    let envelope = Envelope {
        kind,
        body,
        edges,
        edge_count,
    };
    // Step 7, GRAMMAR §5: an `sbtp.note` body is a map with a text `text`.
    let bad_note = kind == NOTE_KIND && envelope.note_text().is_none();
    fail_if(bad_note, E::BadNoteBody)?;
    Ok(envelope)
}

/// An edge to encode with [`encode`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewEdge<'a> {
    /// `p` or `block`.
    pub target: Target<'a>,
    /// `rel`.
    pub rel: Rel<'a>,
    /// `meta` entries; empty for no `meta`. A `span` is `("span", [start, length])`.
    pub meta: Vec<(&'a str, Value<'a>)>,
}

/// Encodes a grammar payload in deterministic CBOR and checks it with [`validate`], so that the
/// result is always a valid grammar payload for `parents`.
///
/// # Errors
///
/// `DuplicateMapKey` for a map built with two equal keys, a [`cbor::encode`] error, or the
/// [`validate`] error of the encoded payload.
pub fn encode(
    parents: &[[u8; 32]],
    kind: &str,
    edges: &[NewEdge<'_>],
    body: &Value<'_>,
) -> Result<Vec<u8>, L2Error> {
    let edges = edges.iter().map(|e| {
        let target = match e.target {
            Target::Parent(i) => ("p", Value::Uint(u64::try_from(i).unwrap_or(u64::MAX))),
            Target::Block(id) => ("block", Value::Bytes(id)),
        };
        let rel = match e.rel {
            Rel::Core(s) | Rel::Unknown(s) | Rel::Extension(s) => Value::Text(s),
            Rel::Block(id) => Value::Bytes(id),
        };
        let meta = (!e.meta.is_empty()).then(|| ("meta", Value::Map(e.meta.clone())));
        Value::Map(
            [Some(target), Some(("rel", rel)), meta]
                .into_iter()
                .flatten()
                .collect(),
        )
    });
    let envelope = Value::Map(alloc::vec![
        ("v", Value::Uint(1)),
        ("body", body.clone()),
        ("kind", Value::Text(kind)),
        ("edges", Value::Array(edges.collect())),
    ]);
    let mut out = Vec::new();
    cbor::encode(&envelope, &mut out);
    validate(parents, &out)?;
    Ok(out)
}

/// The reader rule of a `span` (GRAMMAR §4): the bytes of `target_payload` (the target block's
/// Payload field) the span covers, or `None` when it ends past that payload and MUST be ignored.
/// A reader SHOULD check that the slice is valid UTF-8 before showing it as text.
#[must_use]
pub fn slice_span(target_payload: &[u8], span: Span) -> Option<&[u8]> {
    let start = usize::from(span.start);
    target_payload.get(start..start.checked_add(usize::from(span.length))?)
}
