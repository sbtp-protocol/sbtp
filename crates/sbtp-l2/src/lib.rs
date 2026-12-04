//! # sbtp-l2
//!
//! The SBTP v1 layer 2 grammar (`GRAMMAR.md`): payloads `{v, kind, edges, body}` in deterministic
//! CBOR. [`validate`] reads a payload and its block's header parents and returns the decoded
//! [`Envelope`] or the first [`L2Error`] of `GRAMMAR.md` §6; [`encode`] builds a valid payload;
//! [`slice_span`] applies the reader rule of a `span`; [`Envelope::erase_targets`] and
//! [`Envelope::notice`] read the two kinds of `TAKEDOWN.md`. In this crate, "GRAMMAR §x" and "Gx"
//! name a section or rule of `GRAMMAR.md`, "TAKEDOWN Ex" and "TAKEDOWN Nx" one of `TAKEDOWN.md`.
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
/// The author's erasure request of TAKEDOWN §1.
pub const ERASE_KIND: &str = "sbtp.erase_request";
/// The issuer's notice of TAKEDOWN §2.
pub const NOTICE_KIND: &str = "sbtp.notice";
/// The notice categories of TAKEDOWN §2. A reader reads any other category as `other`.
pub const CATEGORIES: [&str; 4] = ["illegal", "terrorist", "erasure", "other"];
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
    parents: usize,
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

    /// The header parent indexes an `sbtp.erase_request` retracts: all of them (TAKEDOWN E1).
    /// `None` for another kind. A target whose `PubKey` differs from the request's is not retracted
    /// (TAKEDOWN §1): the caller checks it on the target block.
    #[must_use]
    pub fn erase_targets(&self) -> Option<impl Iterator<Item = u8> + use<>> {
        let n = u8::try_from(self.parents).ok();
        Some(0..n.filter(|_| self.kind == ERASE_KIND)?)
    }

    /// The decoded `sbtp.notice` (TAKEDOWN §2); `None` for another kind. Also the check of
    /// TAKEDOWN N1 to N5 that [`validate`] runs.
    #[must_use]
    pub fn notice(&self) -> Option<Notice<'a>> {
        // TAKEDOWN N2: up to 7 `p` targets after the feed root, so at most 8 header parents.
        fail_if(self.kind != NOTICE_KIND || self.parents > 8, E::BadNotice).ok()?;
        let (mut feeds, mut targets) = (0u8, false);
        for e in self.edges() {
            match (e.target, e.rel) {
                // TAKEDOWN N1: the feed root, parent 0, is named by exactly one edge, `in`. A
                // repeat of one encoding is one edge (G8).
                (Target::Parent(0), Rel::Core("in")) => feeds = feeds.saturating_add(1),
                // TAKEDOWN N2: every other edge is `cites`, with a `p` from 1 or a `block`.
                (Target::Parent(1..) | Target::Block(_), Rel::Core("cites")) => targets = true,
                _ => return None,
            }
        }
        // TAKEDOWN N4: `body` is a map; `action` and `category` required; other keys ignored.
        let mut r = Reader::new(self.body);
        let (mut action, mut category, mut keys, mut reference) = (None, None, &[][..], None);
        for _ in 0..r.expect(MAP, E::BadNotice).ok()? {
            let key = r.text(E::BadNotice).ok()?;
            let value = r.skip().ok()?;
            let mut v = Reader::new(value);
            match key {
                "action" => match v.text(E::BadNotice).ok()? {
                    "deny" => action = Some(Action::Deny),
                    "undeny" => action = Some(Action::Undeny),
                    _ => return None,
                },
                // A label `[a-z][a-z0-9_]*` of at most 32 bytes; an unknown one reads as `other`.
                "category" => {
                    let c = v
                        .text(E::BadNotice)
                        .ok()
                        .filter(|c| c.len() <= 32 && is_label(c))?;
                    category = Some(if CATEGORIES.contains(&c) { c } else { "other" });
                }
                // 1 to 64 byte strings of 32 bytes.
                "keys" => {
                    let n = v
                        .expect(ARRAY, E::BadNotice)
                        .ok()
                        .filter(|n| (1..=64).contains(n))?;
                    (0..n)
                        .try_for_each(|_| v.id32(E::BadNotice).map(|_| ()))
                        .ok()?;
                    keys = value;
                }
                // 1 to 64 bytes.
                "ref" => {
                    let s = v
                        .text(E::BadNotice)
                        .ok()
                        .filter(|s| (1..=64).contains(&s.len()))?;
                    reference = Some(s);
                }
                _ => {}
            }
        }
        // TAKEDOWN N5: at least one target, a block (N2) or a key (N3).
        fail_if(feeds != 1 || (!targets && keys.is_empty()), E::BadNotice).ok()?;
        Some(Notice {
            action: action?,
            category: category?,
            reference,
            keys,
            edges: self.edges(),
        })
    }
}

/// The `action` of an `sbtp.notice` (TAKEDOWN N4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Action {
    /// `deny`: stop serving the targets.
    Deny,
    /// `undeny`: end an earlier `deny` of the same issuer.
    Undeny,
}

/// A block target of an `sbtp.notice` (TAKEDOWN N2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BlockTarget {
    /// A header parent, from index 1 (parent 0 is the feed root).
    Parent(u8),
    /// A `block` edge target.
    Block([u8; 32]),
}

/// A valid `sbtp.notice` (TAKEDOWN §2), borrowed from the payload. The feed root is parent 0.
#[derive(Clone, Debug)]
pub struct Notice<'a> {
    /// `action`.
    pub action: Action,
    /// `category`, or `other` for a category TAKEDOWN §2 does not define.
    pub category: &'a str,
    /// `ref`, an opaque case reference.
    pub reference: Option<&'a str>,
    keys: &'a [u8],
    edges: Edges<'a>,
}

impl<'a> Notice<'a> {
    /// The public keys of `keys` (TAKEDOWN N3), in payload order. A repeat counts once: a caller
    /// treats the result as a set.
    pub fn keys(&self) -> impl Iterator<Item = [u8; 32]> + use<'a> {
        let mut r = Reader::new(self.keys);
        let n = r.expect(ARRAY, E::BadNotice).unwrap_or(0);
        (0..n).map_while(move |_| r.id32(E::BadNotice).ok().copied())
    }

    /// The block targets (TAKEDOWN N2), in edge order. Two `cites` edges that differ only in
    /// `meta` give one target twice: a caller treats the result as a set.
    pub fn block_targets(&self) -> impl Iterator<Item = BlockTarget> + use<'a> {
        self.edges.clone().filter_map(|e| match (e.rel, e.target) {
            (Rel::Core("cites"), Target::Parent(p)) => {
                u8::try_from(p).ok().map(BlockTarget::Parent)
            }
            (Rel::Core("cites"), Target::Block(id)) => Some(BlockTarget::Block(*id)),
            _ => None,
        })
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
        parents: parents.len(),
    };
    // Step 7, GRAMMAR §5: an `sbtp.note` body is a map with a text `text`.
    let bad_note = kind == NOTE_KIND && envelope.note_text().is_none();
    fail_if(bad_note, E::BadNoteBody)?;
    if kind == ERASE_KIND {
        // TAKEDOWN E1: 1 to 8 header parents; every edge `retracts` a `p` (no `block` edge), so
        // by coverage (G7) every parent is retracted.
        let retracts =
            |e: Edge<'_>| matches!(e.target, Target::Parent(_)) && e.rel == Rel::Core("retracts");
        let bad_edges = !(1..=8).contains(&parents.len()) || !envelope.edges().all(retracts);
        // TAKEDOWN E2: `body` is a map; no key is defined.
        let bad_body = Reader::new(body).expect(MAP, E::BadEraseRequest).is_err();
        fail_if(bad_edges || bad_body, E::BadEraseRequest)?;
    }
    // Step 7, TAKEDOWN N1 to N5.
    fail_if(
        kind == NOTICE_KIND && envelope.notice().is_none(),
        E::BadNotice,
    )?;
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
