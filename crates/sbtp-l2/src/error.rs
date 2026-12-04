//! The errors of `GRAMMAR.md` §6, one variant per rule, in the order the checks run.

use core::fmt;

/// Why a payload is not a grammar payload (`GRAMMAR.md` §6). The first failing check gives it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum L2Error {
    /// Step 1, G11: a header parent is 32 zero bytes.
    ZeroParent,
    /// Step 2, §1: the payload ends inside an item (an empty payload included).
    Truncated,
    /// Step 2, §1: bytes follow the single data item.
    TrailingBytes,
    /// Step 2, §1: not well-formed CBOR (reserved additional information, a stray break, a
    /// two-byte simple value below 32).
    Malformed,
    /// Step 2, §1: an integer, length or count not in its shortest form.
    NonShortestForm,
    /// Step 2, §1: an indefinite-length string, array or map.
    IndefiniteLength,
    /// Step 2, §1: a floating-point number.
    Float,
    /// Step 2, §1: a tag.
    Tag,
    /// Step 2, §1: a simple value other than `false`, `true`, `null`.
    SimpleValue,
    /// Step 2, §1: a map key that is not a text string.
    MapKeyNotText,
    /// Step 2, §1: map keys not in the bytewise order of their encodings.
    MapKeysUnsorted,
    /// Step 2, §1: two equal map keys.
    DuplicateMapKey,
    /// Step 2, §1: a text string that is not valid UTF-8.
    InvalidUtf8,
    /// Step 2, §1: arrays and maps nested deeper than 16.
    TooDeep,
    /// Step 3, G1: not a map with exactly the keys `v`, `kind`, `edges`, `body`.
    BadEnvelope,
    /// Step 3, G2: `v` is not the unsigned integer 1.
    UnsupportedGrammarVersion,
    /// Step 3, G3: `kind` breaks its syntax.
    InvalidKind,
    /// Step 4, G4: `edges` is not an array.
    BadEdges,
    /// Step 4, G4: more than 64 edges.
    TooManyEdges,
    /// Step 5, G6: an edge is not a map with `rel`, exactly one of `p` and `block`, and optionally
    /// `meta`.
    EdgeShape,
    /// Step 5, G6: `p` is not an unsigned integer, or `block` not a 32-byte byte string.
    EdgeTargetValue,
    /// Step 5, G6: `p` is not lower than the Parents Count.
    ParentIndexOutOfRange,
    /// Step 5, G6: `block` equals a header parent.
    BlockTargetIsParent,
    /// Step 5, G8: `meta` is not a non-empty map.
    BadMeta,
    /// Step 5, G9: `rel` is none of the four allowed forms.
    InvalidVerb,
    /// Step 5, G10: a core verb with a target form outside its row of §4.
    TargetFormNotAllowed,
    /// Step 5, §4: a `span` on `cites` or `refutes` that is not `[start, length]` within bounds.
    BadSpan,
    /// Step 6, G7: a `p` lower than the previous one, or a causal edge after a `block` edge.
    EdgeOrder,
    /// Step 6, G7: a header parent no causal edge names.
    UncoveredParent,
    /// Step 7, §5: an `sbtp.note` body that is not a map with a text `text`.
    BadNoteBody,
    /// Step 7, `TAKEDOWN.md` §3: an `sbtp.erase_request` that breaks E1 or E2.
    BadEraseRequest,
    /// Step 7, `TAKEDOWN.md` §3: an `sbtp.notice` that breaks one of N1 to N5.
    BadNotice,
}

/// The error name of `GRAMMAR.md` §6, as written in the test vectors (the variant's name).
impl fmt::Display for L2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

impl core::error::Error for L2Error {}

/// `Err(err)` when the rule is `broken`: one line per checked rule.
pub(crate) fn fail_if(broken: bool, err: L2Error) -> Result<(), L2Error> {
    (!broken).then_some(()).ok_or(err)
}
