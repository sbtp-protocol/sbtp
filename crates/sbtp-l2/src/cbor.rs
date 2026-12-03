//! The deterministic CBOR profile of `GRAMMAR.md` §1: a strict checker, a read cursor and the
//! encoder.
//!
//! Hand-written on purpose: the profile needs seven item types, and the checker must reject every
//! non-deterministic encoding, which general-purpose CBOR crates accept. Nothing here recurses on
//! input and nothing allocates while checking: nesting is tracked on a fixed stack of 16 frames,
//! the depth limit of §1.

use alloc::vec::Vec;
use core::cmp::Ordering;

use crate::L2Error;
use crate::L2Error as E;
use crate::error::fail_if;

/// Deepest nesting of arrays and maps, the envelope map being depth 1 (`GRAMMAR.md` §1).
pub const MAX_DEPTH: usize = 16;

/// Major type 0, an unsigned integer. The major types (RFC 8949 §3.1) the profile allows follow.
pub const UINT: u8 = 0;
/// Major type 1, the negative integer `-1 - n`.
pub const NINT: u8 = 1;
/// Major type 2, a byte string.
pub const BYTES: u8 = 2;
/// Major type 3, a text string.
pub const TEXT: u8 = 3;
/// Major type 4, an array.
pub const ARRAY: u8 = 4;
/// Major type 5, a map.
pub const MAP: u8 = 5;
/// Major type 7: `false` (20), `true` (21) or `null` (22) only.
pub const SIMPLE: u8 = 7;

/// A read cursor over a byte buffer. Every read is bounds-checked.
///
/// Its head-level checks are those of §1; the map-level ones (key type, order, uniqueness),
/// UTF-8 and depth are checked by [`check_profile`] only. Read a buffer after it passed
/// [`check_profile`], as [`crate::validate`] does.
#[derive(Clone, Debug)]
pub struct Reader<'a> {
    pub(crate) buf: &'a [u8],
    /// The number of bytes read so far.
    pub pos: usize,
}

impl<'a> Reader<'a> {
    /// A cursor at the start of `buf`.
    #[must_use]
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: u64) -> Result<&'a [u8], L2Error> {
        let end = usize::try_from(n)
            .ok()
            .and_then(|n| self.pos.checked_add(n))
            .ok_or(E::Truncated)?;
        let s = self.buf.get(self.pos..end).ok_or(E::Truncated)?;
        self.pos = end;
        Ok(s)
    }

    /// Reads one item head and applies the head-level rules of §1. Returns the major type and the
    /// argument: an integer's value, a string's length, an array's or map's count, or the simple
    /// value.
    ///
    /// # Errors
    ///
    /// `Truncated`, `Malformed`, `IndefiniteLength`, `Tag`, `Float`, `SimpleValue` or
    /// `NonShortestForm`.
    pub fn head(&mut self) -> Result<(u8, u64), L2Error> {
        let ib = *self.take(1)?.first().ok_or(E::Truncated)?;
        let (major, ai) = (ib >> 5, ib & 0x1f);
        let (len, min) = match ai {
            0..=23 => (0, 0),
            24 => (1, 24),
            25 => (2, 0x100),
            26 => (4, 0x1_0000),
            27 => (8, 0x1_0000_0000),
            31 if (BYTES..=MAP).contains(&major) => return Err(E::IndefiniteLength),
            _ => return Err(E::Malformed), // 28 to 30 reserved; 31 a break or ill-formed
        };
        // Argument bytes are read first: an item cut short is `Truncated` whatever its type.
        let arg = match self.take(len)? {
            [] => u64::from(ai),
            bytes => bytes
                .iter()
                .fold(0u64, |a, &b| a.wrapping_shl(8) | u64::from(b)),
        };
        match (major, ai) {
            (6, _) => Err(E::Tag),                         // GRAMMAR §1: no tag
            (SIMPLE, 20..=22) => Ok((SIMPLE, arg)),        // false, true, null
            (SIMPLE, 25..=27) => Err(E::Float),            // GRAMMAR §1: no float
            (SIMPLE, 24) if arg < 32 => Err(E::Malformed), // RFC 8949 §3.3
            (SIMPLE, _) => Err(E::SimpleValue),            // GRAMMAR §1: no other simple value
            _ if arg < min => Err(E::NonShortestForm),     // GRAMMAR §1: shortest form
            _ => Ok((major, arg)),
        }
    }

    /// Skips one item of a buffer that passed [`check_profile`] and returns its encoded bytes.
    /// Iterative: a pending-item counter, no recursion.
    ///
    /// # Errors
    ///
    /// As [`Reader::head`].
    pub fn skip(&mut self) -> Result<&'a [u8], L2Error> {
        let start = self.pos;
        let mut pending: u64 = 1;
        while let Some(rest) = pending.checked_sub(1) {
            pending = rest;
            let (major, arg) = self.head()?;
            let more = match major {
                BYTES | TEXT => self.take(arg).map(|_| 0)?,
                ARRAY => arg,
                MAP => arg.checked_mul(2).ok_or(E::Truncated)?,
                _ => 0,
            };
            pending = pending.checked_add(more).ok_or(E::Truncated)?;
        }
        self.buf.get(start..self.pos).ok_or(E::Truncated)
    }

    /// Reads a head of major type `want` and returns its argument; any other type gives `err`.
    ///
    /// # Errors
    ///
    /// `err`, or an error of [`Reader::head`].
    pub fn expect(&mut self, want: u8, err: L2Error) -> Result<u64, L2Error> {
        let (major, arg) = self.head()?;
        fail_if(major != want, err).map(|()| arg)
    }

    /// A text string, borrowed from the buffer.
    ///
    /// # Errors
    ///
    /// `err` for another type, `InvalidUtf8`, or an error of [`Reader::head`].
    pub fn text(&mut self, err: L2Error) -> Result<&'a str, L2Error> {
        let n = self.expect(TEXT, err)?;
        core::str::from_utf8(self.take(n)?).map_err(|_| E::InvalidUtf8)
    }

    /// A byte string of exactly 32 bytes, borrowed from the buffer.
    ///
    /// # Errors
    ///
    /// `err` for another type or length, or an error of [`Reader::head`].
    pub fn id32(&mut self, err: L2Error) -> Result<&'a [u8; 32], L2Error> {
        let n = self.expect(BYTES, err)?;
        self.take(n)?.try_into().map_err(|_| err)
    }
}

/// Checks that `buf` is exactly one data item of the profile of `GRAMMAR.md` §1. The first rule
/// broken, in stream order, gives the error. Linear in the input length, no allocation.
///
/// # Errors
///
/// The [`L2Error`] of step 2 of §6 for the first broken rule.
pub fn check_profile(buf: &[u8]) -> Result<(), L2Error> {
    let mut r = Reader::new(buf);
    // Open containers: items still expected (two per map entry), is a map, previous map key.
    let mut stack: [(u64, bool, Option<&[u8]>); MAX_DEPTH] = [(0, false, None); MAX_DEPTH];
    let mut depth: usize = 0; // containers still waiting for an item
    loop {
        let start = r.pos;
        let (major, arg) = r.head()?;
        if let BYTES | TEXT = major {
            let s = r.take(arg)?;
            // GRAMMAR §1: text strings are valid UTF-8.
            let bad = major == TEXT && core::str::from_utf8(s).is_err();
            fail_if(bad, E::InvalidUtf8)?;
        }
        let parent = depth.checked_sub(1).and_then(|i| stack.get_mut(i));
        if let Some((left, is_map, prev_key)) = parent {
            if *is_map && *left & 1 == 0 {
                // GRAMMAR §1: text keys, bytewise order of their encodings, never two equal.
                fail_if(major != TEXT, E::MapKeyNotText)?;
                let key = buf.get(start..r.pos).ok_or(E::Truncated)?;
                let order = prev_key.map(|prev| prev.cmp(key));
                fail_if(order == Some(Ordering::Equal), E::DuplicateMapKey)?;
                fail_if(order == Some(Ordering::Greater), E::MapKeysUnsorted)?;
                *prev_key = Some(key);
            }
            *left = left.saturating_sub(1);
        }
        if let ARRAY | MAP = major {
            // GRAMMAR §1: this container sits at depth `depth + 1`; at most 16.
            let slot = stack.get_mut(depth).ok_or(E::TooDeep)?;
            let items = arg.checked_mul(if major == MAP { 2 } else { 1 });
            *slot = (items.ok_or(E::Truncated)?, major == MAP, None);
            depth = depth.saturating_add(1);
        }
        while let Some(i) = depth.checked_sub(1) {
            if stack.get(i).is_some_and(|f| f.0 > 0) {
                break;
            }
            depth = i;
        }
        if depth == 0 {
            break;
        }
    }
    fail_if(r.pos != buf.len(), E::TrailingBytes) // GRAMMAR §1: no byte follows the item
}

/// A CBOR value of the profile, for encoding. Map keys are sorted by the encoder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value<'a> {
    /// Major type 0.
    Uint(u64),
    /// Major type 1: the value `-1 - n`.
    Nint(u64),
    /// A byte string.
    Bytes(&'a [u8]),
    /// A text string.
    Text(&'a str),
    /// An array.
    Array(Vec<Value<'a>>),
    /// A map with text keys, in any order.
    Map(Vec<(&'a str, Value<'a>)>),
    /// `false` or `true`.
    Bool(bool),
    /// `null`.
    Null,
}

fn put_head(out: &mut Vec<u8>, major: u8, arg: u64) {
    let bytes = arg.to_be_bytes();
    // GRAMMAR §1: shortest form. `skip` drops the leading zero bytes the form does not carry.
    let (ai, skip) = match arg {
        0..=23 => (arg.to_be_bytes().last().copied().unwrap_or(0), 8),
        24..=0xff => (24, 7),
        0x100..=0xffff => (25, 6),
        0x1_0000..=0xffff_ffff => (26, 4),
        _ => (27, 0),
    };
    out.push(major | ai);
    out.extend(bytes.iter().skip(skip));
}

fn put_str(out: &mut Vec<u8>, major: u8, s: &[u8]) {
    put_head(out, major, u64::try_from(s.len()).unwrap_or(u64::MAX));
    out.extend_from_slice(s);
}

fn put_len(out: &mut Vec<u8>, major: u8, n: usize) {
    put_head(out, major, u64::try_from(n).unwrap_or(u64::MAX));
}

/// Encodes `value` in the deterministic profile of `GRAMMAR.md` §1: shortest forms, map keys in
/// the bytewise order of their encodings.
///
/// Sender side: it recurses on the nesting of `value`, which its caller builds. It does not check
/// the depth limit or reject a map built with two equal keys: [`crate::encode`] validates its
/// result, and a body encoded alone is checked with [`check_profile`].
pub fn encode(value: &Value<'_>, out: &mut Vec<u8>) {
    match value {
        Value::Uint(n) => put_head(out, 0x00, *n),
        Value::Nint(n) => put_head(out, 0x20, *n),
        Value::Bytes(b) => put_str(out, 0x40, b),
        Value::Text(s) => put_str(out, 0x60, s.as_bytes()),
        Value::Array(items) => {
            put_len(out, 0x80, items.len());
            for item in items {
                encode(item, out);
            }
        }
        Value::Map(entries) => {
            let mut sorted: Vec<(Vec<u8>, &Value<'_>)> = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                let mut key = Vec::new();
                put_str(&mut key, 0x60, k.as_bytes());
                sorted.push((key, v));
            }
            sorted.sort_by(|a, b| a.0.cmp(&b.0)); // GRAMMAR §1: bytewise order of encodings
            put_len(out, 0xa0, sorted.len());
            for (key, v) in sorted {
                out.extend_from_slice(&key);
                encode(v, out);
            }
        }
        Value::Bool(b) => out.push(if *b { 0xf5 } else { 0xf4 }),
        Value::Null => out.push(0xf6),
    }
}
