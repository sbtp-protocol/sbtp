//! Fuzz target for the `sbtp-l2` grammar validator (`GRAMMAR.md` §6).
//!
//! Input: one control byte, then the candidate payload.
//! - bits 0-3, modulo 9, give the Parents Count `N` (parent `i` is 32 bytes of `i + 1`);
//! - bit 4 makes parent 0 all zeros (G11).
//!
//! Oracles: no panic; validation is deterministic; a valid payload starts with `a4 61 76 01`, has
//! no zero parent, its body, edges and `meta` maps each pass the CBOR profile alone, it has at most
//! 64 distinct edges, every causal target is below `N`, every block target is not a parent, every
//! span ends at or below 65,535, and the causal edges name every parent.

#![no_main]

use libfuzzer_sys::fuzz_target;
use sbtp_l2::cbor::check_profile;
use sbtp_l2::{Target, slice_span, validate};

fuzz_target!(|data: &[u8]| {
    let Some((&control, payload)) = data.split_first() else {
        return;
    };
    let n = usize::from(control & 0x0f) % 9;
    let mut parents: Vec<[u8; 32]> = (1..=n).map(|i| [i as u8; 32]).collect();
    if control & 0x10 != 0 && n > 0 {
        parents[0] = [0; 32];
    }
    let result = validate(&parents, payload);
    assert_eq!(result, validate(&parents, payload));
    let Ok(env) = result else {
        return;
    };
    assert!(payload.starts_with(&[0xa4, 0x61, 0x76, 0x01]));
    assert!(!parents.contains(&[0; 32]));
    assert_eq!(check_profile(env.body), Ok(()));
    let mut covered = vec![false; n];
    let mut count = 0;
    for e in env.edges() {
        count += 1;
        assert_eq!(check_profile(e.raw), Ok(()));
        if let Some(meta) = e.meta {
            assert_eq!(check_profile(meta), Ok(()));
        }
        match e.target {
            Target::Parent(p) => covered[p] = true,
            Target::Block(id) => assert!(!parents.contains(id)),
        }
        if let Some(span) = e.span {
            assert!(u32::from(span.start) + u32::from(span.length) <= 65_535);
            assert!(span.length > 0);
            let _ = slice_span(payload, span);
        }
    }
    assert!(count <= 64);
    assert!(covered.iter().all(|c| *c));
    let _ = env.note_text();
});
