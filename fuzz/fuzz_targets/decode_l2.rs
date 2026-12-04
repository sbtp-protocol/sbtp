//! Fuzz target for the `sbtp-l2` grammar validator (`GRAMMAR.md` §6).
//!
//! Input: one control byte, then the candidate payload.
//! - bits 0-3, modulo 9, give the Parents Count `N` (parent `i` is 32 bytes of `i + 1`);
//! - bit 4 makes parent 0 all zeros (G11).
//!
//! Oracles: no panic; validation is deterministic; a valid payload starts with `a4 61 76 01`, has
//! no zero parent, its body, edges and `meta` maps each pass the CBOR profile alone, it has at most
//! 64 distinct edges, every causal target is below `N`, every block target is not a parent, every
//! span ends at or below 65,535, and the causal edges name every parent. Takedown kinds
//! (`TAKEDOWN.md` §3): an erase request retracts parents `0..N` with `1 ≤ N ≤ 8`; a notice has a
//! known or `other` category, 0 to 64 keys, at least one key or block target, causal targets
//! from 1 to `N - 1` and block targets that are not parents; the readers answer only their kind.

#![no_main]

use libfuzzer_sys::fuzz_target;
use sbtp_l2::cbor::check_profile;
use sbtp_l2::{BlockTarget, CATEGORIES, ERASE_KIND, NOTICE_KIND, Target, slice_span, validate};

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
    let erase = env.erase_targets().map(Iterator::collect::<Vec<u8>>);
    assert_eq!(erase.is_some(), env.kind == ERASE_KIND);
    if let Some(targets) = erase {
        assert!((1..=8).contains(&n));
        assert_eq!(targets, (0..n as u8).collect::<Vec<u8>>());
    }
    let notice = env.notice();
    assert_eq!(notice.is_some(), env.kind == NOTICE_KIND);
    if let Some(notice) = notice {
        assert!(CATEGORIES.contains(&notice.category));
        assert!(notice.reference.is_none_or(|r| (1..=64).contains(&r.len())));
        let keys = notice.keys().count();
        let mut blocks = 0;
        for t in notice.block_targets() {
            blocks += 1;
            match t {
                BlockTarget::Parent(p) => assert!(p >= 1 && usize::from(p) < n),
                BlockTarget::Block(id) => assert!(!parents.contains(&id)),
            }
        }
        assert!(keys <= 64 && keys + blocks > 0);
    }
});
