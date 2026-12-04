//! The takedown test vector cases (`docs/test-vectors/takedown-v1/`, `TAKEDOWN.md` §3), built
//! like the `l2-v1` cases: by the generator's own CBOR writer, each negative case a function of one
//! switch `bad`, its repaired twin `build(false)` valid.
//!
//! The one exception is `notice_grammar_error_first`: it carries a defect of step 6 and one of
//! step 7, and its twin repairs only the step 6 defect, so the twin gives `BadNotice`. It pins the
//! step order of `GRAMMAR.md` §6, the only order the grammar fixes.
//!
//! Keys in `keys` are fixed byte patterns, not real public keys: `validate` treats them as opaque
//! 32-byte values.

use super::{Built, C, Case, a, be, blk, built, case, env, m, parents, pe, pick, pm, t, u};

pub const ERASE: &str = "sbtp.erase_request";
pub const NOTICE: &str = "sbtp.notice";

/// A public key pattern: 31 bytes of `0xc0`, then `i`.
pub fn key(i: u8) -> Vec<u8> {
    let mut k = vec![0xc0; 32];
    k[31] = i;
    k
}

/// An `sbtp.erase_request` with an empty body over `n` parents, one `retracts` edge each.
fn erase(n: u8, extra: Vec<C>, body: C) -> Built {
    let mut edges: Vec<C> = (0..u64::from(n)).map(|i| pe(i, "retracts")).collect();
    edges.extend(extra);
    built(parents(n), &env(ERASE, edges, body))
}

/// A notice body `{action, category}` plus the given extra entries.
fn nbody(action: &str, category: &str, extra: Vec<(&str, C)>) -> C {
    let mut entries = vec![("action", t(action)), ("category", t(category))];
    entries.extend(extra);
    m(entries)
}

/// A notice over `n` parents: the feed edge `{p: 0, rel: "in"}`, then `targets`.
fn notice(n: u8, targets: Vec<C>, body: C) -> Built {
    let mut edges = vec![pe(0, "in")];
    edges.extend(targets);
    built(parents(n), &env(NOTICE, edges, body))
}

/// The usual valid notice: one causal and one `block` target, `deny`, `illegal`.
fn deny_two_targets(body: C) -> Built {
    notice(2, vec![pe(1, "cites"), be(blk(1), "cites")], body)
}

fn keys(n: u8) -> C {
    a((0..n).map(|i| C::B(key(i))).collect())
}

/// A text of exactly `n` UTF-8 bytes: `€` (3 bytes, 1 UTF-16 unit) repeated, then ASCII `r`s.
fn euros(n: usize) -> String {
    let mut s = "\u{20ac}".repeat(n / 3);
    s.push_str(&"r".repeat(n % 3));
    s
}

/// A notice over two parents whose target edge on parent 1 has the given `rel`, plus a valid
/// `block` target: dropping the defective edge instead of rejecting the notice would leave it valid.
fn notice_target(rel: C) -> Built {
    let edge = m(vec![("p", u(1)), ("rel", rel)]);
    notice(
        2,
        vec![edge, be(blk(1), "cites")],
        nbody("deny", "illegal", vec![]),
    )
}

/// An erase request over two parents whose edge on parent 1 has the given `rel`.
fn erase_second(rel: C) -> Built {
    let edges = vec![pe(0, "retracts"), m(vec![("p", u(1)), ("rel", rel)])];
    built(parents(2), &env(ERASE, edges, m(vec![])))
}

pub fn cases() -> Vec<Case> {
    vec![
        // ---- valid ----
        case("erase_one_target", "valid", |_| erase(1, vec![], m(vec![]))),
        case("erase_eight_targets", "valid", |_| {
            erase(8, vec![], m(vec![]))
        }),
        case("erase_body_extra_key", "valid", |_| {
            erase(1, vec![], m(vec![("later", u(1))]))
        }),
        case("notice_block_targets", "valid", |_| {
            deny_two_targets(nbody("deny", "illegal", vec![("ref", t("case-1"))]))
        }),
        case("notice_key_only", "valid", |_| {
            notice(1, vec![], nbody("undeny", "other", vec![("keys", keys(1))]))
        }),
        case("notice_63_block_edges", "valid", |_| {
            let targets = (0..63).map(|i| be(blk(i), "cites")).collect();
            notice(1, targets, nbody("deny", "terrorist", vec![]))
        }),
        case("notice_unknown_category", "valid", |_| {
            deny_two_targets(nbody("deny", "spam", vec![]))
        }),
        case("notice_body_extra_key", "valid", |_| {
            deny_two_targets(nbody("deny", "erasure", vec![("later", u(1))]))
        }),
        // ---- BadEraseRequest ----
        case("erase_no_parent", "BadEraseRequest", |bad| {
            erase(if bad { 0 } else { 1 }, vec![], m(vec![]))
        }),
        case("erase_other_verb", "BadEraseRequest", |bad| {
            let edge = pe(1, if bad { "cites" } else { "retracts" });
            built(
                parents(2),
                &env(ERASE, vec![pe(0, "retracts"), edge], m(vec![])),
            )
        }),
        case("erase_block_edge", "BadEraseRequest", |bad| {
            let extra = if bad {
                vec![be(blk(1), "cites")]
            } else {
                vec![]
            };
            erase(1, extra, m(vec![]))
        }),
        case("erase_body_not_map", "BadEraseRequest", |bad| {
            erase(1, vec![], pick(bad, a(vec![]), m(vec![])))
        }),
        // ---- BadNotice ----
        case("notice_no_parent", "BadNotice", |bad| {
            let body = nbody("deny", "illegal", vec![]);
            if bad {
                built(vec![], &env(NOTICE, vec![be(blk(1), "cites")], body))
            } else {
                notice(1, vec![be(blk(1), "cites")], body)
            }
        }),
        case("notice_root_not_in", "BadNotice", |bad| {
            let root = pe(0, if bad { "cites" } else { "in" });
            let edges = vec![root, pe(1, "cites")];
            built(
                parents(2),
                &env(NOTICE, edges, nbody("deny", "illegal", vec![])),
            )
        }),
        case("notice_target_not_cites", "BadNotice", |bad| {
            let target = pe(1, if bad { "derived_from" } else { "cites" });
            let other = be(blk(1), "cites"); // a valid second target
            notice(2, vec![target, other], nbody("deny", "illegal", vec![]))
        }),
        case("notice_no_target", "BadNotice", |bad| {
            let targets = if bad {
                vec![]
            } else {
                vec![be(blk(1), "cites")]
            };
            notice(1, targets, nbody("deny", "illegal", vec![]))
        }),
        case("notice_bad_action", "BadNotice", |bad| {
            deny_two_targets(nbody(
                if bad { "remove" } else { "deny" },
                "illegal",
                vec![],
            ))
        }),
        case("notice_key_31_bytes", "BadNotice", |bad| {
            let k = if bad { key(0)[..31].to_vec() } else { key(0) };
            let body = nbody("deny", "illegal", vec![("keys", a(vec![C::B(k)]))]);
            notice(1, vec![be(blk(1), "cites")], body) // a valid block target besides the key
        }),
        case("notice_keys_65", "BadNotice", |bad| {
            let n = if bad { 65 } else { 64 };
            notice(1, vec![], nbody("deny", "illegal", vec![("keys", keys(n))]))
        }),
        case("notice_bad_category", "BadNotice", |bad| {
            deny_two_targets(nbody(
                "deny",
                if bad { "Illegal" } else { "illegal" },
                vec![],
            ))
        }),
        case("notice_ref_too_long", "BadNotice", |bad| {
            let r = "r".repeat(if bad { 65 } else { 64 });
            deny_two_targets(nbody("deny", "illegal", vec![("ref", t(&r))]))
        }),
        // ---- boundaries and readings (security review M1, TAKEDOWN A1 to A5) ----
        case("notice_category_32_bytes", "valid", |_| {
            deny_two_targets(nbody("deny", &"c".repeat(32), vec![]))
        }),
        case("notice_keys_64", "valid", |_| {
            notice(
                1,
                vec![],
                nbody("deny", "illegal", vec![("keys", keys(64))]),
            )
        }),
        case("notice_keys_repeat", "valid", |_| {
            let k = || C::B(key(1));
            notice(
                1,
                vec![],
                nbody("deny", "illegal", vec![("keys", a(vec![k(), k()]))]),
            )
        }),
        case("notice_ref_64_bytes", "valid", |_| {
            deny_two_targets(nbody("deny", "illegal", vec![("ref", t(&"r".repeat(64)))]))
        }),
        case("notice_ref_multibyte_64_bytes", "valid", |_| {
            deny_two_targets(nbody("deny", "illegal", vec![("ref", t(&euros(64)))]))
        }),
        case("notice_feed_meta", "valid", |_| {
            let feed = pm(0, "in", m(vec![("x", u(1))]));
            built(
                parents(2),
                &env(
                    NOTICE,
                    vec![feed, pe(1, "cites")],
                    nbody("deny", "illegal", vec![]),
                ),
            )
        }),
        case("notice_feed_repeat", "valid", |_| {
            let edges = vec![pe(0, "in"), pe(0, "in"), pe(1, "cites")];
            built(
                parents(2),
                &env(NOTICE, edges, nbody("deny", "illegal", vec![])),
            )
        }),
        case("notice_category_33_bytes", "BadNotice", |bad| {
            let c = "c".repeat(if bad { 33 } else { 32 });
            deny_two_targets(nbody("deny", &c, vec![]))
        }),
        case("notice_category_not_text", "BadNotice", |bad| {
            let c = pick(bad, C::B(b"illegal".to_vec()), t("illegal"));
            deny_two_targets(m(vec![("action", t("deny")), ("category", c)]))
        }),
        case("notice_category_missing", "BadNotice", |bad| {
            let mut entries = vec![("action", t("deny"))];
            if !bad {
                entries.push(("category", t("illegal")));
            }
            deny_two_targets(m(entries))
        }),
        case("notice_action_missing", "BadNotice", |bad| {
            let mut entries = vec![("category", t("illegal"))];
            if !bad {
                entries.push(("action", t("deny")));
            }
            deny_two_targets(m(entries))
        }),
        case("notice_action_not_text", "BadNotice", |bad| {
            let action = pick(bad, u(1), t("deny"));
            deny_two_targets(m(vec![("action", action), ("category", t("illegal"))]))
        }),
        case("notice_keys_empty", "BadNotice", |bad| {
            let n = if bad { 0 } else { 1 };
            let body = nbody("deny", "illegal", vec![("keys", keys(n))]);
            notice(1, vec![be(blk(1), "cites")], body) // a valid block target besides the keys
        }),
        case("notice_keys_not_array", "BadNotice", |bad| {
            let k = pick(bad, C::B(key(0)), a(vec![C::B(key(0))]));
            let body = nbody("deny", "illegal", vec![("keys", k)]);
            notice(1, vec![be(blk(1), "cites")], body) // a valid block target besides the keys
        }),
        case("notice_ref_empty", "BadNotice", |bad| {
            let r = if bad { "" } else { "r" };
            deny_two_targets(nbody("deny", "illegal", vec![("ref", t(r))]))
        }),
        case("notice_ref_not_text", "BadNotice", |bad| {
            let r = pick(bad, u(1), t("1"));
            deny_two_targets(nbody("deny", "illegal", vec![("ref", r)]))
        }),
        case("notice_ref_multibyte_too_long", "BadNotice", |bad| {
            let r = euros(if bad { 65 } else { 64 });
            deny_two_targets(nbody("deny", "illegal", vec![("ref", t(&r))]))
        }),
        case("notice_feed_twice", "BadNotice", |bad| {
            let mut edges = vec![pe(0, "in")];
            if bad {
                edges.push(pm(0, "in", m(vec![("x", u(1))])));
            }
            edges.push(pe(1, "cites"));
            built(
                parents(2),
                &env(NOTICE, edges, nbody("deny", "illegal", vec![])),
            )
        }),
        case("notice_target_unknown_verb", "BadNotice", |bad| {
            notice_target(pick(bad, t("endorses"), t("cites")))
        }),
        case("notice_target_extension_verb", "BadNotice", |bad| {
            notice_target(pick(bad, t("ex.flags"), t("cites")))
        }),
        case("notice_target_rel_32_bytes", "BadNotice", |bad| {
            notice_target(pick(bad, C::B(vec![0x5a; 32]), t("cites")))
        }),
        case("notice_in_on_target", "BadNotice", |bad| {
            notice_target(pick(bad, t("in"), t("cites")))
        }),
        case("erase_unknown_verb", "BadEraseRequest", |bad| {
            erase_second(pick(bad, t("endorses"), t("retracts")))
        }),
        case("erase_extension_verb", "BadEraseRequest", |bad| {
            erase_second(pick(bad, t("ex.withdraws"), t("retracts")))
        }),
        case("erase_rel_32_bytes", "BadEraseRequest", |bad| {
            erase_second(pick(bad, C::B(vec![0x5a; 32]), t("retracts")))
        }),
        // ---- step order: step 6 (G7) before step 7 ----
        Case {
            twin: "BadNotice",
            ..case("notice_grammar_error_first", "UncoveredParent", |bad| {
                // Parent 1 uncovered when `bad` (step 6); `action` "remove" in both (step 7).
                let targets = if bad { vec![] } else { vec![pe(1, "cites")] };
                notice(2, targets, nbody("remove", "illegal", vec![]))
            })
        },
    ]
}

/// Every vector file of `docs/test-vectors/takedown-v1/`: (file name, content).
pub fn files() -> Vec<(String, String)> {
    let mut files = super::case_files(&cases());
    files.sort();
    files
}
