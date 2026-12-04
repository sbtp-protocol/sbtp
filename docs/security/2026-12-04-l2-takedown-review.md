# Security review: layer 2 takedown kinds (`sbtp.erase_request`, `sbtp.notice`)

Date: 2026-12-04. Branch `feat/l2-takedown`, commit `b5030fe` on top of `e184205` (`git diff v1...feat/l2-takedown`).
Reviewed against `TAKEDOWN.md` (E1, E2, N1 to N5, §3), `GRAMMAR.md` (§2 to §6) and `SPEC.md` (layer 0
limits), not against the author's explanations.

## Verdict

- **Code: mergeable.** No blocking, high or medium finding in `crates/sbtp-l2`. The new step 7 checks
  are panic-free, bounded by the payload size, allocate nothing, and match E1, E2 and N1 to N5 as
  written.
- **`takedown-v1`: do not freeze yet** (finding M1). Each of the 14 negative vectors discriminates its
  rule and `notice_grammar_error_first` pins the step order correctly, but several N1, N2 and N4
  sub-rules, exactly the ones a second implementation is likely to get wrong, are pinned only by Rust
  unit tests, not by vector files. Add them before freezing; the existing 22 files need not change.

## Checks run

| Check | Result |
|---|---|
| `cargo fmt --all --check` | ok |
| `cargo clippy --workspace --all-targets -- -D warnings` | ok |
| `cargo test -p sbtp-l2` | ok (all suites, including `tests/takedown.rs`, 7 tests) |
| `gen_vectors -- --check` | `l2-v1: 84 vectors, 0 failure(s)`, `takedown-v1: 22 vectors, 0 failure(s)` |
| `l2-v1/`, `Cargo.lock`, `fuzz/Cargo.lock`, any `Cargo.toml` vs `v1` | byte-identical (no change) |
| `cargo deny --offline check` | advisories, bans, licenses, sources ok |
| `cargo build -p sbtp-l2 --target wasm32-unknown-unknown --locked` | ok |
| `cargo +nightly fuzz run decode_l2`, 240 s, seeded with all 106 `l2-v1` and `takedown-v1` payloads, `-max_len=4096` | 28,049,356 runs, no crash, no oracle failure |

## Findings

### M1 (medium, blocks freezing `takedown-v1`): vector set leaves parser-differential rules unpinned

Files: `crates/sbtp-l2/tests/common/takedown.rs:56-175` (the cases), `crates/sbtp-l2/tests/takedown.rs:143-200`
(the same edge cases, as unit tests only).

Only `build(true)` is written to a file; a repaired twin is never published. So the valid boundaries the
brief requires exist only as twins, and several rules have no vector at all:

| Rule | Rust behaviour | Vector today |
|---|---|---|
| N4 category "at most 32 bytes" | 33 bytes: `BadNotice` | none (`notice_bad_category` tests uppercase only; no 32-byte category, valid or twin, anywhere) |
| N4 `keys` `1*64` lower bound | `keys: []`: `BadNotice` | none |
| N4 `keys` 64 (upper boundary, valid) | valid | twin of `notice_keys_65` only |
| N4 `keys` "a repeat counts once" | `[k, k]` valid, counted as encoded toward 64 | none |
| N4 `ref` `.size (1..64)` lower bound | `ref: ""`: `BadNotice` | none |
| N4 `ref` length in **bytes** | 64 ASCII valid, 65 rejected | ASCII only; no multibyte case |
| N4 `ref` 64 bytes (valid) | valid | twin of `notice_ref_too_long` only |
| N4 `action` / `category` required | missing: `BadNotice` | none |
| N4 value types (`action` integer, `keys` not an array, `ref` not text) | `BadNotice` | none |
| N1 `meta` on the feed edge | valid | none (ambiguity A1) |
| N1 "exactly one edge": an identical repeat of `{p:0, rel:in}` | valid (G8) | none |
| N1 two `in` edges on parent 0 that differ in `meta` | `BadNotice` | none |
| N2 a non-core verb on a target (unknown label, extension verb, 32-byte `rel`) | `BadNotice` | none (`notice_target_not_cites` uses the core verb `derived_from`) (ambiguity A2) |
| N2 `in` on a parent other than 0 | `BadNotice` | none |
| E1 a non-core verb on an erase edge | `BadEraseRequest` | none (`erase_other_verb` uses `cites`) |

Scenario: the JavaScript implementation is written from the vector files. Typical slips that pass all
22 files today: counting `ref` with `String.length` (UTF-16 units: 40 CJK characters are 120 bytes but
"40"), forgetting the 32-byte category cap, accepting `keys: []`, skipping unknown/extension verbs on a
notice "because G9 says readers ignore them", rejecting `meta` on the feed edge, or deduplicating
`in` edges by target instead of by encoding. Effect: a notice or erase request that one follower or
multi-relay reader applies and another ignores; `TAKEDOWN.md` §5 requires readers of several relays to
apply notices themselves, so the two implementations show different content. Attacker gain is limited
(a notice only counts if signed by a trusted issuer, an erase request only for the author's own blocks),
hence medium, but a frozen set can never be corrected, only superseded.

Fix: add vector files (no change to the 22 existing ones, no code change), each a single defect with a
valid twin, plus standalone valid boundary vectors:
`notice_category_32_bytes` (valid), `notice_category_33_bytes`, `notice_keys_64` (valid),
`notice_keys_empty`, `notice_keys_repeat` (valid), `notice_ref_64_bytes` (valid), `notice_ref_empty`,
`notice_ref_multibyte_too_long` (for example 22 three-byte characters, 66 bytes, 22 UTF-16 units; and a
valid 21-character, 63-byte twin), `notice_action_missing`, `notice_category_missing`,
`notice_action_not_text`, `notice_keys_not_array`, `notice_feed_meta` (valid),
`notice_feed_repeat` (identical repeat, valid), `notice_feed_twice` (second `in` on parent 0 with `meta`),
`notice_target_unknown_verb` and `notice_target_extension_verb`, `notice_in_on_target`,
`erase_extension_verb`. Rows tied to A1 and A2 should wait for the spec owner's answer.

### L1 (low): the upper bound checks are unreachable, so no vector can exercise them

`crates/sbtp-l2/src/lib.rs:138` (`self.parents > 8`) and `lib.rs:456` (`1..=8` for E1). Layer 0 caps
the Parents Count at 8 (`SPEC.md` line 19), so a real block never reaches them. They are correct defensive
code (and `notice_body_bounds` tests the 9-parent erase). No action needed beyond not adding vectors for
a state layer 0 forbids; noted so that a second implementation is not marked wrong for omitting them.

### I1 (info): read API is safe to drive a deny list, with documented caller duties

- `Envelope::erase_targets` (`lib.rs:128`) returns every header parent index `0..N`, parent 0 included,
  which is what E1 says. It cannot check the same-author rule (it needs the target); the rustdoc says so,
  and F4 puts that check on the follower. A follower that maps the indexes to the header parents and
  compares PubKeys cannot be misled by repeats (G8 dedup) or by `block` edges (rejected by E1).
- `Notice::block_targets` (`lib.rs:247`) never yields parent 0 (the feed edge is `in`, not `cites`, and
  `cites` on parent 0 is rejected), never yields a `Block` equal to a header parent (G6/G10 at step 5),
  and may yield one target twice (two `cites` differing in `meta`); documented as "treat as a set".
- `Notice::keys` (`lib.rs:239`) may yield a key twice; documented. `Notice::category` is normalised to
  `other` for an unknown label, so a follower cannot log the raw label; consistent with §2.
- The trust checks of F3 (signer is a trusted issuer, parent 0 is that issuer's feed root) are outside
  `validate` by design; the `Notice` rustdoc says "The feed root is parent 0", which is enough.
- `Envelope` has private fields, so a `Notice` or erase target list can only come from a payload that
  passed `validate`.

### I2 (info): decoder safety

The new code (`lib.rs:120-255`, `lib.rs:453-466`) uses no indexing, `unwrap`, `expect` or arithmetic
that can overflow (`saturating_add` on the feed counter). Every loop either consumes bytes of an already
profile-checked buffer or is capped (`keys` at 64, edges at 64 by G4). `notice()` re-iterates the
deduplicating `Edges` iterator, which is O(edges × payload), at most 64 × the payload size; it is called
once by `validate` and is a public method a caller may call again, at the same bound. No allocation.

### I3 (info): `erase_block_edge` cannot separate "no `block` edge" from "every edge `retracts`"

A `block` edge with `retracts` is already `TargetFormNotAllowed` at step 5 (G10), so any `block` edge
reaching step 7 on an erase request also breaks "every edge `retracts`". The "no `block` edge" clause of
E1 is therefore redundant with G10; the vector is still correct and single-defect at step 7.

### I4 (info): supply chain, CI, fuzz, budget

- No dependency added or changed; both lockfiles identical to `v1`.
- CI: only the step name and comment changed; the command is the same `gen_vectors --locked -- --check`,
  which now covers both sets and fails on a differing, missing or extra file in either directory (read
  in `examples/gen_vectors.rs:run_set`), and aborts if a case or its twin disagrees with the library.
- Fuzz target `fuzz/fuzz_targets/decode_l2.rs`: the new oracles are sound (erase targets are exactly
  `0..N` with `1 ≤ N ≤ 8`; notice category known or `other`; ref 1 to 64 bytes; at least one target;
  causal targets in `1..N`; block targets not parents; each reader answers only its own kind).
- `PRINCIPLES.md`: the line budget moves 120 lines from `sbtp-core` to `sbtp-l2`; no security effect.
- An empty `fuzz/artifacts/decode_l2/` directory existed before this review (not created by it).

## Spec ambiguities (reported, not resolved)

- **A1. `meta` on the feed edge.** N1 writes the edge as `{"p": 0, "rel": "in"}`. The code accepts
  `{"p": 0, "rel": "in", "meta": {...}}` (G8 makes `meta` optional on any edge). The spec should say
  whether the literal form is exact or `meta` is allowed (and ignored).
- **A2. Non-core verbs on a notice or an erase request.** N2 ("every other edge is `cites`") and E1
  ("every edge has `rel` `retracts`") read as rejecting unknown, extension and 32-byte verbs, which is
  what the code does; G9 says such verbs are "accepted and ignored" by readers. The spec should state
  that the takedown kinds narrow G9 (no other verb at all), so that an implementation does not skip them
  before the N2/E1 check.
- **A3. "Exactly one edge" with G8.** Two `in` edges on parent 0 that differ only in `meta` are two
  edges under G8, so the code rejects them; an identical repeat is one edge and accepted. Correct by the
  letter, but worth one sentence in N1.
- **A4. Counting `keys`.** "a repeat counts once" could be read as "64 distinct keys"; the CDDL
  `1*64` and the code count encoded elements (65 elements with a repeat are rejected). One sentence
  ("counted as encoded, as G4") would remove the doubt.
- **A5. Lengths in bytes.** "at most 32 bytes" and `.size (1..64)` are byte lengths of the UTF-8
  encoding (RFC 8610 `.size` on `tstr`); stating "bytes of the UTF-8 encoding" for `ref` would help
  JavaScript implementers.
- **A6. N3 "never in an edge"** cannot be checked (a key and a `block_id` are both 32 bytes); it is a
  rule for issuers, not for `validate`. Fine as is, perhaps worth "(not checked)".

## Not checked

- The notice follower (F1 to F8) and the deny-file writer: not implemented on this branch.
- The JavaScript implementation: does not exist yet; differential risk assessed from the vectors only.
- Fuzzing was a single 240-second seeded run, not a long campaign; no coverage report.
- `sbtp-core` and the relay: unchanged by this diff, not re-reviewed.

## Re-review 2026-12-04

Scope: `git diff b5030fe..22d4e77` (`ae280ef` TAKEDOWN.md A1 to A6, `22d4e77` 25 new vectors).

### Verdict

- `crates/sbtp-l2/src/`, `fuzz/`, both lockfiles and `l2-v1/` are byte-identical to `b5030fe`; the 22
  earlier `takedown-v1/` files are unchanged (only additions in the directory). `cargo test -p sbtp-l2`
  passes; `gen_vectors -- --check` gives `l2-v1: 84`, `takedown-v1: 47`, 0 failures.
- The spec sentences are coherent with `GRAMMAR.md` and with the code (details below).
- **M1 is only partly closed. `takedown-v1` may not be frozen yet** (finding R1): six new negative
  vectors, and two earlier ones, are masked by N5 and do not discriminate their rule. The fix is small
  (add one block target to each), and the set is not frozen, so these files may still change.

### R1 (medium, blocks freezing `takedown-v1`): N5 masks eight negative vectors

Files: `crates/sbtp-l2/tests/common/takedown.rs`, cases `notice_keys_empty`, `notice_keys_not_array`,
`notice_target_unknown_verb`, `notice_target_extension_verb`, `notice_target_rel_32_bytes`,
`notice_in_on_target` (helper `notice_target`), and the earlier `notice_target_not_cites` and
`notice_key_31_bytes`.

In each of these the defective item is the notice's **only** target. An implementation that does not
implement the rule under test, but drops the offending item instead, is left with no target at all
and rejects the payload for N5, with the same expected error `BadNotice`. So the vector passes on an
implementation that is wrong:

| Vector (decoded) | Wrong implementation that still passes |
|---|---|
| `notice_keys_empty`: feed edge only, `keys: []` | accepts an empty `keys` array (N4 `1*64` missed) |
| `notice_keys_not_array`: feed edge only, `keys: h'…'` | ignores a mistyped `keys` as if absent |
| `notice_key_31_bytes`: feed edge only, one 31-byte key | skips malformed keys instead of rejecting |
| `notice_target_unknown_verb`, `_extension_verb`, `_rel_32_bytes`: feed edge, `{p: 1, rel: X}` | ignores non-core verbs per G9, i.e. does not apply the new narrowing sentence of `TAKEDOWN.md` §2 |
| `notice_in_on_target`: feed edge, `{p: 1, rel: "in"}` | counts only `cites` edges as targets and ignores any other edge |
| `notice_target_not_cites`: feed edge, `{p: 1, rel: "derived_from"}` | same |

These are exactly the sub-rules that `ae280ef` just made explicit (the narrowing of G9, `keys` lower
bound), so a JavaScript implementation that misses them would be shown as conformant.

Fix: give each of these cases a second, valid target that survives when the defective item is
dropped, so the twin stays valid and a "drop it" implementation answers `valid`:
- key cases: add a `block` `cites` target (for example use `deny_two_targets` with the `keys` entry);
- verb cases: notice over 2 parents with edges `{p:0,in}`, `{p:1,X}`, plus `{rel:"cites", block:…}`;
  the twin replaces `X` with `cites`.
For `notice_target_not_cites` and `notice_key_31_bytes`, regenerate them in place (the set is not
frozen) or add discriminating siblings; either is fine.

The erase verb vectors (`erase_unknown_verb`, `erase_extension_verb`, `erase_rel_32_bytes`) are not
affected: dropping the odd edge leaves a payload an implementation would accept, so they discriminate.
Every other new negative carries a block target (`deny_two_targets` or an explicit `cites`) and
discriminates exactly its rule; each has a valid twin and the error the spec assigns
(`BadNotice` / `BadEraseRequest` at step 7). The multibyte pair is well built: 21 `€` plus `r` (64
bytes, 22 UTF-16 units) valid, 21 `€` plus `rr` (65 bytes, 23 UTF-16 units) rejected, which catches
a `String.length` check. The new valid boundaries (32-byte category, 64 keys, a repeated key, 64-byte
ASCII and multibyte `ref`, `meta` on the feed edge, an identical feed repeat) are published as files.

### Spec sentences (`ae280ef`)

- A1 and A3 (N1): `meta` allowed and ignored on the feed edge; identical repeat is one edge; two `in`
  edges on parent 0 differing in any byte make it invalid. Matches the code (`lib.rs:144` counts
  distinct `in` edges on parent 0) and G8.
- A2 (narrowing G9): coherent. G9 only fixes which `rel` forms pass step 5; G5 gives a kind its own
  shape and GRAMMAR §6 step 7 delegates the two kinds to `TAKEDOWN.md` §3, so a kind rule rejecting at
  step 7 what step 5 accepts does not contradict the grammar. The code matches (`lib.rs:147` rejects
  any edge other than `in` on parent 0 and `cites`; `lib.rs:455` requires `retracts`). Info: a
  forward reference in G9 ("a kind MAY restrict verbs at step 7, see `TAKEDOWN.md`") would help a
  reader of `GRAMMAR.md` alone.
- E1 rewording ("`retracts`, so a `p` target (G10)"): correct, and removes the redundant clause (I3).
- A4, A5: `keys` counted as encoded; lengths in UTF-8 bytes. Match the code (`(1..=64).contains(n)` on
  the encoded count; `str::len`).
- A6 (N3): reworded, still not checkable, which is fine.
- Info (wording): N1 and the narrowing sentence say "the block is invalid"; `GRAMMAR.md` says a failing
  payload "is not a grammar payload, and the block stays a valid layer 0 block", and G10 says "makes
  the payload invalid". Prefer "the payload is invalid" to avoid suggesting a layer 0 rejection.

### Not checked in this pass

No fuzzing (no `src/` or `fuzz/` change); the remainder as in the first review.

## Final check 2026-12-04

`git diff 22d4e77..7c2e4d4`: `src/`, `fuzz/`, lockfiles and `l2-v1/` unchanged; only the 8 R1 files
changed in `takedown-v1/` (the other 39 byte-identical). Each of the 8 now carries a valid `block`
`cites` target besides the defective item, so an implementation that drops that item instead of
rejecting answers `valid`; each keeps a single defect, a valid twin and `BadNotice`. Tests pass and
`gen_vectors --check` gives 84 + 47, 0 failures. The wording ("the payload is invalid", G9 pointing to
the takedown narrowing) is consistent with `GRAMMAR.md` and the code. **R1 and M1 closed; no blocking
or medium finding remains: `takedown-v1` may be frozen.** Lower, optional: none new.
