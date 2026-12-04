# Security and correctness review: layer 2 grammar (`feat/l2-grammar`)

- Date: 2026-12-04
- Scope: `git diff v1...feat/l2-grammar` (commits `1ed8207`, `2e7d99f`, `de13fa9` on top of `88b04fd`):
  crate `crates/sbtp-l2`, vector set `docs/test-vectors/l2-v1/` (71 files), generator and tests, fuzz
  target `fuzz/fuzz_targets/decode_l2.rs`, CI steps, documentation.
- Reference: `GRAMMAR.md` (normative), `SPEC.md` §1 to §4, `PRINCIPLES.md`. Judged against the spec only.

## Verdict

- **Code: mergeable.** No finding at high or above. No panic, overflow, recursion or allocation on
  hostile input was found by reading, by targeted probes or by 20.3 million fuzz executions.
- **Vector set: not to be frozen yet.** Two medium findings (M1, M2) concern the vector gate. Both are
  fixed by adjusting or adding vectors, without code change; a re-check of the vector diff only is then
  enough.

## What was run

| Check | Result |
|---|---|
| `cargo test -p sbtp-l2 --locked` (api, properties, vectors) | pass |
| `cargo clippy -p sbtp-l2 --all-targets --features vector-gen --locked -- -D warnings` | pass |
| `cargo build -p sbtp-l2 --no-default-features --locked` | pass |
| `gen_vectors -- --check` | 71 vectors, 0 failure |
| `cargo deny --offline check` (workspace and `fuzz/`) | advisories, bans, licenses, sources ok |
| `cargo +nightly fuzz run decode_l2`, seeded with the 71 vector payloads, `-max_len=4096`, 241 s | 20,336,101 runs, no crash, no oracle failure |
| External probe (scratch crate, path dependency) on edge inputs listed under "Decoder safety" | behaviour as expected |

Code budget: 498 non-blank, non-comment lines in `src/` (budget 500, `PRINCIPLES.md`).

## Findings

### M1. Medium: `p_decreasing` carries two G7 defects; its expected error depends on an order the spec leaves open

- Files: `crates/sbtp-l2/tests/common/mod.rs` (case `p_decreasing`), `docs/test-vectors/l2-v1/p_decreasing.json`,
  `crates/sbtp-l2/src/lib.rs:299-301`, `crates/sbtp-l2/tests/api.rs` (`step_6_reports_edge_order_before_coverage`).
- The vector has `N = 2` and edges `p = [0, 1, 0]`, expected `EdgeOrder`. G7 says the `p` values
  "start at 0, each equals the previous one or the previous one plus 1, and the last is `N − 1`". Here
  the last `p` is 0, not `N − 1 = 1`: the payload breaks both the order rule (`EdgeOrder`) and, read
  literally, the "last is `N − 1`" clause, which the §6 table maps to `UncoveredParent`. Both errors
  are step 6. `docs/test-vectors/README.md` states that the order of errors inside one step is left
  open by the grammar, and §6 says the error is "fixed only by the step order". The code reports
  `EdgeOrder` first (`lib.rs:300`) by its own choice, encoded in an api test, not in the spec.
- Scenario: a JavaScript implementation checks G7 clause by clause (or edge by edge) and returns
  `UncoveredParent` for this payload. It is conformant to `GRAMMAR.md` and fails the frozen vector, or
  its author "fixes" it to match Rust and the vector silently becomes a hidden rule.
- Fix (either): change the vector to `p = [0, 1, 0, 1]` (repaired twin `[0, 1, 1, 1]`), which keeps
  every clause but the order one; or state in GRAMMAR §6 that inside step 6 `EdgeOrder` is checked
  over all edges before coverage, and then keep the vector. The first option needs no spec change.

### M2. Medium: upper boundaries and some accepted forms have no published valid vector

- Files: `crates/sbtp-l2/tests/common/mod.rs` (cases `kind_65_bytes`, `rel_65_bytes`,
  `rel_single_label_65_bytes`, `span_past_65535`, `in_block`/`retracts_block`/`refutes_block`).
- The repaired twins prove discrimination inside the Rust tests, but they are not written to
  `l2-v1/`, so another implementation never sees them. Missing positive cases:
  - `kind` of exactly 64 bytes; text `rel` of exactly 64 bytes, in both the extension and the
    single-label form;
  - a `span` with `start + length = 65,535`;
  - `derived_from` with a `block` target (only `cites` → `block` is published, in `note_claim`).
- Scenario: a JavaScript implementation writes `len < 64`, `start + length < 65535`, or allows a
  `block` target for `cites` only. It passes all 71 vectors, yet rejects payloads the Rust validator
  accepts: two readers disagree on whether a block is a grammar payload (a reader split, the exact
  class of bug §1 is written to prevent). The negative vectors catch only too-lax implementations.
- Fix: publish valid vectors `kind_64_bytes`, `rel_64_bytes`, `rel_single_label_64_bytes`,
  `span_ends_at_65535`, `derived_from_block` (simplest: write each boundary twin as its own valid
  case). Update the count in `tests/vectors.rs` and the README.

### L1. Low: CBOR well-formedness differentials tested only in `api.rs`, not in the vectors

- File: `crates/sbtp-l2/tests/api.rs` (`head_level_profile_details`) versus `l2-v1/`.
- `Malformed` has one vector (`0x1c`). The cases where generic CBOR decoders differ most are not in
  the shared set: a lone break `0xff`; a two-byte simple value below 32 (`f8 10`, `Malformed`) versus
  at or above 32 (`f8 20`, `SimpleValue`); a one-byte unassigned simple value (`f0`); invalid UTF-8
  of the kinds JavaScript decoders handle differently (surrogate `ed a0 80`, overlong `c0 80`, a cut
  sequence), and invalid UTF-8 in a map key; an 8-byte integer argument, e.g. `p = 2^64 − 1`
  (`ParentIndexOutOfRange`), which exercises the JavaScript `Number` versus `BigInt` path.
- Scenario: a JavaScript implementation built on a lenient decoder (or `TextDecoder` without
  `fatal: true`) accepts one of these, passes the set, and accepts payloads Rust rejects.
- Fix: move these into `l2-v1/` as single-defect body cases (the generator's `raw` helper already
  supports them).

### L2. Low: no vector for the cross-step precedence that §6 makes normative

- §6: "which error is reported is fixed only by the step order". Every vector has one defect, so none
  checks that a step 5 error on a later edge wins over a step 6 defect on an earlier edge (the code
  computes G7 inline and reports it after all edges, `lib.rs:283-301`; tested in `api.rs`
  `step_5_errors_come_before_step_6`, not in the vectors). An implementation that returns
  `EdgeOrder`/`UncoveredParent` as soon as it sees them passes the set.
- Fix: add one or two cross-step vectors, e.g. `p = [1, 0]` then an edge with `rel = "x.Y"`
  (expected `InvalidVerb`), and `ZeroParent` on an otherwise malformed payload.

### L3. Low: other single-rule cases without a vector

- `kind` not a text string, `kind` with an empty label (`"ex..doc"`, `"ex."`), a label starting with a
  digit; `rel` neither text nor bytes (an integer); `span` not an array, or of one element;
  `follows`, `replies_to`, `supersedes` with a `block` target; a valid payload with two identical
  edges (G8: an implementation that rejects repeats passes the set).
- Fix: add them to the set before freezing; cheap, and each discriminates a different shortcut.

### I1. Info: encoder recursion is unbounded on caller-built values

- `crates/sbtp-l2/src/cbor.rs:258` recurses on `Value` nesting, then `encode` validates the result.
  Sender side only (the caller builds the value), so not exploitable from the network. If a future
  WASM binding turns a JavaScript object into a `Value`, it should bound depth (16) before encoding.

### I2. Info: encoder accepts a `Rel` variant that does not match its string

- `lib.rs:343-345`: `Rel::Extension("in")` or `Rel::Core("x.y")` are written as text and validated,
  so the output is valid and canonical, but reads back as another variant. No security effect.

### I3. Info: `Edges` iterator cost

- `lib.rs:127-137` re-skips every earlier edge to drop repeats: at most 64 passes over the edge
  bytes, about 4 MiB scanned in the worst case for a 65,535-byte payload. Bounded; not part of
  `validate`, which stays linear.

### I4. Info: `slice_span` on a hand-built `Span { length: 0 }` returns `Some(&[])`

- Unreachable from `validate` (which rejects `length = 0`), since `Span` has public fields. Harmless.

### I5. Info: documentation details

- `lib.rs:330`: the `encode` error doc mentions "a `cbor::encode` error"; `cbor::encode` cannot fail.
- `fuzz/README.md`: says seeds are written to `fuzz/corpus/decode_l2/`, but no tool writes them (the
  layer 2 generator has no `--fuzz-seeds`). For this review the seeds were built by hand from the
  vector files.
- CI lints `--all-targets` without `--features vector-gen`, so the `gen_vectors` example is not linted
  in CI (it is clean with the feature locally). Optional.

## Decoder safety (item 1)

- No `unwrap`, `expect`, `panic` or indexing in `src/`; `unsafe` is forbidden by the workspace lint;
  `arithmetic_side_effects` is clean (checked or saturating operations only).
- `check_profile` (`cbor.rs:161-206`) is iterative over a fixed 16-frame stack; every head consumes at
  least one byte, so the loop is linear in the input. The 17th container fails at
  `stack.get_mut(16)` whatever its length (probe: 100,000 nested `0x81` gives `TooDeep` at once).
- Huge counts and lengths (`9b`/`bb`/`7b ff..ff`) give `Truncated` through `checked_add`/`checked_mul`
  and `get`, without allocation. `usize::try_from` guards the 32-bit (wasm32) case; a `p` above
  `u32::MAX` gives `ParentIndexOutOfRange` on both widths.
- Post-profile readers (`skip`, `map_get`, `decode_edge`, `decode_span`) only run on checked bytes and
  still return `Result`/`Option` throughout.
- Validation allocates nothing; `encode` and the tests allocate.

## Conformance (item 2)

All rules of §1 to §5 are implemented, in the §6 order, one error per rule as named:
G11 first (`lib.rs:261`); §1 in stream order; G1 (all four keys, `lib.rs:266-271`) before G2 before
G3; G4 `BadEdges` before `TooManyEdges`; per edge G6 shape, target value, index range, block-is-parent,
then G8, G9, G10, `span`; G7 after all edges; §5 last. Deterministic profile checks match RFC 8949
§4.2.1 for this profile: shortest form for integers, lengths and counts (including negative
integers); bytewise order of key encodings, equal to length-first order for text keys, so no
canonicalisation differential; duplicates (adjacent once sorted); indefinite lengths, floats, tags,
simple values other than 20 to 22; ill-formed `ai` 28 to 30 and 31 on majors 0, 1, 6, 7 as `Malformed`;
two-byte simple below 32 as `Malformed`; strict UTF-8 (`core::str::from_utf8`, which rejects
surrogates and overlongs as JavaScript's fatal `TextDecoder` does); trailing bytes. No case was found
where the code accepts what the spec rejects or the reverse; see M1 for an in-step order the code
fixes on its own.

## Vector gate (item 3)

- The generator writes CBOR with its own writer (`tests/common/mod.rs`, `C::write`), independent of
  `sbtp-l2`; expected results are stated by construction and the library is checked against them.
- `--check` compares every file byte for byte and fails on a differing, missing or extra file
  (`examples/gen_vectors.rs:53-78`); write mode never overwrites. Library disagreement aborts.
- Each of the 57 negative vectors was read against its rule. All have one defect in their own step and
  the spec's error, **except `p_decreasing` (M1)**. `p_equals_n`, `no_target`, `p_negative` also break
  G7 as a consequence, but in a later step, so the step order fixes their error: they are fine. The
  README sentence "no vector has two defects" should say "inside one step".
- Every §6 error has at least one vector (`every_error_has_a_vector`). Missing coverage: M2, L1 to L3.

## `span` and `slice_span` (item 4)

- `decode_span` (`lib.rs:244-251`): `u16` conversion then `checked_add` on `u16` implements
  `start + length ≤ 65,535` exactly; `length = 0`, negative, non-integer, 1 or 3 elements all give
  `BadSpan`; a `span` on another verb is ignored, as §4 says (vector `span_on_in_ignored`).
- `slice_span` (`lib.rs:371-374`): `usize` arithmetic from two `u16` cannot overflow; `get` returns
  `None` for a span ending past the target, the "MUST ignore" rule. UTF-8 of the slice is left to the
  reader, as specified (SHOULD).

## Encoder (item 5)

`encode` always calls `validate` on its output, so it cannot return a payload the validator rejects;
it writes shortest forms and sorts keys by encoding, so the output is canonical (the property test
re-encodes and compares bytes). See I1, I2.

## Supply chain and CI (item 6)

- No new dependency. `Cargo.lock` adds only the `sbtp-l2` package (dev dependencies `proptest` and
  `serde_json`, already in the workspace); `fuzz/Cargo.lock` adds the in-repository path crate. No
  `build.rs`, no `git` source. `cargo deny` green on both workspaces.
- CI: three new `run` steps, no new action, `--locked` on each; existing actions remain pinned by SHA,
  `permissions: contents: read`, `persist-credentials: false`.

## Spec ambiguities (item 7), not resolved here

1. G7 versus the §6 error descriptions: for a decreasing sequence whose last `p` is not `N − 1`, both
   `EdgeOrder` and the "last is `N − 1`" clause (`UncoveredParent`) apply; the in-step order is not
   stated (M1).
2. G4 versus G8: "0 to 64 edges" while "two edges with equal encodings are one edge". The code counts
   raw edges (65 edges with one repeat give `TooManyEdges`). A reader of G8 could count distinct
   edges. Worth one sentence in G4.
3. G9 (2): is the single label `sbtp` an acceptable `rel`? G3 reserves `sbtp` for kinds, G9 (3)
   excludes it for extension verbs only; the code accepts `"sbtp"` as an unknown single-label verb.
4. §6 leaves the error inside one step open for multi-defect payloads. Acceptable if the error name
   is never externally observable; if a relay, API or tool ever reports it, the order needs fixing.

## Not checked

- No JavaScript implementation exists yet; parser differentials are reasoned, not tested.
- The fuzz run was 4 minutes on one machine, without a dictionary; no coverage report was examined.
- `sbtp-l2` was not built for a target without `std` (the crate is unconditionally `#![no_std]`, and
  the host and wasm32 builds pass).
- Layer 0 code, relay and clients are out of scope for this branch.

## Re-review 2026-12-04 (vectors only, `de13fa9..c330258`)

- `src/`, `examples/`, `Cargo.lock`, `fuzz/` and CI are unchanged (empty diff). Among the existing
  vectors only `p_decreasing.json` changed; 13 vectors were added (84 in total). `cargo test -p sbtp-l2
  --test vectors` passes; `gen_vectors -- --check` gives 84 vectors, 0 failure.
- **M1 closed.** `p_decreasing` is now `p = [0, 1, 0, 1]` with `N = 2` (twin `[0, 1, 1, 1]`): every
  parent is named and the last `p` is `N − 1`, so the decrease is the only G7 defect. Expected
  `EdgeOrder` is the error §6 assigns.
- **M2 closed.** New valid vectors sit exactly on the boundaries, checked in the payload bytes:
  `kind_64_bytes` (`78 40`, 64 bytes), `rel_64_bytes` and `rel_single_label_64_bytes` (64 bytes),
  `span_ends_at_65535` (`[65534, 1]`), `derived_from_block`. Each is the repaired twin of the matching
  negative vector, so the boundary is now pinned from both sides.
- New negative vectors, each read against its rule: `lone_break` (`ff`) and `simple_f8_10` (`f8 10`)
  give `Malformed`; `utf8_surrogate` (`ed a0 80`) and `utf8_overlong` (`c0 80`) give `InvalidUtf8`;
  `p_non_shortest_8_bytes` (`1b 00…00`) gives `NonShortestForm`; `kind_leading_bom` (valid UTF-8, first
  label not `[a-z]…`) gives `InvalidKind`. Each has one defect, the error §6 assigns, and a valid twin
  (checked by `every_negative_vector_discriminates_its_rule`). New valid vectors
  `note_text_leading_bom` and `rel_sbtp_single_label` match the spec.
- `GRAMMAR.md`: the G4 sentence (edges counted as encoded, repeats included) resolves ambiguity 2 and
  matches the code and G8 (a reader still treats repeats as one). The G9 sentence resolves ambiguity 3
  and does not conflict with G3, which reserves `sbtp` as the first label of a kind only. The §6
  sentence (order not fixed inside a step, including across the edges of step 5) resolves ambiguities
  1 and 4 by leaving the order open; every vector, old and new, has a single defect inside its step, so
  none depends on it. No contradiction found.
- Still open, low, not blocking: no vector for 65 edges where some repeat (now well defined by G4,
  expected `TooManyEdges`), no valid vector with two identical edges, no `p = 2^64 − 1` vector, no
  cross-step precedence vector (L2), and the rest of L3. They can go in a later set.
- **The `l2-v1` set may be frozen.** The code remains mergeable.
