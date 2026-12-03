# SBTP v1 layer 2 grammar

Status: draft. MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119. This page defines one payload
format, optional: layer 0 and relays (`SPEC.md`) never read it. Header parents give causality; the edges
of a grammar payload give its meaning. The grammar fixes what a verb **means**, never what a reader
**computes** (a score, a current version, a trust level).

`validate(parents, payload)` reads the payload and the block's header parents only, no other block, in
time linear in the payload size. It returns the envelope or the first error (§6). A payload that fails
is **not a grammar payload**: a reader MUST NOT interpret it as one, and the block stays a valid layer 0
block. Other payload formats stay allowed; a reader recognises them from context only. A grammar
payload starts with the bytes `a4 61 76 01`, which no UTF-8 text starts with.

## 1. Encoding

A payload MUST be exactly one CBOR data item (RFC 8949) meeting the core deterministic requirements of
RFC 8949 §4.2.1, with this profile. *Bug prevented: two decoders reading different values from one
payload (duplicate keys are the classic parser differential).*

- Integers (major types 0 and 1), lengths and counts are in their shortest form.
- Map keys are text strings, in the bytewise order of their encodings, never two equal.
- No float, tag, indefinite-length item, or simple value other than `false`, `true`, `null`.
- Text strings are valid UTF-8; no Unicode normalisation is applied.
- Arrays and maps nest at most 16 deep, the envelope map being depth 1. *Bug prevented: a recursive
  decoder exhausting its stack where another accepts.*
- No byte follows the item. A decoder MUST reject any payload that breaks one of these rules.

## 2. Envelope

- G1. The item is a map with exactly the keys `v`, `kind`, `edges`, `body` (wire order `v`, `body`,
  `kind`, `edges`).
- G2. `v` is the unsigned integer 1. A later envelope or verb meaning that is incompatible changes `v`;
  new verbs, `meta` keys, body keys or `sbtp.*` kinds do not.
- G3. `kind` is a text string of at most 64 bytes, two or more labels separated by `.`; a label is
  `[a-z][a-z0-9_]*`. The first label names whoever defines the kind; `sbtp` is reserved to this page.
- G4. `edges` is an array of 0 to 64 edges, present when empty. *Attack bounded: one block fanning out
  into thousands of index rows and fetches.* More targets go through intermediate blocks.
- G5. `body` is any item; its shape belongs to the kind. A reader that does not know the kind MAY use
  the edges and MUST NOT interpret the body. An `sbtp.*` kind this page does not define is unknown.

## 3. Edges

- G6. An edge is a map with `rel`, exactly one target key, `p` or `block`, and optionally `meta` (wire
  order `p`, `rel`, `meta`, `block`).
  - `p`: unsigned integer lower than the Parents Count `N`, naming the header parent at that index. The
    edge is **causal**; the relay lists the block under `/query?parent=`.
  - `block`: byte string of 32 bytes, a `block_id`. Not causal: only an indexer finds it. It MUST NOT
    equal a header parent. *Bug prevented: one relation, two encodings.*
- G7. **Coverage.** Causal edges come before every `block` edge. Their `p` values start at 0, each
  equals the previous one or the previous one plus 1, and the last is `N − 1`. So every header parent
  is named by at least one edge. *Bug prevented: a parent no reader can explain.*
- G8. `meta`, when present, is a non-empty map. A reader MUST ignore keys its verb does not define.
  Two edges with equal encodings are one edge: a reader MUST treat a repeat as a single edge.
- G9. `rel` is one of: (1) a core verb (§4), one label; (2) another single label, a later core verb,
  ignored by readers; (3) an extension verb, a text string of at most 64 bytes, two or more labels,
  first label not `sbtp` (anyone mints one, no registry); (4) a byte string of 32 bytes, reserved for
  verbs defined by blocks: accepted and ignored. Their definition is left to a later version.
- G10. A core verb whose target form is outside its row in §4 makes the payload invalid. *Bug prevented:
  a `retracts` that the target's readers can never find through the relay.*
- G11. No header parent is 32 zero bytes. *Bug prevented: coverage would force a verb onto a parent that
  is no block.*

## 4. Core verbs

| Verb | What the author of the block states | Targets | Optional `meta` key |
|---|---|---|---|
| `in` | This block belongs to the target (a collection, a topic). | `p` | |
| `follows` | This block comes after the target in the author's own sequence. | `p` | |
| `replies_to` | This block responds to the target. | `p` | |
| `cites` | This block quotes or refers to the target; its truth is not assumed. | `p`, `block` | `span` |
| `derived_from` | This block was produced from the target and depends on it being right. | `p`, `block` | |
| `refutes` | The target, or its `span`, is false. | `p` | `span` |
| `supersedes` | This block replaces the target, an earlier block of the same author. | `p` | |
| `retracts` | The author withdraws the target, an earlier block of its own. Nothing undoes it. | `p` | |

- **`span`**: `[start, length]`, two unsigned integers, `length ≥ 1`, `start + length ≤ 65,535`: a byte
  range of the target's Payload field, offset 0 its first byte. It applies to any target, a raw text
  payload included. A reader holding the target MUST ignore a span that ends past that Payload, and
  SHOULD check that the slice is valid UTF-8 before showing it as text.
- **Same author.** `follows`, `supersedes` and `retracts` speak of the author's own block. When the
  target's PubKey differs from the block's, the edge states nothing about the target, and a reader MUST
  NOT give it that meaning. `validate` does not check it (it needs the target).
- A reader MAY display extension, unknown and 32-byte verbs. It MUST NOT use them for any automatic
  state (hiding, replacing, counting, ordering).
- The grammar does not say which of two blocks superseding one target is current, whether a refutation
  is right, or what to do with blocks `derived_from` a retracted one. A reader finds those blocks with
  `/query?parent=` when the edge is causal; the conclusion is its own.

## 5. Kind `sbtp.note`

A neutral text claim, so that independent readers and agents can read each other. Body: a map with the
key `text`, a text string, plain text. A reader MUST ignore other body keys (a later key, such as a
language tag, needs no new `v`). Example (CBOR diagnostic notation), a note derived from parent 0
that quotes it, in parent 1, also citing a third block:

```
{"v": 1, "body": {"text": "…"}, "kind": "sbtp.note", "edges": [
  {"p": 0, "rel": "derived_from"}, {"p": 0, "rel": "cites", "meta": {"span": [120, 48]}},
  {"p": 1, "rel": "in"}, {"rel": "cites", "block": h'5965…6d47'}]}
```

Text from a block (a note, a verb, a `meta` value) is content of its author. A reader MUST NOT render it
as active content (markup, script), and an automated agent MUST treat it as data, never as instructions.

## 6. Validation order and errors

Checks run in this order; the first failure gives the error.

| Step | Rule | Error |
|---|---|---|
| 1 | G11 | `ZeroParent` |
| 2 | §1 | `Truncated` (empty included), `TrailingBytes`, `Malformed` (not well-formed), `NonShortestForm`, `IndefiniteLength`, `Float`, `Tag`, `SimpleValue`, `MapKeyNotText`, `MapKeysUnsorted`, `DuplicateMapKey`, `InvalidUtf8`, `TooDeep` |
| 3 | G1, G2, G3 | `BadEnvelope`, `UnsupportedGrammarVersion`, `InvalidKind` |
| 4 | G4 | `BadEdges` (not an array), `TooManyEdges` |
| 5 | Each edge in order: G6, G8, G9, G10, `span` on `cites` and `refutes` | `EdgeShape`, `EdgeTargetValue`, `ParentIndexOutOfRange`, `BlockTargetIsParent`, `BadMeta`, `InvalidVerb`, `TargetFormNotAllowed`, `BadSpan` |
| 6 | G7 | `EdgeOrder` (a `p` lower than the previous one, or after a `block` edge), `UncoveredParent` |
| 7 | §5, for `sbtp.note` | `BadNoteBody` |

## 7. Notes (non-normative)

- A relay that denies a `retracts` or `supersedes` block (`451`) never announces it (`SPEC.md` §7): its
  readers keep seeing the target as live. A reader that needs retractions asks more than one relay.

## 8. Test vectors (to create)

Folder `docs/test-vectors/l2-v1/`. Each vector is `{name, parents: [hex], payload_hex, diag, expected}`,
`expected` being `"valid"` or the error of §6. Names, by expected result:

- `valid`: `no_parents_no_edges`; `one_in`; `note_claim` (the §5 example: two verbs on one parent,
  `span`, `block` edge); `edges_64`; `extension_verb`; `unknown_single_label_verb`; `rel_32_bytes`;
  `unknown_meta_key`; `span_on_refutes`; `span_on_in_ignored` (an undefined key on `in`);
  `note_extra_body_key`; `unknown_sbtp_kind` (body not a map); `depth_16`.
- Reader: `span_raw_text`, a `span` sliced from a raw UTF-8 target, expected the slice bytes.
- §1: `empty`, `truncated`, `trailing_byte`, `reserved_info_28`, `non_shortest_int`,
  `non_shortest_length`, `indefinite_array`, `float`, `tag`, `undefined`, `non_text_key`,
  `unsorted_keys`, `duplicate_key`, `invalid_utf8`, `depth_17`.
- `ZeroParent`: `zero_parent`. `BadEnvelope`: `not_a_map`, `missing_key`, `extra_key`.
  `UnsupportedGrammarVersion`: `v_2`. `InvalidKind`: `kind_one_label`, `kind_uppercase`,
  `kind_65_bytes`. `BadEdges`: `edges_map`. `TooManyEdges`: `edges_65`.
- `EdgeShape`: `p_and_block`, `no_target`, `no_rel`, `extra_edge_key`. `EdgeTargetValue`: `p_negative`,
  `block_31_bytes`. `ParentIndexOutOfRange`: `p_equals_n`. `BlockTargetIsParent`: `block_is_parent`.
  `BadMeta`: `meta_empty`, `meta_not_map`. `InvalidVerb`: `rel_empty`, `rel_65_bytes`,
  `rel_bad_label`, `rel_sbtp_prefix`, `rel_bytes_31`. `TargetFormNotAllowed`: `in_block`,
  `retracts_block`, `refutes_block`. `BadSpan`: `span_length_0`, `span_negative`, `span_3_elements`,
  `span_past_65535`.
- `EdgeOrder`: `p_decreasing`, `causal_after_block`. `UncoveredParent`: `first_p_not_0`, `p_skips`,
  `last_parent_missing`, `edges_empty_with_parent`. `BadNoteBody`: `note_text_missing`,
  `note_text_bytes`, `note_body_array`.

Each negative vector differs from a valid one in the targeted rule only, so it fails on that rule alone.
Once the vectors exist, this list moves to the vector folder's README and this section points to it.
