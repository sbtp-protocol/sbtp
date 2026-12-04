# SBTP v1 takedown: erasure requests, notices, the notice follower

Status: draft. MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119. This page defines two `sbtp.*`
kinds of the layer 2 grammar (`GRAMMAR.md`) and the behaviour of a **notice follower**: a client that
reads these blocks and writes the deny list of one relay. Relays and the API (`SPEC.md`) do not change:
a relay never reads these blocks, and a denial is still never announced (`SPEC.md` §7).
*Need: someone other than the operator (an author, a trusted issuer) asks a relay to stop serving a
block, without access to the relay's host.* Compared with Nostr: `sbtp.erase_request` is the deletion
request of NIP-09; SBTP differs in that the relay stays dumb and a separate follower applies it.

## 1. Kind `sbtp.erase_request`

The author withdraws up to 8 of its own blocks, and asks relays to stop serving them.

- E1. The block has 1 to 8 header parents, the targets. Every edge has `rel` `retracts`, so a `p`
  target (G10); by coverage (G7), every parent is retracted.
- E2. `body` is a map; no key is defined; a reader MUST ignore its keys.
- Same author: `validate` cannot check it (`GRAMMAR.md` §4). A target whose PubKey differs from the
  request's is not retracted and MUST NOT be denied because of it.
- A generic reader honours it as any `retracts` (it hides the targets). Nothing undoes it.

## 2. Kind `sbtp.notice`

A trusted issuer (a service, a flagger, an operator) asks for the denial, or its end, of blocks or keys.

- N1. Parent 0 is the issuer's **feed root**, named by exactly one edge, `{"p": 0, "rel": "in"}`;
  a `meta` on it is allowed and ignored. An identical repeat is one edge (G8); two `in` edges on
  parent 0 that differ in any byte are two, and the payload is invalid. The feed root is any block
  of the issuer (an `sbtp.note` does); it needs no kind of its own. A follower subscribes to
  `/subscribe?parent=<feed root>` and gets every notice of that issuer.
- N2. Block targets: every other edge is `cites`, with a `p` from 1 (up to 7 targets, listed by
  `/query?parent=<target>`) or a `block` target (up to 63 in all, found only through the feed). A
  generic reader reads them as "refers to", which is true; a well-formed `span` is ignored here.
- N3. Key targets: a public key is not a block, so it is never a block target; keys go in the body.
- N4. `body` is a map (other keys ignored):
  ```
  { "action": "deny" / "undeny",
    "category": tstr,              ; label [a-z][a-z0-9_]*, at most 32 bytes
    ? "keys": [1*64 bstr .size 32], ; Ed25519 public keys; a repeat counts once
    ? "ref": tstr .size (1..64) }  ; an opaque case reference
  ```
- N5. A notice names at least one target: a block (N2) or a key (N3).
- In both kinds every edge MUST use the verb its rule names (`retracts`; `in` on parent 0, `cites`
  on targets): any other verb, extension verb or 32-byte `rel` makes the payload invalid (narrowing G9).
- `keys` counts entries as encoded, repeats included (as G4). Lengths of `category` and `ref` are in
  bytes of their UTF-8 encoding.
- Categories: `illegal`, `terrorist`, `erasure` (made on the author's behalf), `other`. A follower treats
  an unknown category as `other`. A notice MUST NOT carry personal data or a detailed reason: the
  category and `ref` are enough, and the reason reaches the author by other means.

## 3. Validation

`validate` (`GRAMMAR.md` §6) runs E1 and E2 for `sbtp.erase_request` (error `BadEraseRequest`), and N1
to N5 for `sbtp.notice` (error `BadNotice`), at step 7, after the grammar's own checks. Test vectors:
`docs/test-vectors/takedown-v1/` (`l2-v1/` is frozen).

## 4. The notice follower

A follower runs next to one relay (same host or shared volume) and writes that relay's deny file. It
MAY read its inputs from any relay.

- F1. **Trust.** Its configuration lists trusted issuers: a public key, its feed root, a policy `auto`
  or `review`, and **one** source relay for the feed. Each moderator or service key is a separate
  issuer. *Bug prevented: two relays giving one issuer's `deny` and `undeny` in different orders.*
- F2. **Reading.** One `/subscribe` per feed root, plus, for erasure requests, one unfiltered stream of
  its own relay and MAY of configured peer relays (same checks). Its cursor per stream is (`relay_id`,
  `since`); when `relay_id` changes it resumes from `0` (`SPEC.md` §5). Applying a block twice MUST give
  the same file.
- F3. **Checks.** It validates every block itself (`SPEC.md` §4, then `GRAMMAR.md`), whatever relay sent
  it. It keeps a notice only if it is signed by a trusted issuer and its parent 0 is that issuer's feed
  root: anyone can attach a block to a feed root.
- F4. **Erasure requests are applied automatically**, target by target: it denies a target once it holds
  that target's bytes, valid under `SPEC.md` §4, from any relay, with the request's PubKey. A target it
  does not hold yet stays pending until it does. *Attack prevented: denying another author's block.*
- F5. **Notices.** Policy `auto` applies a notice at once; `review` queues it for the operator. A notice
  with `keys` always goes to `review`. *Attack bounded: a stolen issuer key silencing whole authors.*
  Notices of one issuer apply in the source relay's position order.
- F6. **Writing.** It adds `block <hex>` or `key <hex>` lines, each marked with a comment naming its
  source: `# follower notice <notice id> <issuer key>` or `# follower erase <request id>`. It re-reads
  the file, writes a temporary file in the same directory, then renames it over the deny file. It
  SHOULD then check that `GET /block` answers `451` on its relay (a rejected file keeps the old list).
  An operator's hand edit MUST also be a temporary file then a rename.
- F7. **`undeny`** removes only the lines marked for the same issuer and target. It never removes an
  operator line or an erasure line: an erasure is final.
- F8. It never purges a block physically. A stolen issuer key causes denials, which are reversible; it
  never destroys data.

## 5. Several relays

- A decision is published wherever its targets were published: by the author's client for an erasure
  request, by the issuer for a notice whose targets live on several relays.
- A mirror or copy of blocks SHOULD carry the decision blocks too; the receiving relay's follower
  applies them like any other.
- A reader of several relays MUST apply `retracts`, and the notices of issuers it trusts, itself; it
  MUST NOT rely on one relay's `451`. *Bug prevented: a block denied on one relay reappearing through
  another.*

## 6. Indexes and copies

- An index that meets a parent it does not hold SHOULD ask `GET /block/{parent}` once. `451` means
  "removed here": it keeps the children and shows the parent as removed. `404` means "never stored
  here"; what follows is the application's rule. It MAY cache both answers; a cached `451` is dropped
  when it reads an `undeny` notice for that block. *Bug prevented: a rebuild dropping every reply under
  a removed block.*
- A client that republishes blocks to another network SHOULD hold each one for a delay, then re-check
  `GET /block` for `451`, because a later removal never reaches copies made elsewhere.
- A mirror copied before a denial keeps the block; relays whose followers read the same feeds converge.
