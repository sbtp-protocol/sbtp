# SBTP principles

SBTP carries signed, content-addressed blocks between clients through dumb relays. A block's identifier
is the BLAKE3 hash of its bytes, its author signs it with Ed25519, and it may name up to 8 parents, so
blocks form a DAG. A relay keeps blocks in the order it received them and serves that order back
(`since`), so a client can resume a sync without loss.

This file, a one-page spec, a grammar page and a takedown page are the only design documents. The
v0.2 engineering work, much larger, is kept on the `legacy/v0.2` branch (tag `archive-2026-11-22`) as a
reference to compare against and to recycle from.

## Principles

1. **The relay transports; it does not understand.** It checks the layer 0 envelope (size, decoding,
   `block_id`, signature, proof of work) and never reads the payload.
2. **What a client can do from outside stays outside the relay.** Indexing, search, ranking,
   replication and backup are clients of `GET` and `since`, not relay features.
3. **A rule exists only if a real attack or a real bug calls for it.** The attack or the bug is written
   next to the rule, in one line.
4. **Budgets are hard limits** (below). Going over one means deleting something else first.
5. **Small standard building blocks beat home-made ones**: `tracing` for logs, `tower` for limits,
   SQLite or flat files for storage.
6. **The wire format is frozen.** It is the v0.2 binary format, checked by the frozen vectors in
   `docs/test-vectors/`. A published vector set never changes; a new set is added instead.
7. **Rigour goes where input crosses a trust boundary**: the decoder, signatures, limits, key handling
   and the supply chain. Elsewhere, simple and tested wins.
8. **Compare before adding.** Before a new feature, check how Nostr or another existing system does
   it, and write why SBTP differs.
9. **Deleting beats adding an option.** No configuration setting without a deployment that needs it.
10. **One decision, one line**, in the Decisions section below. No other decision records.

## Relay scope (v1)

Routes, a subset of v0.2:

- `PUT /sbtp/v1/block`: validate, then store atomically.
- `GET /sbtp/v1/block/{id}`.
- `GET /sbtp/v1/query?parent=<id>`: the children of one parent, in receipt order.
- `GET /sbtp/v1/query` with no parent: every block in receipt order (`since`), for catch-up.
- `GET /sbtp/v1/subscribe`: a minimal WebSocket stream of new blocks, so that applications stay
  responsive. The client gives a start position and at most one parent filter. The relay sends each
  new block with its position, in receipt order. A client that reads too slowly is disconnected; it
  reconnects and catches up with `since`, which is what guarantees completeness, not the stream.
- `GET /sbtp/v1/info`: limits, proof-of-work difficulty, a few counters.

Logging is minimal: `tracing` to standard error, one line per event, never a payload, a key or a
client's IP address in clear.

Survival guards, all needed by a public relay:

- maximum block size, checked before the body is read; a body read timeout;
- minimum proof of work;
- per-IP rate limit and a cap on concurrent connections;
- a global disk quota: over it, writes are refused (`507`), with no eviction policy;
- a deny list of block ids and keys in a file, reloaded without a restart;
- TLS handled by a reverse proxy, not by the relay.

- a cap on open WebSocket connections, an idle timeout and a bounded send queue per connection.

Not in v1: batch reads, multi-parent queries, subscription gaps and per-thread tables, replication,
object-storage mirrors, caches, demand-based eviction, detailed metrics, a home-made logger.

## Budgets

| Component | Budget, excluding tests |
|---|---|
| Spec | 1 page |
| `GRAMMAR.md` (layer 2 grammar) | about 130 lines |
| `TAKEDOWN.md` (erasure requests, notices, follower) | about 100 lines |
| Rust `sbtp-l2` | ≤ 620 lines |
| `sbtp-core` | ≤ 880 lines |
| Relay | 600 to 1,500 lines |
| CLI | ≤ 300 lines |
| JavaScript client (separate repository) | 600 to 950 lines, pure TypeScript, no WASM required |
| JavaScript `@sbtp/l2` (separate package, client repository) | ≤ 460 lines; no dependency on the client SDK, none the other way |
| JavaScript `@sbtp/mine` (separate package, client repository): parallel proof of work | ≤ 250 lines; the secret key never enters a worker |
| JavaScript `@sbtp/request` (separate package, client repository): signed requests that are not blocks | ≤ 250 lines, format in `REQUESTS.md` first |
| JavaScript `@sbtp/index` (separate package, client repository): follow one relay into a local store, bounded local graph queries | ≤ 500 lines |
| Relay API conformance suite (`conformance/`, black-box, any relay URL, no dependency) | ≤ 600 lines |
| Notice follower `sbtp-follower` (separate or combined with the relay) | ≤ 500 lines |

## Decisions

- 2026-11-23: v1 restarts from a blank slate; v0.2 stays on `legacy/v0.2` (tag `archive-2026-11-22`).
- 2026-11-23: v1 keeps the v0.2 binary wire format (BLAKE3, Ed25519, proof of work, up to 8 parents)
  and its frozen vectors.
- 2026-11-23: `since` is a position in the relay's receipt order, not an author-declared time.
- 2026-11-23: responsiveness comes from a minimal WebSocket stream; completeness comes from `since`.
  A slow consumer is disconnected, never sent a gap message.
- 2026-11-23: relay logging uses `tracing`, not a home-made logger.
- 2026-11-23: a client implementation need not use WASM; any implementation must pass the frozen
  vectors.
- 2026-11-23: a position is a persisted u64 from 1, never reused or renumbered (gaps allowed), visible
  in increasing order, named only `since`; one beyond the last gets `400 InvalidPosition`.
- 2026-11-23: `/info` carries a random `relay_id` per store; a client that sees it change resumes from 0.
- 2026-11-23: a relay never evicts a stored block; only the deny list (`451`) stops serving it, so a
  `404` means "never stored here".
- 2026-11-23: a `/subscribe` frame is `position ‖ block`, one filter per connection; the backlog
  catch-up is paced by TCP flow control and replaces batch reads; only a slow live consumer is closed
  with 4000.
- 2026-11-23 (review fixes): positions are decimal strings in JSON; `last_position` counts only
  served blocks, while `InvalidPosition` compares with every position ever given; a restored store
  draws a new `relay_id`; a `/query` page always advances `since`; clients drop blocks outside their
  filter and treat out-of-order positions as a relay error; operators MAY raise limits for listed
  addresses; a denial is never announced, so indexes re-check with `GET /block`.
- 2026-11-23: `/query` lists each block's position next to its id, so a client walking `/query` orders
  blocks as a `/subscribe` client does; `GET /block` carries no position (its response is cached as
  immutable, a position is local to one store).
- 2026-11-23: a restored or copied store keeps the relative order of its blocks; ordering by position
  means trusting that relay, which the spec states.
- 2026-11-23: relay budget raised from 900 to 1,000 lines: v1 relay measured at 948 code lines with
  every spec guard in place, and further cuts would drop required behaviour.
- 2026-11-23: v1 carries over the v0.2 exception to the two-week rule for `redb =4.6.0` (same checksum,
  `legacy/v0.2:docs/security/2026-11-18-redb-4.6-exception.md`).
- 2026-12-03: layer 2 grammar in `GRAMMAR.md`: envelope `{v, kind, edges, body}` in deterministic CBOR
  (the v0.2 profile, strict decoder); other payload formats stay allowed.
- 2026-12-03: every header parent is named by at least one causal edge; at most 64 edges per payload.
- 2026-12-03: eight core verbs: `in`, `follows`, `replies_to`, `cites`, `derived_from`, `refutes`,
  `supersedes`, `retracts`; `span` allowed on `cites` and `refutes`. The grammar fixes meaning, never a
  reader's computation (no resolution rules).
- 2026-12-03: unknown `meta` keys are ignored; extension verbs are namespaced text, with no registry; a
  32-byte `rel` is reserved for verbs defined by blocks, accepted and ignored until defined.
- 2026-12-03: one neutral kind, `sbtp.note`, body `{text}`, so independent agents read each other's
  claims.
- 2026-12-03: a grammar payload rejects an all-zero header parent (G11) and CBOR nesting deeper than 16;
  identical edges count as one; `sbtp.note` has no language tag yet (a later body key needs no new `v`).
- 2026-12-04: takedown is two `sbtp.*` kinds in `TAKEDOWN.md`, not a relay feature: a signed block
  decides, a follower next to the relay applies it as a `deny.txt` line (temporary file, rename). No
  relay API or relay change.
- 2026-12-04: an author's deletion is one block, `sbtp.erase_request`, whose `retracts` edges name the
  targets; a follower denies only targets it holds with the request's key, automatically, for good.
- 2026-12-04: `sbtp.notice` targets blocks with `cites` edges and keys in the body (a key is not a
  block); parent 0 is the issuer's feed root (`in`), any block of the issuer, with no kind of its own.
- 2026-12-04: a notice carries a coarse category and an opaque `ref`, never personal data or a reason;
  a follower trusts issuers one by one, `auto` or `review`, and its `undeny` lifts only its own lines
  for that issuer, never an operator or erasure line. No automatic physical purge.
- 2026-12-04: a follower reads each issuer's notices from one configured relay (one deny/undeny order);
  a notice denying keys always goes to `review`; hand edits of the deny file are temporary file plus
  rename; takedown vectors go to a new set, `takedown-v1/`; `GRAMMAR.md` budget raised to about 130
  lines.
- 2026-12-04: several relays: a decision goes where its targets went, mirrors carry decision blocks, and
  a reader of several relays applies `retracts` and trusted notices itself, never one relay's `451`.
- 2026-12-04: `sbtp-l2` budget raised from 500 to 620 lines for the takedown kinds in `validate`
  (measured 614), taken from `sbtp-core`'s unused headroom (1,000 to 880): the total is unchanged.
- 2026-12-04: notice follower at 448 code lines, separate or combined with the relay in one process
  (relay crate untouched); own relay only (no peer relays yet), `http` only; budget 450, the last raise:
  any further raise is an owner decision.
- 2026-12-04: JavaScript `@sbtp/l2` budget raised from 400 to 460 lines for the takedown kinds (measured need,
  no headroom).
- 2026-12-04: relay budget raised from 1,000 to 1,500 lines (owner) for operator logging and a
  submission journal (block id, client address, time) kept a configurable number of days, operator-only,
  so a relay is answerable as a host whatever proxy sits in front of it.
- 2026-12-04: follower budget raised from 450 to 500 lines (owner) to fix an erasure lost when its target
  was already denied by a notice.
- 2026-12-04: JavaScript client budget raised from 900 to 950 lines (owner) for `follow()` (walk, then
  subscribe, batches committed with their position, reset on a new `relay_id`) and `put` honouring
  `Retry-After`: measured 950 from 894, a loop every follower otherwise rewrites.
- 2026-12-04: parallel mining and signed requests go into two optional packages, `@sbtp/mine` and
  `@sbtp/request`, with their own budgets, so the client stays small for every application that does not
  need them. Canonical JSON for requests follows RFC 8785 rather than a new format.
- 2026-12-05: a local index, `@sbtp/index`, separate package, budget 500 lines: follows one relay into
  `node:sqlite` and answers bounded local queries (children, parents, ancestors, descendants, edges by
  relation, blocks by key, full-text search). The client keeps no graph functions.
- 2026-12-05: a black-box conformance suite of the relay API, `conformance/`, budget 600 lines (measured
  539): every relay implementation, this one included, is checked against `SPEC.md` by the same suite.
