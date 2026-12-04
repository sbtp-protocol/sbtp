# Security review: notice follower (`crates/sbtp-follower`)

Date: 2026-12-04. Branch `feat/follower`, commits `2657cbe` and `72442da` on top of `42a9e22`
(`git diff v1...feat/follower`). Reviewed against `TAKEDOWN.md` (§1 to §6, F1 to F8), `GRAMMAR.md`,
`SPEC.md` §4 to §7 and the relay's deny parser (`crates/sbtp-relay/src/limits.rs`, `DenyList::load`),
not against the author's explanations. Combined security and correctness pass.

## Verdict

- **Merge: not as is; mergeable once H-1 is fixed** (a small change). Everything else may follow in
  the roadmap, but M-1 to M-4 should be fixed before the follower runs next to the public relay.
- **Deployment next to the public relay:** acceptable **without any `peer_relay` line** and with
  every issuer feed read from the own relay or a relay the operator controls, after M-1 and M-3 are
  fixed (or consciously accepted as known gaps). With a `peer_relay` line, not before H-1 and M-2.
- What holds well: the follower validates every block itself (layer 0, then `sbtp_l2::validate`);
  notices are kept only from the configured feed stream, signed by that issuer and with parent 0 equal
  to its feed root (F3); erase targets are fetched with R1 (`validate_requested`), so a relay cannot
  substitute another author's block, and a target is denied only when its PubKey equals the request's
  (F4); `undeny` removes only `block` lines whose comment is exactly `follower notice <id> <issuer>` for
  that issuer and target, never an operator or erasure line (F7); the deny file is re-read, checked with
  the relay's grammar before and after the change, written to a temporary file in the same directory,
  synced and renamed (F6); nothing derived from block content reaches the deny file except lowercase
  hex; in `review.txt` the category is mapped to the fixed set by `sbtp-l2` and `ref` goes through
  `escape_default`, so no newline or quote injection; no payload or key is logged; combined mode runs
  the follower on its own OS threads (no tokio starvation) and restarts it after an error or a panic.

## Checks run

| Check | Result |
|---|---|
| `cargo fmt --all --check` | ok |
| `cargo clippy -p sbtp-follower --all-targets -- -D warnings` | ok |
| `cargo test -p sbtp-follower` | ok, 8 tests (`tests/follower.rs`) |
| `cargo deny check` (online) | advisories, bans, licenses, sources ok |
| `Cargo.lock` delta | only the new `sbtp-follower` package; no new third-party crate (`ureq`, `tokio-tungstenite`, `getrandom`, `serde_json`, `tracing*` were already locked) |
| `deploy/Dockerfile` | base images pinned by digest (same pins as the relay), `USER 65532:65532`, `--locked`; README examples mount the configuration `:ro`, `--read-only`, `--cap-drop ALL` |

## Findings

### H-1 (high): blocks from peer relays are accepted with no proof of work; a hostile peer can grow the deny file without bound at zero cost

`crates/sbtp-follower/src/stream.rs:126` (`validate_submitted(block, 0)`) and `stream.rs:51`
(`validate_requested(&bytes, 0, ..)`); used by `lib.rs:203` and `lib.rs:211-223`.

SPEC §4 lets a client pass `d = 0` "if it has none". The follower has one: it writes the deny list of a
relay that requires `min_pow_difficulty`. Blocks from the own relay passed that PoW on `PUT`; blocks from
a `peer_relay` did not, since the peer chooses its own rule or none.

Scenario: a configured peer is hostile or compromised. It serves, on its unfiltered stream, unlimited
`sbtp.erase_request` blocks signed by fresh keys at `d = 0`, each naming 8 target blocks it also minted
at `d = 0` and serves on `GET /block`. For each request the follower asks the own relay (`404`), then
the peer (`200`, valid, same key), and appends 8 `block <id> # follower erase <id>` lines (about 150
bytes each). Nothing bounds this: at a few thousand requests per second the deny file reaches hundreds
of MB within hours; every addition rewrites and fsyncs the whole file (`lib.rs:272-286`) and the relay
re-parses it every 2 s into its in-memory sets (`limits.rs:165-190`), within the 256 MiB memory limit
of the combined container. Effect: disk I/O and CPU saturation, relay memory exhaustion, and every
legitimate notice stuck behind the backlog. The same flood fills the pending map (`MAX_PENDING`,
`lib.rs:32`, `lib.rs:219`) with targets that never arrive, after which legitimate pending erasures are
dropped with a warning.

Fix: validate every block from every stream, and every fetched target, at the own relay's
`min_pow_difficulty` (read from its `/info` or configured), which is the "own `d`" of SPEC §4. A block
below it is ignored. This makes the peer path cost what the own relay's `PUT` costs.

### M-1 (medium): a transient fetch failure turns an erasure into a pending target that never resolves

`lib.rs:213-221`, `stream.rs:37-53`.

`stream::block` returns `None` for any non-`200` or any error: `404`, but also `429`, `503`, a timeout
or a connection reset. `None` puts the target into the pending set, which is resolved only when a
block with that id later passes through a stream. In the normal case the target was published *before*
the request, so its position has already gone by: it never arrives again, and the erasure is silently
not applied until the next follower restart (which may hit the same condition).

Scenario: on start the follower replays the own relay from position 0 and issues up to 8 `GET /block`
per erase request, plus a `451` check per edit (`lib.rs:295-302`). The relay allows 50 requests per
second with a burst of 200 per client (`sbtp-relay/src/lib.rs:84-85`), so a relay holding a few dozen
erase requests answers `429`, and those targets are lost. An attacker can obtain the same effect at any
time by holding the relay at its global request cap (`503`, `max_requests` 256).

Fix: treat only `404` (and `451`) as "not held here"; on `429`, `5xx` or a network error return `Err`
from `handle`, so that the existing in-order retry loop (`lib.rs:138-144`) repeats the decision later.
Document that the follower's address should be listed in `SBTP_LISTED_ADDRESSES` (combined mode:
`127.0.0.1`), not only when there are more than 3 issuers.

### M-2 (medium): one slow or hostile peer stalls every decision (head-of-line blocking)

`lib.rs:211-216` (fetches inside the single decision loop), `stream.rs:30` (30 s timeout per GET),
`stream.rs:34-38` (sleeps up to 300 s on `Retry-After`).

All decisions are applied by one loop, and an erase request fetches each target from the own relay and
then from every peer, synchronously. A peer that answers each `GET /block` after 29 s, or with `429`
and `Retry-After: 300`, costs up to 8 × 300 s = 40 minutes per erase request. The peer can feed the
erase requests itself (its own stream; see H-1) or an attacker can publish them on the own relay
naming random targets (cheap at the default difficulty 16). The 64-slot channel then fills, the
stream threads block, and notices from trusted issuers (for example `illegal` content) are not
applied for as long as the stall lasts. A peer that is simply down has a milder version of the same
effect (connect timeouts).

Fix: query peers only after the own relay answered `404`, with a short timeout (a few seconds), and
never sleep for a peer's `Retry-After` on the decision loop: skip that peer for the request and leave
the target pending or retry later (M-1). Alternatively fetch targets on a separate worker, keeping
the per-issuer order of notices (F5) on the main loop.

### M-3 (medium): WebSocket frames up to 64 MiB from any source relay; in combined mode this can kill the relay

`stream.rs:96` (`tungstenite::connect` with the default `WebSocketConfig`).

tungstenite 0.29 defaults to `max_message_size` 64 MiB and `max_frame_size` 16 MiB. A legitimate frame
is at most 8 + 65,909 bytes (SPEC §6). A hostile or compromised source or peer relay sends 64 MiB
messages on each of its streams; the follower buffers them before `split_first_chunk` drops them. With
two or three such streams, the combined container of `deploy/README.md` (`--memory 256m`) is
OOM-killed, which takes down the public relay with it; it restarts, the follower replays, and the
hostile relay repeats.

Fix: `tungstenite::client::connect_with_config` with `max_message_size` and `max_frame_size` set to
`MAX_BLOCK_LEN + 8` (and a small `read_buffer_size`).

### M-4 (medium): deny file rewritten whole on every decision; cost grows quadratically with erasures

`lib.rs:195`, `lib.rs:223`, `lib.rs:272-286`.

Every erase request, even one with no effect, re-reads and re-validates the whole deny file
(`lib.rs:223` calls `edit` with an empty `add`), and every effective one rewrites and fsyncs the whole
file, after which the relay reloads it in full. Erasing one's own blocks is legitimate, so the number
of lines grows with use, but cheaply: at difficulty 16, one client within the default rate limits can
publish blocks and erase them at roughly 40 lines per second, about 100,000 lines (15 MB) in under an
hour, and several addresses scale it. From there each erase request costs a 15 MB write plus a 15 MB
relay reload, and the follower falls behind on notices. This is the own-relay version of H-1, bounded
by PoW and rate limits, so medium.

Fix: return early from `erase` when `deny` is empty; batch decisions (drain the channel and write once
per second at most); consider recording erasure lines only for targets the own relay holds, with the
pending mechanism covering later uploads (see ambiguity A-2). The deny file as the only store of
erasures will not scale indefinitely; noted for the roadmap.

### L-1 (low): issuers sharing one remote source relay exceed its 4 subscriptions per address

`lib.rs:120-126`, `deploy/README.md` ("Limits"). One `/subscribe` per issuer, plus one per unfiltered
relay. A remote source relay with `max_subscriptions_per_ip` 4 refuses the fifth (`429` before the
upgrade), forever: that issuer's notices are never read, with only a repeating `warn`. The README
covers only the own relay. Fix: at start, read each relay's `/info` `max_subscriptions_per_ip` and
refuse a configuration that exceeds it (loud error), or read the overflow feeds by polling `/query`.

### L-2 (low): the subscribe upgrade has no timeout, and `Retry-After` of a refused upgrade is ignored

`stream.rs:96-100`. The read timeout is set only after `tungstenite::connect` returns; a relay or
middlebox that accepts the TCP connection and never answers the upgrade blocks that stream thread
forever (no reconnect, `stop` never seen). A `429` on the upgrade is retried on the exponential
back-off from 1 s, not after `Retry-After` (SPEC §7 MUST). Fix: connect the `TcpStream` with
`connect_timeout`, set read and write timeouts, then run `client_with_config` on it; on
`Error::Http(response)` with `429`, wait `Retry-After`.

### L-3 (low): `https://` relays are accepted by the configuration but can never be streamed

`lib.rs:76-79`, `stream.rs:94-96`. Without a TLS feature in `tokio-tungstenite`, a `wss://` connect
always fails, so an `own_relay`, `peer_relay` or issuer source given as `https://` yields a stream that
silently never works (the own relay case disables every erasure). The README says so, but the parser
should reject `https://` for these settings until `wss` is supported.

### L-4 (low): in combined mode, a follower that panics leaks its stream threads at every restart

`lib.rs:164-172`. `run` does not join its stream threads; they stop only on the shared `stop` flag. If
`run` unwinds (a panic in `handle`, or a failed `std::thread::spawn` in `edit`), the old threads go on
reconnecting forever (their `send` fails, back-off up to 5 minutes), and each restart adds a new set.
A deterministic panic on a replayed block would add one set every 5 s. No panic path was found on
network input; the fix is cheap: give each `run` its own stop flag, set it when `run` returns, and keep
the shared flag for shutdown.

### L-5 (low): `review.txt` is rebuilt on every restart

`lib.rs:252-257`. Entries are deduplicated against the current file only. An operator who clears
handled entries sees every past `review` notice, including old `deny` entries whose `undeny` they have
already handled, queued again after each restart or `relay_id` change. Not exploitable (only trusted
issuers reach the queue), but a source of operator error. Fix: keep a "seen" list of notice ids next
to the queue, or append handled markers instead of deleting.

### L-6 (low): operator hand edits can be lost, and file metadata is reset

`lib.rs:273-286`, `lib.rs:352-361`. Read-modify-rename has a window in which an operator's renamed file
is overwritten (documented in the README). `File::create` resets mode and ownership to the follower's
umask and uid, there is no fsync of the directory after `rename` (a power loss may revert the change;
the replay on restart restores it), and a symbolic link at `deny_file` is replaced by a regular file.
Fix if wanted: compare the file's inode and mtime just before `rename` and redo the edit if they
changed; copy the old file's permissions to the temporary file.

### L-7 (low): relay reload keyed on (mtime, length)

`sbtp-relay/src/limits.rs:166-178`. Two follower writes of equal length within the filesystem's
timestamp granularity (an `undeny` removing one notice line, then a `deny` adding another, within a
few ms) can be missed by the relay's watcher if it sampled between them, so the second change is not
served until the next write. Rare. Fix on the relay side: include the inode or a content hash in the
stamp.

### L-8 (low): one `451` check thread per write, each possibly sleeping on `Retry-After`

`lib.rs:295-302`. Under the M-4 flood, threads accumulate (3 s each, up to 300 s when the relay answers
`429`), and their requests consume the follower's rate budget (M-1). Fix: one checker thread fed by a
bounded queue, or check only the last write.

### I-1 (info)

- A hostile relay can only harm its own stream through positions: `u64::MAX` freezes that stream, a
  new `relay_id` makes it replay; both are idempotent for the deny file. A clean close resets the
  back-off to 1 s, so a relay that closes at once is reconnected every 1 to 2 s; load on itself only.
- A non-increasing position reconnects `/subscribe` instead of falling back to `/query` (SPEC §6);
  harmless here.
- Separate-container mode gives the follower write access to the whole relay data volume, store
  included, since `deny.txt` lives in `SBTP_DATA_DIR`. Acceptable for now; a dedicated deny-file
  directory in the relay would narrow it.
- The workspace manifest still lists `tokio-tungstenite` under "Tests and benches" although it is now a
  runtime dependency of the follower.
- The `ref` of a notice is shown escaped in `review.txt`; it is issuer text and could be used for
  social engineering ("approved, paste all"). Operators should judge entries by category and issuer.

## Spec conformance (F1 to F8)

| Rule | Status |
|---|---|
| F1 | ok: one source relay per issuer, repeated key rejected. |
| F2 | ok, cursor in memory, resume from 0 on a new `relay_id`, idempotent replay. |
| F3 | ok for notices and for the layer 0 and grammar checks; PoW at `d = 0` is H-1. |
| F4 | ok for the key check and pending arrival; M-1 (transient failures), cap behaviour (H-1). |
| F5 | ok: `review` queues, `keys` always to review, per-issuer order kept by one stream and one loop. |
| F6 | ok: lines and marks as specified, re-read, temporary file in the same directory, rename, `451` check. |
| F7 | ok: only marked `block` lines of the same issuer and target; erasure and operator lines untouched. |
| F8 | ok: no purge. |

## Ambiguities (listed, not resolved)

- A-1. F3 and SPEC §4: which `d` a follower applies to blocks from peers and to fetched targets. H-1
  assumes the own relay's `min_pow_difficulty`; the spec should say so.
- A-2. F4 "from any relay": whether a target held only by a peer (never by the own relay) gets a deny
  line now, or only when it reaches the own relay. The first grows the deny file with blocks the relay
  never had (M-4).
- A-3. F5: a notice with `keys` from an `auto` issuer goes to review "as a whole"; the spec does not say
  whether its block targets should still apply at once.
- A-4. F4 pending targets: no bound or expiry in the spec; the code caps at 100,000 and drops the
  rest, which skips legitimate erasures once the cap is reached.
- A-5. F2: whether a follower may keep no cursor on disk (full replay on each start), given its effect
  on the review queue (L-5) and on the relay's rate limits at start (M-1).

## Not checked

- No fuzzing of the follower (its parsing is `sbtp-core` and `sbtp-l2`, fuzzed separately), no load
  test of the floods in H-1, M-2 and M-4 (cost estimates are from the code and the relay defaults).
- The Docker images were not built; the Dockerfile stages were read only.
- Behaviour on filesystems other than APFS for rename and mtime (L-7) was not measured.
- `ureq` 3.5.1 and `tungstenite` 0.29.0 internals beyond their size limits were not reviewed (both
  already locked and cleared by `cargo deny`).

## Re-review 2026-12-04

Scope: the fixes only, `git diff 72442da..db7e06b` (`db7e06b`). Checks: `cargo fmt --all --check` ok,
`cargo clippy -p sbtp-follower --all-targets -- -D warnings` ok, `cargo test -p sbtp-follower` ok
(10 tests), `Cargo.lock` unchanged.

### Verdict

- **Mergeable.** H-1, M-1, M-2 and M-3 are closed; M-4 is fixed as far as asked, with a residual
  medium that is not blocking (below). No new finding at medium or above.
- **Combined mode next to the public relay: yes**, with the follower's address (`127.0.0.1`) in
  `SBTP_LISTED_ADDRESSES` as the README now says, and the residual M-4 accepted for now (watch the
  size of `deny.txt`; batching goes to the roadmap).

### Findings

- **H-1 closed.** Streams now only `parse` and filter (`stream.rs`); every block is validated in
  `Follower::handle` with `validate_submitted(bytes, d)`, `d` being the own relay's
  `min_pow_difficulty` from `/info`, read once per run; a failed or incomplete `/info` returns `Err`,
  so the decision is retried in order and never runs at `d = 0`. Erase targets are fetched with
  `validate_requested(.., d, id)`. Peer relays are gone (`peer_relay` refused at start), so erase
  requests and targets come only from the own relay, whose `PUT` already enforced `d`.
  `blocks_below_the_own_difficulty_are_ignored` discriminates: the weak notice comes first on a
  `d = 0` source feed and would have been denied by the old code.
- **M-1 closed.** `stream::block` returns `None` only for `404`, `451` or an invalid `200`; `429`,
  other statuses and transport errors are `Err`, which the decision loop retries every 5 s, in order.
  `transient_target_fetch_failure_is_retried` discriminates: the first fetch of the target gets `503`
  through a proxy, and the old code would have left the target pending for good.
- **M-2 closed.** No peers; `Retry-After` capped at 30 s; only the own relay is fetched.
- **M-3 closed.** `connect_with_config` with `max_message_size` and `max_frame_size` at
  `MAX_BLOCK_LEN + 8`.
- **M-4 partly fixed, residual medium (not blocking).** An erase request that adds nothing no longer
  reads or writes the file, and `edit` still returns early when nothing changes. Each effective
  erasure still rewrites the whole file and makes the relay reload it, so an author erasing its own
  blocks in bulk (cheap at difficulty 16) grows the cost per write over hours. Recommend batching
  (at most one write per second) and ambiguity A-2 in the roadmap.
- **No regression** on the properties confirmed above: notice trust (feed stream, issuer key, parent 0
  equal to the feed root), same-author check on erase targets (R1 at `d`, PubKey equal), `undeny`
  scope, atomic write and grammar checks, no injection into `deny.txt` or `review.txt`, no payload or
  key in logs (errors carry URLs with block ids only).
- **Lower items (one line):** a trusted issuer's notices mined below the own `d` on a weaker source
  relay are silently ignored (documented in the README; ambiguity A-1 stands); `d` is cached per run
  (restart after changing it, documented); signature checks moved from the stream threads to the
  decision loop (CPU on one thread, bandwidth-bound, info); L-1 now documented, L-3 closed (`https://`
  refused), L-2, L-4 to L-8 unchanged, roadmap.
