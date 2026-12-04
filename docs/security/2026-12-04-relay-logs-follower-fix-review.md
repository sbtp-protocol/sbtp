# Security review: relay logs and submission journal, follower erase fix, follower image

Date: 2026-12-04. Reviewer: security-auditor. Scope, judged against `SPEC.md` §5 to §7,
`PRINCIPLES.md`, `TAKEDOWN.md` §4 and the code, not against the authors' explanations:

1. `feat/relay-logs` (`3803c31` on `bfd8e68`): `crates/sbtp-relay`, `deploy/README.md`.
2. `fix/follower-flake` (`c915577`, `e7b6ac9`): `crates/sbtp-follower`.
3. `feat/image-follower` (`6e52d25`): `.github/workflows/relay-image.yml`, `deploy/README.md`.

Checks run: `cargo clippy -p sbtp-relay --all-targets -D warnings` and `cargo test -p sbtp-relay`
(green) on branch 1; the same for `sbtp-follower` on branch 2 (green, 11 tests including the new
`erase_request_for_a_denied_target`). Branch 3 was read, not run (it needs GitHub Actions).

## Verdicts

| Branch | Verdict |
|---|---|
| `feat/relay-logs` | **Mergeable.** No blocking or high finding. One medium (R-M-1) to fix before or soon after the journal is switched on publicly. |
| Public relay with `SBTP_SUBMISSION_LOG_DAYS=365` | **May be deployed**, on two conditions: the relay port is verified reachable only by the proxy (`-p 127.0.0.1:8080:8080` or a private Docker network, no other container on the same bridge network), and the privacy notice states the journal and its retention. R-M-1 is strongly recommended before the first legal request is answered from the journal. |
| `fix/follower-flake` | **Not mergeable as is**: one medium regression (F-M-1, an attacker-amplifiable stall of the decision loop), small to fix; re-review limited to that change. The fix is otherwise correct against F4 and F7. |
| `feat/image-follower` | **Mergeable.** No finding above info. Note I-6: do not cut a `relay-v*` tag that publishes the follower image before the follower fix is merged. |

---

## Branch 1: relay logs and submission journal

### What holds

- **No personal data in operational logs.** Every log site (`grep tracing::` in `src/`) was checked:
  fields are fixed event names, block ids, positions, counts, the listen address, `relay_id`, and
  error texts from redb, `std::io` and the deny-list parser (`line N: expected ...`, which does not
  echo the line). No client address, prefix, key or payload. The client address is stored in a
  request extension (`http.rs`, `limited`) and read only by `put_block` for the journal.
- **Panic hook** (`log.rs`): location and message, `Debug`-formatted (newlines escaped), throttled.
  A message comes from the relay's or a library's own panic text; no path in the relay formats a
  header or a body into a panic. Acceptable.
- **Log injection.** No client-controlled string reaches a log line or the journal: error names are
  `&'static str` (now enforced by the signature of `error`), the journal line is formatted from an
  `IpAddr`, a `BlockId` and the clock.
- **Throttle state** is keyed by `&'static str` literals of the macro: bounded by the event
  vocabulary, not by clients.
- **Journal path and deletion.** Fixed directory `data_dir/submissions`, `0700` enforced at every
  start, files created `0600`. Deletion only of names shaped `YYYY-MM-DD.log` in that directory;
  `remove_file` on a symbolic link removes the link only. No route, no `/info` field.
- **PUT ordering.** `record` runs under the store write lock, after the deny check, the duplicate
  check and the quota check, and before `txn.commit()`; on failure the transaction is dropped
  (aborted) before any in-memory state (`max`, `served`, sidecar, live broadcast) changes. A
  concurrent duplicate is serialised by the write lock and gets `200` without a line. A crash after
  the sync and before the commit leaves a line without a block, as documented; never the reverse.
- **Lock order.** `bytes()` takes the journal mutex without the store lock; `record` takes it under
  the store lock; the rotation task takes only the journal mutex. No cycle.
- **API behaviour.** Status codes and bodies are unchanged except the documented `503` on journal
  failure. `to_canonical()` in `client_ip` does not change `ClientKey`, which already folded
  IPv4-mapped addresses (`limits.rs:18-27`); it only makes the journal print `203.0.113.7` rather
  than `::ffff:203.0.113.7`.
- **Quota.** The journal's allocated bytes are subtracted from the store's quota; growth stops at
  the quota with the store. Concurrent PUTs read `bytes()` before the store lock, so the quota can
  be overshot by at most one 4 KiB allocation per concurrent PUT: negligible.

### R-M-1 (medium): a forged client-address header frames a third party in the journal

`http.rs:140-157` (`client_ip`), `journal.rs:103-109` (`record`).

With `SBTP_CLIENT_IP_HEADER` set, the journal records the header's last entry and nothing else. The
container deployment listens on `0.0.0.0:8080` by design, and the startup warning
`client_address_unreliable` is documented as *expected* there, so it carries no signal. If the port
is reachable by anything other than the proxy (the port published as `-p 8080:8080` by mistake, a
host firewall change, or simply another container on the same Docker bridge network, which reaches
the relay container's IP directly), a client sends `x-real-ip: <victim address>` with a `PUT` of
unlawful content. The journal then states that the victim submitted it, and the operator has no
way to tell this line from a genuine one when answering an authority. Before this branch the same
forgery only escaped rate limits; with the journal it produces a false legal record about an
innocent person.

Fix (a few lines, no spec change): record the TCP peer as a fourth column next to the address used
(`time ⇥ id ⇥ client ⇥ peer`). Behind the proxy the peer is always the proxy's address; any other
peer marks the line as forged or as a misconfiguration, and the operator can check it before
handing data over. Optionally log `client_address_unreliable` (once, throttled) when a request with
the header arrives from a peer other than the first peer seen, which turns the silent condition
into an alert. Until then, the deployment condition in the verdict applies.

### R-L-1 (low): a partial journal line corrupts the next one

`journal.rs:108`. If `write_all` fails midway (disk full outside the quota, I/O error), the bytes
already appended stay; the `PUT` gets `503`, and the next successful line is appended directly after
the fragment, e.g. `2026-12-04T10:00:00Z\t5965b2026-12-04T10:00:01Z\t<id>\t<ip>`. A tab-splitting
parser then reads the wrong time and a wrong id for that line (the `grep -F <id>` of the README still
finds the right address). Fix: remember the file length before the write and `set_len` back to it on
error, or start a line with `\n` after a failed write.

### R-L-2 (low): a forward clock jump deletes the whole journal

`journal.rs:115-128`. Retention is computed from `SystemTime::now()` alone. A clock that jumps
forward by more than `SBTP_SUBMISSION_LOG_DAYS` (bad NTP source, wrong RTC at boot, a VM restored
with a wrong time) makes the next rotation, at start or within 60 s, delete every file, irreversibly.
The operator then fails its retention obligation with no trace but a `journal_pruned deleted=N`
line. Fix: never delete during a rotation whose day is more than one or two days after the newest
existing file (log `journal_failed` instead and let the operator decide), or cap deletions per
rotation.

### R-L-3 (low): blocking I/O on an async worker in the rotation task

`lib.rs:252-260`. `j.rotate()` takes the journal mutex and, at a day change, lists and deletes files,
directly on a tokio worker. The mutex can be held by a PUT during `sync_data` (milliseconds, more on
a slow disk). Effect: one worker blocked briefly once a minute; no correctness issue. Fix: wrap it in
`spawn_blocking`.

### R-I-1 (info): two fsyncs per new block under the store write lock

`journal.rs:109` and the redb commit. New-block throughput is now bounded by two serialised
`fsync`s. Per-client rate and byte limits apply before this, so it is a capacity limit, not an
attacker lever beyond what the existing limits allow. Acceptable for the MVP.

### R-I-2 (info): what the journal can and cannot identify

- No source port. Behind carrier-grade NAT an address and a time often do not identify a subscriber;
  some host-retention rules ask for the port. If wanted, the proxy can pass `$remote_port` in a
  second header and the relay record it (operator decision, not a security defect).
- Blocks submitted through a listed gateway (`SBTP_LISTED_ADDRESSES`) are recorded with the gateway's
  address. Worth one sentence in `deploy/README.md`.
- Retention: a file is deleted when its date is more than N days old, so a line lives between N and
  N+1 days (plus up to 60 s). If the operator's rule is a *maximum* of one year, use 364.
- Legal basis, privacy notice and the hand-over procedure are the operator's decision; the README
  states this correctly.

### R-I-3 (info): panic hook

The hook replaces the default stderr output with a throttled line: a second panic within 60 s is
dropped silently (the throttle has no `suppressed` count visible until the next panic). Acceptable;
an operator alerting on `panic` sees the first one.

---

## Branch 2: follower fix (erase request read while its target is denied)

### What holds

- **F4.** The lifted target is denied only through `erase()`, which re-fetches it, validates it at the
  own relay's `d` and compares its `PubKey` with the request's key: another author's block is never
  denied by this path.
- **F7.** The removal predicate is unchanged; the new code only adds `# follower erase` lines, which
  no `undeny` removes.
- **Idempotence and retries.** A transient fetch error returns `Err` before the entry is removed
  (or re-inserts it), and the decision loop retries `handle` from the start, which is a no-op for
  the already-removed notice lines. A restart rebuilds pending entries from the replay.
- Earlier review properties (M-1 transient failures, the `d` check, F3 trust) are unchanged.

### F-M-1 (medium, blocks merge): an attacker turns one `undeny` into hours of stalled decisions

`lib.rs:258-272`. For every pending entry whose target the `undeny` lists, the loop fetches up to
10 times with a 1 s sleep, per entry, on the single decision loop. Entries are per
`(target, key, request)`, so one target can carry thousands of them, and a target the own relay does
not hold (`404`) or still denies through a `key` line (not detected by the `block <hex>` text check)
burns the full 10 s every time.

Scenario: an issuer's deny notice names block `T` held on another relay, not on this one (the normal
multi-relay case of `TAKEDOWN.md` §5). The notice is public. The attacker publishes k erase requests
on this relay, each naming `T` (each costs one PUT at the relay's difficulty), so k pending entries
exist for `T`. When the issuer later lifts `T`, the follower spends about k × (10 s + 11 GETs) on
them, then re-inserts them all, ready for the next `undeny` of `T`. With k = 10,000 the decision loop
stalls for more than a day; meanwhile no deny notice (illegal content) and no erase request is
applied on this relay. Before this branch the same k requests cost k GETs once, at read time.

Fix: wait once per notice, not per entry: after the edit, sleep the reload delay once (the existing
`CHECK_AFTER`, 3 s), then fetch each **distinct** lifted target once (a fetch per target, not per
entry), and resolve all entries of that target from that one answer (`erase()` per entry with the
bytes already in hand, or a variant taking them). A target still not served stays pending with no
further wait. This bounds the cost by the number of distinct targets in the notice and removes the
sleep loop; add a test with many entries for one absent target that checks the notice applies in a
few seconds.

### F-M-2 (medium, pre-existing, narrowed by this branch): erasures still lost on other un-deny paths

`lib.rs:211-225` (pending resolved only on arrival), `lib.rs:258-272` (re-fetch only on an `auto`
`undeny`).

Answer to "can a block its author asked to erase be served, and for how long":

| Ordering | Result |
|---|---|
| Erase request read while the target is served | Denied at once (unchanged). |
| Deny notice, erase request, `auto` undeny (this branch) | Served for about 2 to 5 s between the relay reloading the undeny and reloading the erase line, then denied for good. Low, see F-L-1. |
| Deny by an operator line, a `key` line, or a `review` notice the operator applied by hand; erase request; the operator later removes that line | **Served indefinitely**, until the next follower restart replays the erase request while the target is served. Nothing re-fetches the pending entry. |
| `auto` undeny written, erase request read within the ~2 s before the relay reloads | Same: pending until the next restart. Rare live; possible during the replay of a first start. |
| Restart or replay after the erase line was written | Safe: the erase line is never removed (F7) and the replay re-adds nothing that removes it. |

Fix (same change as F-M-1 can carry it): re-check pending entries on a timer from the decision loop
(for example every 60 s, `recv_timeout` on the channel, one fetch per distinct target, bounded per
tick). That covers every un-deny path and the reload race, and makes the per-notice re-fetch of this
branch an optimisation rather than the only path. Not blocking for this branch (it improves on `v1`),
but it is the real fix and belongs in the roadmap if not done now.

### F-L-1 (low): a few seconds of exposure on the `auto` undeny path

The notice line is removed before the erase line can be written (the follower cannot check the
target's key while the relay answers `451`). The block is served for one reload cycle or two. A
reader that fetches it in that window keeps it. Acceptable given F4 requires the bytes; documenting
it is enough.

---

## Branch 3: follower image in the release workflow

- **No new untrusted interpolation into `run:`.** The only new expressions are `matrix.target` and
  `matrix.name`, static values from the `include` list, used in `with:` inputs, a label and the job
  `env`; the shell reads `$IMAGE` through the environment (`${IMAGE##*/}`). The smoke-test
  configuration is a fixed `printf` of literal strings.
- **Permissions unchanged and job-scoped**: top-level `contents: read`; `packages`, `id-token`,
  `attestations` on the `image` job only. Triggers unchanged (tag `relay-v*` or dispatch from `v1`
  or `main`, no `pull_request`). Actions still pinned by SHA.
- **Attestation subject** is `env.IMAGE` (`ghcr.io/sbtp-protocol/<matrix.name>`) with the digest of
  the same job's push step: it matches the pushed image for each matrix entry.
- **Smoke-test configuration is harmless**: no issuer, `own_relay` on loopback, mounted read-only in
  the runner's temporary directory; the plain relay image ignores the mount.

### I-4 (info): `SBTP_LISTED_ADDRESSES=127.0.0.1` in the smoke test

Harmless in CI (the `curl` from the host arrives from the Docker gateway, not `127.0.0.1`). If the
README recommends the same setting for the combined image in production, it gives 16 times the
limits to anything that reaches the relay from inside the container's own loopback, which is only
the follower: fine.

### I-5 (info): both images share one 5,000,000-byte budget

A functional limit, not a security one; the follower image fails the job (not the relay's, thanks to
`fail-fast: false`) if it grows past it.

### I-6 (info): release ordering

A `relay-v*` tag cut from `v1` after this branch and before `fix/follower-flake` publishes a
follower image with the erasure bug and, once fixed as written, the F-M-1 stall. Merge the follower
fix (with F-M-1 addressed) before the next tag. After `feat/relay-logs` is merged, the combined
image also carries the submission journal (same `SBTP_SUBMISSION_LOG_DAYS`, off by default).

---

## Not checked

- The relay's behaviour behind a real nginx or Caddy instance (header overwrite, multiple header
  lines); reviewed from the code and the documented nginx configuration only.
- The workflow was not run; the `relay-follower` target's image size and smoke test were not
  observed.
- The journal's behaviour on a full disk, on an I/O error and across a real day change was reviewed
  from the code, not reproduced (the branch's tests exercise the rotation with injected times).
- Legal adequacy of the retention period and of the recorded fields (operator's jurisdiction).
- `cargo deny` was not run: neither branch adds or updates a dependency (`Cargo.lock` unchanged in
  branches 1 and 2).
