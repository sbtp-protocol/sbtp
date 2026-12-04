# Deploying the relay

Operator notes for `sbtp-relay`. The relay serves plain HTTP; a public relay sits behind a reverse
proxy that terminates TLS and bounds slow or idle clients.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `SBTP_LISTEN` | `127.0.0.1:8080` | Listen address. Keep it on loopback (or a private network only the proxy reaches). |
| `SBTP_DATA_DIR` | `data` | The store (`relay.redb`, `relay.position`) and the deny list (`deny.txt`). |
| `SBTP_CLIENT_IP_HEADER` | unset | Header holding the client address, written by the proxy. The relay uses its last entry. |
| `SBTP_MIN_POW_DIFFICULTY` | `16` | Minimum proof of work on `PUT`. |
| `SBTP_MAX_STORE_BYTES` | 8 GiB | Disk quota: over it, new blocks get `507`. |
| `SBTP_LISTED_ADDRESSES` | empty | Comma-separated client addresses given 16 times the per-client limits (a gateway). |
| `SBTP_SUBMISSION_LOG_DAYS` | `0` (off) | Days each file of the submission journal is kept (see "Submission journal"). |

## Behind a reverse proxy

Every per-client limit (request rate, requests in flight, `PUT` bytes, subscriptions) is keyed on
the client address. Behind a proxy, the TCP peer is the proxy, so:

- **Set `SBTP_CLIENT_IP_HEADER`**, or every user shares one client address: one browser tab holding
  8 requests or 4 subscriptions locks everybody out with `429`.
- **The proxy must overwrite that header** (or append the real peer as the last entry). A header the
  client sent through unchanged lets it claim any address.
- **Only the proxy may reach the relay** when the header is set: a client that connects directly can
  write the header itself.

The relay logs a warning at startup when the header is set on a non-loopback listener, or unset on a
loopback one. The value may be a bare address, `ip:port` or `[v6]:port`; a request whose header is
missing or unparseable is counted under the proxy's address.

The proxy should also buffer request bodies (so that slow uploads never hold a relay request slot),
time out slow request heads and bodies, cap connections per client, and pass WebSocket upgrades for
`/sbtp/v1/subscribe` with a read timeout above the relay's ping interval (20 s).

nginx example (adapt names and certificates; any proxy with the same properties works):

```nginx
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}
limit_conn_zone $binary_remote_addr zone=sbtp_conn:10m;

server {
    listen 443 ssl;
    # ssl_certificate ...; ssl_certificate_key ...;
    client_header_timeout 10s;
    client_body_timeout   10s;
    client_max_body_size  65909;
    limit_conn sbtp_conn 32;

    location /sbtp/v1/ {
        proxy_pass http://127.0.0.1:8080;
        proxy_request_buffering on;
        proxy_set_header X-Real-IP $remote_addr;   # overwritten, never passed through
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_read_timeout 75s;
    }
}
```

with `SBTP_CLIENT_IP_HEADER=x-real-ip`. (`proxy_http_version 1.1;` is needed before nginx
1.29.7.)

## Deny list

`$SBTP_DATA_DIR/deny.txt`, one rule per line: `block <block_id hex>` or `key <public key hex>`; `#`
starts a comment. It is reloaded within 2 seconds of a change. A file that does not parse keeps the
previous list while running, and **stops the relay from starting**: starting without it would serve
every denied block again. A missing file is an empty list.

## Logs

One line per event on standard error, with a stable `event=<name>` field to alert on. Logs never
hold a client address (or a prefix of one), a public key or block bytes; block ids, which are
public, appear where useful. Events marked *throttled* can be triggered by any client: each name
gives at most one line per 60 seconds, and `suppressed=<n>` counts the lines dropped since the
previous one (so `block_stored suppressed=900` means about 900 new blocks in that minute).

The event names and their fields are an operator interface: adding one is free, but renaming or
removing one is announced under "Changed log events" in the release notes of the `relay-v*` tag.
`relay-v1.0.0-alpha.2` replaced the plain messages of alpha.1: `relay started` → `relay_started`,
`relay stopping` → `relay_stopping`, `listening` → `event=listening`, `block stored` → `block_stored`,
`block rejected` → `block_rejected`, `store error` → `store_error`, `disk quota reached, block
refused` → `storage_full`, `deny list reloaded` → `deny_list_reloaded`, `deny list rejected, previous
list kept` → `deny_list_rejected`. Alert rules that matched the old text must match the new names.

| `event` | Level | Throttled | Meaning |
|---|---|---|---|
| `listening`, `relay_started`, `relay_stopping` | info | no | Start-up (`relay_id`, `min_pow`, `journal_days`) and shutdown. |
| `client_address_unreliable` | warn | no | `SBTP_CLIENT_IP_HEADER` with a public listener, or a loopback listener without it. |
| `deny_list_reloaded` / `deny_list_rejected` | info / warn | no | `deny.txt` changed; a rejected file keeps the previous list (`error` gives the line). |
| `block_stored` | info | yes | A new block (`block`, `position`). |
| `block_rejected` | debug | no | A block failed §4 (`error`); not printed at the default level. |
| `rate_limited` | info | yes | A `429`: request rate, requests in flight, `PUT` bytes, subscriptions. |
| `denied` | info | yes | A `451` on `GET` or `PUT` (`error` is `Denied` or `DeniedKey`). |
| `unavailable` | warn | yes | A `503`: the global request or subscription cap, a store or journal failure. |
| `storage_full` | warn | yes | A `507`: the disk quota is reached (see "Disk quota"). |
| `subscriber_too_slow` | info | yes | A live `/subscribe` consumer closed with `4000`. |
| `store_error` | error | yes | The store failed a read or a write (`error`); the client got `503` or `1011`. |
| `journal_failed` | error | yes | The submission journal could not be written; the `PUT` got `503`. |
| `journal_pruned` | info | no | Journal files past retention deleted (`deleted`, `failed`), at start or at a day change. |
| `panic` | error | yes | A bug (`location`, `message`); the request fails, the relay keeps running. |

Repeated `unavailable`, `storage_full`, `store_error`, `journal_failed` or any `panic` need the
operator; `rate_limited` and `denied` are normal on a public relay.

## Submission journal

With `SBTP_SUBMISSION_LOG_DAYS` above 0, the relay records, for every block it stores for the first
time, one tab-separated line:

```text
2026-12-04T10:15:30Z	5965bbc7...4f046d47	203.0.113.7	172.18.0.2
```

the UTC time (RFC 3339), the block id (hex), the client address the relay uses for its limits
(the last entry of `SBTP_CLIENT_IP_HEADER` when set, else the TCP peer), in full, and the TCP peer
(without the header both columns hold the peer). A duplicate or
refused block is not recorded. **Why:** a host may be asked by a court or an authority who
submitted a given block and when; the logs above never hold that, and behind a proxy only the
relay sees which block came with which address.

- **Reading the peer column:** behind your proxy the peer is always the proxy's address. A line
  whose peer is not your proxy came from a client that reached the relay directly and could write
  any header: its client address is not trustworthy, never hand it over as the submitter's. Fix the
  exposure (the relay port must be reachable only by the proxy).
- **Files:** `$SBTP_DATA_DIR/submissions/YYYY-MM-DD.log`, one per UTC day, appended, directory
  `0700` and files `0600`. No route serves them and `/info` does not mention them.
- **Retention:** the relay deletes a day's file once it is more than `SBTP_SUBMISSION_LOG_DAYS` days
  old (every line is kept at least that long), at start and at each day change. It only touches
  names shaped `YYYY-MM-DD.log`. With the setting at `0` the journal is off and existing files are
  left alone. **The public relay run by this project uses 365.**
- **Quota:** the journal's disk space counts in `SBTP_MAX_STORE_BYTES` with the store's, so it
  never fills the disk by itself: at the quota, new blocks get `507` and nothing is recorded.
- **Failure:** each line is synced to disk before its block is committed. If it cannot be written,
  the `PUT` gets `503` and nothing is stored: an operator who keeps a record never stores a block
  it did not record. `503` is transient, the client retries. A line whose block then failed to
  commit can exist; a stored block without its line cannot.
- **Personal data.** An IP address with a time is personal data. Keeping it, for how long, and
  handing it over are the operator's legal obligations under its own jurisdiction (for example
  data-retention rules for hosts, and data-protection law): set the retention accordingly, say so
  in your privacy notice, restrict access to the data volume, and include `submissions/` in the
  same protection as backups.
- **Handing over a day:** copy the file and give only what the request covers, over a secure
  channel, to a requester with a legal basis:

  ```sh
  docker cp sbtp-relay:/data/submissions/2026-12-04.log .          # or the volume's host path
  grep -F '<block id hex>' 2026-12-04.log > answer.tsv              # one block's lines only
  ```

## Backup and restore

The spec requires a restored store to draw a new `relay_id`, so that clients drop positions that
the restored store may give again to other blocks. The relay draws one by itself when:

- the store file is a copy (a new file, so a new inode);
- `relay.position`, written next to the store after each new block, shows a greater position than
  the store holds: the store file was restored in place (`cp` or `rsync --inplace` over it).

It cannot tell when the whole data directory or volume is rolled back (a filesystem, LVM or cloud
disk snapshot, or a restore of the directory with `relay.position` in it). **After any restore,
create an empty `restored` file in the data directory before starting the relay:**

```sh
touch "$SBTP_DATA_DIR/restored"
```

The relay then draws a new `relay_id` and deletes the file. Doing so when it was not needed only
makes clients resync from position 0.

## Container

`deploy/Dockerfile` builds a static binary into a distroless image with no shell, running as
`65532:65532`. CI (`.github/workflows/relay-image.yml`, manual or on a `relay-v*` tag) publishes
it as `ghcr.io/sbtp-protocol/sbtp-relay`, and the combined relay and follower (target
`relay-follower`, "Notice follower" below) as `ghcr.io/sbtp-protocol/sbtp-relay-follower`, for
`linux/amd64`, tagged `sha-<commit>` and, for a tag,
`<version>`. The job summary prints the pushed digest. **Deploy by digest, never by tag**, and
check the SLSA build provenance before the first use of a digest:

```sh
gh attestation verify oci://ghcr.io/sbtp-protocol/sbtp-relay@sha256:<digest> \
  --repo sbtp-protocol/sbtp \
  --signer-workflow sbtp-protocol/sbtp/.github/workflows/relay-image.yml \
  --source-ref refs/tags/relay-v<version> \
  --source-digest <commit you reviewed> \
  --deny-self-hosted-runners
```

It succeeds only if the digest carries a provenance attestation signed by the `relay-image.yml`
workflow of this repository, running on that tag and that commit, on a GitHub-hosted runner. It
does not prove the commit is free of bugs or that the tag points at reviewed history: review the
commit yourself, and prefer tags (protected by a repository ruleset) over `--source-ref
refs/heads/v1` or `refs/heads/main`, which is what a manually dispatched build carries. A bare
`-R sbtp-protocol/sbtp` check is not enough: it accepts an attestation from any workflow run in
the repository, including one on an attacker's branch.

Settings inside the container (the table above otherwise applies):

| Variable | Container default |
|---|---|
| `SBTP_LISTEN` | `0.0.0.0:8080` (the container's own network; `EXPOSE 8080`) |
| `SBTP_DATA_DIR` | `/data` (a volume) |
| `SBTP_CLIENT_IP_HEADER`, `SBTP_MIN_POW_DIFFICULTY`, `SBTP_MAX_STORE_BYTES`, `SBTP_LISTED_ADDRESSES`, `SBTP_SUBMISSION_LOG_DAYS` | as above |

Unknown variables are ignored: the v0.2 names (`SBTP_RELAY_*`) do nothing. Behind a proxy, set
`SBTP_CLIENT_IP_HEADER`; the relay then logs its startup warning (header on a non-loopback
listener), which is expected while only the proxy can reach port 8080. Never publish that port on
a public interface.

Run it with a read-only root filesystem: `/data` is the only path the relay writes, and logs go to
standard error. A memory limit of 256 MB is recommended; the relay needs far less, the limit only
keeps a fault from taking the host down.

```sh
docker run -d --name sbtp-relay --read-only --cap-drop ALL --security-opt no-new-privileges \
  --memory 256m -v sbtp-data:/data -p 127.0.0.1:8080:8080 -e SBTP_CLIENT_IP_HEADER=x-real-ip \
  ghcr.io/sbtp-protocol/sbtp-relay@sha256:<digest>
```

Bind the port to loopback only, as above. Publishing it on a public interface (`-p 8080:8080`)
bypasses the proxy (and host firewalls such as ufw), so any client could forge the client-address
header and escape every per-client limit. The alternative is a user-defined Docker network shared
with the proxy container and no `-p` at all.

A named volume starts owned by `65532:65532`. A bind-mounted host directory must be writable by
that uid.

There is no healthcheck in the image (no shell, no HTTP client): the process exits on a fatal
error, and a probe from outside can call `GET /sbtp/v1/info`.

### Disk quota: no eviction

The relay never evicts a block. Once the store reaches the quota, new blocks get `507` and
everything already stored is still served. The operator then either grows the volume (and raises
the quota) or adds the keys that fill it to the deny list.

The quota is compared with the **disk space allocated to `relay.redb`** (`st_blocks`), plus that
of the submission journal when it is on, checked before each new block. redb 4.6.0 grows that file sparsely (`ftruncate`, in steps of up to 4 GiB),
so its apparent length can be far above the data it holds; only written pages use disk. Real data
stops at about the quota plus one block, so:

> volume usable space >= quota + headroom (1 GiB or more, for the deny list, `relay.position` and
> file system overhead)

Example, a 7 GB volume (about 6.5 GiB usable on ext4): `SBTP_MAX_STORE_BYTES=5368709120` (5 GiB).

A copy that does not preserve holes (`docker cp`, a plain `cp`, `tar` without `-S`) writes out the
full apparent length, which can be several GiB larger: back up with `cp -a --sparse=always`, `tar
-S`, or a volume snapshot, to a place with room for the apparent length if in doubt.

### Backup in a container

Either stop the container, copy the volume's contents, and start it again:

```sh
docker stop sbtp-relay
docker cp sbtp-relay:/data ./sbtp-data-backup   # works on a stopped container, needs no shell
docker start sbtp-relay
```

or take a snapshot of the volume (file system, LVM or cloud disk). Restoring either kind is a
rollback the relay cannot detect by itself: **before starting the relay on restored data, create
`restored` in the volume** (see "Backup and restore" above), for example with
`touch <volume path>/restored` on the host.

To restore a copy into a container (the image has no shell), put the files in the volume owned by
the relay user, then add the marker. `docker cp` writes root-owned files, which the relay (uid
65532) cannot open: it then refuses to start, which is fail-safe, not a bug. For example, with
any small image that has a shell and `cp`, on a stopped relay:

```sh
docker run --rm --user 0 -v sbtp-data:/data -v "$PWD/sbtp-data-backup:/b:ro" <image with sh> \
  sh -c 'cp -a /b/. /data/ && chown -R 65532:65532 /data && touch /data/restored'
```

or, on the volume's host path, `chown -R 65532:65532 <path>` and `touch <path>/restored`.

## Notice follower

`sbtp-follower` (`crates/sbtp-follower`, rules in `TAKEDOWN.md` §4) writes a relay's `deny.txt`
from signed decisions: erase requests (an author withdrawing its own blocks, applied
automatically) and notices from issuers you trust. The relay code does not change and never reads
these blocks. The follower never deletes a block from the store.

Configuration, one setting per line (`#` starts a comment):

```text
deny_file  /data/deny.txt        # the relay's deny list
state_dir  /data/follower        # holds review.txt
own_relay  http://127.0.0.1:8080
# issuer <public key hex> <feed root block_id hex> auto|review <the one relay its feed is read from>
issuer 3b6a27bc...e3d6 9f2c41a0...e41a review http://127.0.0.1:8080
```

- **Issuers.** One line per key you trust (each moderator or service key is its own issuer), with
  the block its notices hang under and exactly one relay its feed is read from. `auto` applies its
  notices at once; `review` queues them. A notice that names keys always goes to review, **as a
  whole**: when it also names blocks, those wait for your review too, even from an `auto` issuer.
- **What it writes.** Lines such as `block <id> # follower notice <notice id> <issuer key>` or
  `block <id> # follower erase <request id>`. An `undeny` removes only the lines of that issuer for
  those targets; your own lines and erasure lines are never removed. It re-reads the file before
  each change and replaces it whole (temporary file, then rename). **Edit `deny.txt` the same way**
  (write a copy, then `mv` it over), or a change of yours made during its write can be lost.
- **Removing a follower line by hand does not last.** The follower replays every decision on each
  start (and when a relay's `relay_id` changes), so the line comes back. To lift it, have the
  issuer publish an `undeny`, or remove that issuer from the configuration. An erasure line is
  final by design.
- **A broken deny file** (a line the relay rejects) is never rewritten: the follower logs an error
  and retries every 5 s until you fix it.
- **Review queue:** `<state_dir>/review.txt`. Each entry is a `# notice <id> category <c> ref "<r>"
  deny|undeny` header followed by the exact lines to add (for `deny`), or the lines to remove,
  commented out (for `undeny`). To accept an entry, copy its lines into `deny.txt` (copy, then
  rename) or remove them. Keep the trailing `# follower notice ...` comment: a later `undeny` from
  the same issuer then lifts them.
- **Proof of work.** Every block, whichever relay it comes from, and every erase target is checked
  at your relay's `min_pow_difficulty` (read from its `/info` when the follower starts); a block
  below it is ignored. After changing that setting, restart the follower.
- **Erase requests and targets come from your own relay only.** Peer relays are not supported
  yet: a `peer_relay` line is refused at start. A target your relay does not hold waits until it
  arrives there. A failed fetch (`429`, `503`, a timeout) is retried every 5 s, in order; only
  `404` or `451` means "not held".
- **A target that was denied when its erase request was read** (`451`) is fetched again: right
  after an issuer's `undeny` lifts it (the block is then served for a few seconds before the
  erasure line takes effect), and every 60 s for every other case, such as a line you removed by
  hand. Each pass fetches at most 64 distinct targets.
- **Restart.** It keeps no position on disk: on every start it reads every stream from position 0
  and rebuilds the same file. A large relay takes a while to replay; nothing is lost meanwhile.
- **Limits.** It opens one `/subscribe` per issuer feed plus one on your relay, and replays every
  stream on start, fetching erase targets as it goes. **List the follower's address in
  `SBTP_LISTED_ADDRESSES`** (combined mode: `127.0.0.1`), or the relay's per-client limits (4
  subscriptions, the request rate) slow it down. A remote source relay allows 4 subscriptions per
  address too: read at most 4 issuer feeds from any one of them.
- **Plain `http` relays only for now.** This build reads streams with `/subscribe` over `ws://`;
  WebSocket TLS (`wss://`) is not compiled in, so an `https://` URL is refused in the
  configuration. Reach such relays over a private network.

**One container or two.** `sbtp-follower --with-relay <config>` runs the relay (configured by the
`SBTP_*` variables above) and the follower in one process: one container to run, one volume, and
the follower reaches the relay on loopback (`own_relay http://127.0.0.1:8080`). A follower failure
is logged and retried every 5 s and never stops the relay, but both share one process: a crash
of the process, its memory limit or an upgrade takes both down together. Choose two containers
(`sbtp-follower <config>` next to the plain relay image) when you want the relay isolated from
the follower's network reads of other relays, its own memory limit, or to upgrade one without the
other.

Combined, configuration read-only (the relay settings of "Container" apply; CI publishes this
image as `ghcr.io/sbtp-protocol/sbtp-relay-follower`, verified like the relay image):

```sh
docker build -f deploy/Dockerfile --target relay-follower -t sbtp-relay-follower .
docker run -d --name sbtp --read-only --cap-drop ALL --security-opt no-new-privileges \
  --memory 256m -v sbtp-data:/data -p 127.0.0.1:8080:8080 -e SBTP_CLIENT_IP_HEADER=x-real-ip \
  -v "$PWD/follower.conf:/etc/sbtp/follower.conf:ro" sbtp-relay-follower
```

Separate, on the relay's data volume and network (`own_relay http://sbtp-relay:8080`):

```sh
docker build -f deploy/Dockerfile --target follower -t sbtp-follower .
docker run -d --name sbtp-follower --read-only --cap-drop ALL --security-opt no-new-privileges \
  --memory 128m --network sbtp -v sbtp-data:/data \
  -v "$PWD/follower.conf:/etc/sbtp/follower.conf:ro" sbtp-follower
```

Both run as `65532:65532`, like the relay, so the follower can replace `deny.txt` on the shared
volume. Logs go to standard error and never hold a payload or a key.
