# SBTP v1 signed requests

Status: draft. MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119. A signed request proves that the
holder of an Ed25519 key asked one service for one thing, recently, once. It is not a block: no relay
stores it, and nothing addresses it. How it travels (HTTP body, header) is the application's.

## 1. Format

A request is a layer 0 envelope (`SPEC.md` §1) with these constraints:

- Parents Count MUST be 0. The signer SHOULD set Nonce at random, so two equal requests in the same
  millisecond differ. There is no proof of work.
- Timestamp is the request's time (Unix milliseconds); the payload has no time field.
- The whole envelope is at most 2,048 bytes, unless the verifying service states another bound (never
  above `MAX_BLOCK_LEN`).
- Payload is a JSON object, I-JSON (RFC 7493), serialised as RFC 8785 (JCS), UTF-8, nested at most 32
  deep. Integers beyond ±2^53 travel as strings. It MUST hold `"aud"`, a string of 1 to 256 UTF-8 bytes
  naming **one service and one action** (for example its origin and the action's path). Two services or
  two actions MUST NOT share an `aud`. All other members are the application's.
- `request_id` is computed as `block_id` (`SPEC.md` §2) over the envelope without its signature. The
  derivation context is shared with blocks on purpose (one hash implementation); a request is told apart
  by its signature prefix, never by its id.
- The signature is pure Ed25519 over `M = REQ_PREFIX ‖ request_id` (51 bytes), with `REQ_PREFIX` the 19
  ASCII bytes `SBTP-v1-request-sig`. `SPEC.md` §3 verification (V1 to V6, strict) applies unchanged.
  Neither `REQ_PREFIX` nor `SIG_PREFIX` starts with the other. A key MUST NOT sign any other message that
  starts with `REQ_PREFIX`.

## 2. Verification

A verifier holds its own `aud` constant, a clock, a window `w` (default 60,000 ms) and a set of seen
request ids. Before Q6 it MUST apply a rate limit per source; a service that accepts any key MUST also
set a quota per key or per source. Checks run in this order; the first failure gives the error:

| # | Rejection condition | Error |
|---|---|---|
| Q1 | Longer than the bound | `TooLong` |
| Q2 | F1 to F9 of `SPEC.md` §4 fail, or Parents Count is not 0 | `Malformed` |
| Q3 | `Timestamp > now + w` or `Timestamp + w < now` (saturating arithmetic) | `OutsideWindow` |
| Q4 | Payload is not I-JSON, not an object, nested over 32, or not byte-identical to its RFC 8785 serialisation | `NonCanonical` |
| Q5 | `"aud"` is missing, not a string, or not byte-identical to the verifier's constant (no normalisation) | `WrongAudience` |
| Q6 | V1 or V2 fails | `InvalidPublicKey` |
| Q7 | Any of V3 to V6 fails, over `REQ_PREFIX ‖ request_id` | `InvalidSignature` |
| Q8 | Inserting `request_id` into the seen set finds it already there | `Replay` |
| Q9 | The seen set is full | `Busy` |

- Q1 to Q7 run on receipt. Q8 and Q9 run at insert time, after the service's own authorisation check.
- A parser MUST reject, never repair. The application MUST use the value the verifier parsed, never parse
  the raw bytes again.
- **Q8 is one atomic insert-if-absent**, in one process and in a store shared by several processes; a
  check followed by a separate insert lets two copies through. Across processes the set MUST be shared.
- An id is inserted only after Q7, and only for a request the service accepts after its own
  authorisation check, so forged or refused requests never fill the set. It is kept until at least
  `Timestamp + w`, plus a margin for clock steps.
- The set MUST hold at least the rate limit times `2w` entries, so `Busy` is unreachable under the limit.
  When full, the verifier refuses (`Busy`) rather than forgetting unexpired ids, which would allow replays.
- After a restart that lost the set, the verifier MUST refuse every request with `Timestamp ≤ start + w`
  (error `Busy`: the client retries after `w`), or keep the set across restarts.
- A request is a bearer credential for `w`: a service MUST NOT log raw requests.

## 3. Not a block

A request has the layout of a block but is signed under `REQ_PREFIX`, never `SIG_PREFIX`. As a block it
fails C3, or C1 or P1 first, so every conforming relay rejects it (`400` or `422`) whatever its
`min_pow_difficulty`, and a reader never stores or indexes it. A block's signature is never a valid
request signature, and conversely. Its JSON payload is not a layer 2 grammar payload.

## 4. Privacy

The public key travels in clear: one key links all its requests, across services and to its author's
public blocks. Where unlinkability matters, a client SHOULD use one key per `aud`, derived from it. The
`aud`, the payload and the timestamp are readable by any intermediary, and a clock's offset can help
identify a client.
