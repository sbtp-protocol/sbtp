#!/usr/bin/env node
// Black-box conformance suite for the SBTP v1 relay API (SPEC.md §4 to §7).
//
//   node conformance/run.mjs --relay <base-url> [--write | --read-only] [--denied-id <block_id>]
//
// Node >= 22, no dependency. One line per check; exit code 0 only if no check fails, a SHOULD
// check only warns. By default the suite only reads. `--write` adds the PUT checks: their blocks
// are stored permanently (SPEC §5 retention), so use it on a test relay only. `--read-only`
// expects a read-only relay: one PUT of a vector block, which must get 405. Blocks are the frozen
// vectors of docs/test-vectors/v1 or fresh blocks signed with a test key derived from a public
// seed, mined to the relay's min_pow_difficulty.

import { randomBytes } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import {
  buildBlock, hex, leadingZeroBits, loadVectors, raw, request, seen, subscribe, unhex, upgradeHeaders, within,
} from './lib.mjs';

const { values: opt } = parseArgs({
  options: {
    relay: { type: 'string' }, 'read-only': { type: 'boolean', default: false }, write: { type: 'boolean', default: false },
    'denied-id': { type: 'string' },
    vectors: { type: 'string', default: fileURLToPath(new URL('../docs/test-vectors/v1', import.meta.url)) },
  },
});
if (!opt.relay || (opt.write && opt['read-only'])) {
  console.error('usage: node conformance/run.mjs --relay <base-url> [--write | --read-only] [--denied-id <block_id>]\n'
    + '  --write: blocks are stored permanently (SPEC §5); use a test relay only');
  process.exit(2);
}
const base = opt.relay.replace(/\/+$/, '');
const readOnly = opt['read-only'];
let writing = opt.write;
if (writing) console.log(`WRITING to ${base}: blocks are stored permanently (SPEC §5)\n`);
const V = loadVectors(opt.vectors);
const MAX_U64 = '18446744073709551615';
const OCTETS = { 'content-type': 'application/octet-stream' };

// ---- Runner
class Skip extends Error {}
const skip = (why) => { throw new Skip(why); };
const fail = (what) => { throw new Error(what); };
const eq = (got, want, what) => { if (got !== want) fail(`${what}: got ${JSON.stringify(got)}, want ${JSON.stringify(want)}`); };
const counts = { PASS: 0, FAIL: 0, SKIP: 0, WARN: 0 };
const shoulds = [];

/** A `SHOULD` check reports a failure as WARN, which leaves the exit code alone. */
async function check(section, name, fn, level = 'MUST') {
  if (level === 'SHOULD') shoulds.push(`§${section} ${name}`);
  let verdict = 'PASS', detail = '';
  try {
    detail = (await fn()) ?? '';
  } catch (e) {
    [verdict, detail] = [e instanceof Skip ? 'SKIP' : level === 'SHOULD' ? 'WARN' : 'FAIL', e.message];
  }
  counts[verdict]++;
  console.log(`${verdict}  §${section.padEnd(4)} ${name}${detail ? `  (${detail})` : ''}`);
}

/** spec §5 "Errors": status, name, JSON body, no-store. */
function isError(r, status, name) {
  eq(r.status, status, `${r.path} status`);
  eq(r.headers.get('content-type')?.split(';')[0], 'application/json', 'Content-Type');
  eq(r.headers.get('cache-control'), 'no-store', 'Cache-Control');
  let body;
  try { body = r.json(); } catch { fail('body is not JSON'); }
  eq(body?.error, name, 'error');
  if ('message' in body && (typeof body.message !== 'string' || body.message.length > 200)) fail('bad message');
}

const put = (bytes) => request(base, '/sbtp/v1/block', { method: 'PUT', headers: OCTETS, body: bytes });
const get = (path) => request(base, path);
const query = (qs) => get(`/sbtp/v1/query?${qs}`);
const info = async () => (await get('/sbtp/v1/info')).json();

/** spec §5 `/query` body rules; returns the parsed body. */
function isPage(r, since, limit) {
  eq(r.status, 200, 'status');
  eq(r.headers.get('content-type')?.split(';')[0], 'application/json', 'Content-Type');
  eq(r.headers.get('cache-control'), 'no-store', 'Cache-Control');
  if (r.body.length > 131072) fail('body over 131,072 bytes');
  const p = r.json();
  if (!Array.isArray(p.block_ids) || !Array.isArray(p.positions)) fail('missing arrays');
  eq(p.positions.length, p.block_ids.length, 'positions length');
  if (p.block_ids.length > limit) fail(`${p.block_ids.length} ids over limit ${limit}`);
  if (new Set(p.block_ids).size !== p.block_ids.length) fail('an id listed twice');
  if (p.block_ids.some((id) => !/^[0-9a-f]{64}$/.test(id))) fail('malformed block_id');
  let prev = BigInt(since);
  for (const s of [...p.positions]) {
    if (typeof s !== 'string' || !/^\d+$/.test(s) || BigInt(s) <= prev) fail(`position ${s} not above ${prev}`);
    prev = BigInt(s);
  }
  if (typeof p.since !== 'string' || !/^\d+$/.test(p.since)) fail('since is not a decimal string');
  if (BigInt(p.since) < prev) fail(`since ${p.since} below the last listed position`);
  if (typeof p.more !== 'boolean') fail('more is not a boolean');
  if (p.more && BigInt(p.since) <= BigInt(since)) fail('more is true but since did not progress');
  return p;
}

/** Walks `/query` from `since`; returns the listed ids and positions. */
async function walk(qs, since, limit, maxPages = 50) {
  const ids = [], positions = [], mores = [];
  for (let i = 0; i < maxPages; i++) {
    const p = isPage(await query(`${qs}since=${since}&limit=${limit}`), since, limit);
    ids.push(...p.block_ids); positions.push(...p.positions); mores.push(p.more);
    since = p.since;
    if (!p.more) return { ids, positions, mores, since };
  }
  return { ids, positions, mores, since, truncated: true };
}

// ---- §5 /info
let I;
await check('5', 'GET /info: 200 JSON with relay_id, min_pow_difficulty, max_future_ms, last_position', async () => {
  const r = await get('/sbtp/v1/info');
  eq(r.status, 200, 'status');
  eq(r.headers.get('content-type')?.split(';')[0], 'application/json', 'Content-Type');
  if (r.body.length > 16384) fail('body over 16,384 bytes');
  I = r.json();
  if (!/^[0-9a-f]{32}$/.test(I.relay_id)) fail('relay_id is not 32 lowercase hex');
  if (!Number.isInteger(I.min_pow_difficulty) || I.min_pow_difficulty < 0 || I.min_pow_difficulty > 256) fail('min_pow_difficulty');
  if (!Number.isInteger(I.max_future_ms) || I.max_future_ms < 0) fail('max_future_ms');
  if (I.last_position !== undefined && !/^\d+$/.test(I.last_position)) fail('last_position is not a decimal string');
  if (I.max_query_limit !== undefined && !(I.max_query_limit >= 1 && I.max_query_limit <= 1000)) fail('max_query_limit');
  if (I.block_versions !== undefined && !I.block_versions.includes(1)) fail('block_versions lacks 1');
  return `difficulty ${I.min_pow_difficulty}, last_position ${I.last_position}`;
});
if (!I) process.exit(1);
const d = I.min_pow_difficulty;
const maxLimit = I.max_query_limit ?? 1000;
if (readOnly) await check('5', 'read-only relay: /info min_pow_difficulty is 0', () => eq(d, 0, 'min_pow_difficulty'));

await check('5', 'OPTIONS preflight: 204, Allow-Methods GET, PUT, Allow-Headers content-type', async () => {
  const r = await request(base, '/sbtp/v1/block', {
    method: 'OPTIONS', headers: { origin: 'https://example.invalid', 'access-control-request-method': 'PUT', 'access-control-request-headers': 'content-type' },
  });
  eq(r.status, 204, 'status');
  const list = (h) => (r.headers.get(h) ?? '').toLowerCase().split(',').map((s) => s.trim()).sort().join(',');
  eq(list('access-control-allow-methods'), 'get,put', 'Allow-Methods');
  if (!list('access-control-allow-headers').split(',').includes('content-type')) fail('Allow-Headers lacks content-type');
});

// ---- §5 PUT, §4 validation through the relay
const parent = randomBytes(32); // a parent no other block names: the parent filter isolates the suite's blocks
const mine = (parents = []) => buildBlock({ parents, difficulty: d });
let B0, Bs = [];
if (writing && d > 28) {
  await check('5', 'PUT checks (--write)', () => skip(`min_pow_difficulty ${d} is over 28, too slow to mine here`));
  writing = false;
}
if (readOnly) {
  await check('5', 'PUT on a read-only relay: 405 ReadOnly with Allow: GET', async () => {
    const r = await put(V.valid_0_parents_empty_payload.bytes);
    isError(r, 405, 'ReadOnly');
    eq(r.headers.get('allow'), 'GET', 'Allow');
  });
} else if (writing) {
  const own = randomBytes(32); // B0's own parent: /query?parent= shows its positions alone
  B0 = mine([own]);
  let location;
  await check('5', 'PUT valid new block: 201', async () => {
    const r = await put(B0.bytes);
    eq(r.status, 201, 'status');
    location = r.headers.get('location');
  });
  await check('5', 'SHOULD: 201 carries Location: /sbtp/v1/block/{id}', async () =>
    eq(location, `/sbtp/v1/block/${B0.id}`, 'Location'), 'SHOULD');
  await check('5', 'PUT the same block again: 200, no new position', async () => {
    eq((await put(B0.bytes)).status, 200, 'status');
    eq((await walk(`parent=${hex(own)}&`, 0, 10)).ids.join(), B0.id, 'ids under its parent');
  });
  const byError = {};
  for (const v of Object.values(V)) (byError[v.expect.error] ??= []).push(v);
  const rules = [['F1', 'TooShort', 400], ['F3', 'BadMagic', 400], ['F4', 'UnsupportedVersion', 400],
    ['F5', 'TooManyParents', 400], ['F6/7', 'Truncated', 400], ['F8', 'TrailingBytes', 400],
    ['F9', 'DuplicateParent', 400], ['C2', 'InvalidPublicKey', 422], ['C3', 'InvalidSignature', 422]];
  for (const [rule, name, status] of rules) {
    const vs = byError[name];
    await check('4', `${rule} PUT ${vs.length} vector(s): ${status} ${name}`, async () => {
      // spec §4: C1 runs before C2 and C3, so their vectors fail C1 on a relay with d > 0: a
      // mined block stands in, with a non-canonical key (y = 2^255 - 1) or a flipped signature bit.
      if (rule.startsWith('C') && d > 0) {
        const b = buildBlock({ difficulty: d, pubkey: rule === 'C2' ? new Uint8Array(32).fill(0xff).fill(0x7f, 31) : undefined });
        if (rule === 'C3') b.bytes[b.bytes.length - 40] ^= 1;
        isError(await put(b.bytes), status, name);
        return `mined block, vectors need difficulty 0`;
      }
      const bad = [];
      for (const v of vs) {
        try { isError(await put(v.bytes), status, name); } catch (e) { bad.push(`${v.name}: ${e.message}`); }
      }
      if (bad.length) fail(bad.join('; '));
    });
  }
  await check('5', 'F2 PUT 65,910-byte vector: 413 BodyTooLarge', async () => isError(await put(V.f2_65910_bytes.bytes), 413, 'BodyTooLarge'));
  await check('5', '413 BodyTooLarge before the body is read (Content-Length 65,910, no body sent)', async () => {
    const r = await raw(base, '/sbtp/v1/block', { method: 'PUT', headers: { ...OCTETS, 'content-length': '65910' }, end: false, timeoutMs: 3000 });
    isError(r, 413, 'BodyTooLarge');
  });
  await check('4', 'P1 PUT timestamp 2^64-1 (vector valid_timestamp_max): 400 TimestampTooFarInFuture', async () =>
    isError(await put(V.valid_timestamp_max.bytes), 400, 'TimestampTooFarInFuture'));
  await check('4', 'P1 PUT fresh block timestamped now + max_future_ms + 60 s: 400 TimestampTooFarInFuture', async () => {
    const b = buildBlock({ difficulty: d, timestamp: Date.now() + I.max_future_ms + 60000 });
    isError(await put(b.bytes), 400, 'TimestampTooFarInFuture');
  });
  await check('4', 'C1 PUT block below min_pow_difficulty: 400 InsufficientPow', async () => {
    if (d === 0) skip('relay difficulty is 0');
    let b;
    do b = buildBlock({}); while (leadingZeroBits(unhex(b.id)) >= d);
    isError(await put(b.bytes), 400, 'InsufficientPow');
  });
  await check('1', 'PUT maximum-size block (vector valid_max_size, 65,909 bytes): 200 or 201', async () => {
    if (d > 0) skip(`vector below difficulty ${d}`);
    if (opt['denied-id'] === V.valid_max_size.expect.block_id) skip('this block is the --denied-id');
    const s = (await put(V.valid_max_size.bytes)).status;
    if (s !== 200 && s !== 201) fail(`status ${s}`);
  });
  await check('5', 'PUT three blocks naming one fresh parent: 201 each', async () => {
    Bs = [mine([parent]), mine([parent]), mine([randomBytes(32), parent])];
    for (const b of Bs) eq((await put(b.bytes)).status, 201, 'status');
  });
}

// ---- §5 GET block
let known = B0;
if (!known) {
  const p = await query('limit=1').then((r) => r.json()).catch(() => ({}));
  if (p.block_ids?.length) known = { id: p.block_ids[0] };
}
await check('5', 'GET block: 200 bytes, application/octet-stream, immutable cache', async () => {
  if (!known) skip('the relay serves no block');
  const r = await get(`/sbtp/v1/block/${known.id}`);
  eq(r.status, 200, 'status');
  eq(r.headers.get('content-type'), 'application/octet-stream', 'Content-Type');
  eq(r.headers.get('cache-control'), 'public, max-age=31536000, immutable', 'Cache-Control');
  if (known.bytes) eq(hex(r.body), hex(known.bytes), 'bytes');
});
await check('5', 'GET unknown block: 404 NotFound', async () => isError(await get(`/sbtp/v1/block/${hex(randomBytes(32))}`), 404, 'NotFound'));
await check('5', 'GET malformed id (short, 65 chars, uppercase, non-hex): 400 InvalidParameter', async () => {
  const id = hex(randomBytes(32));
  for (const bad of [id.slice(1), `${id}0`, id.toUpperCase(), `${id.slice(2)}zz`]) isError(await get(`/sbtp/v1/block/${bad}`), 400, 'InvalidParameter');
});
if (opt['denied-id']) {
  await check('5', 'GET denied block (--denied-id): 451 Denied', async () => isError(await get(`/sbtp/v1/block/${opt['denied-id']}`), 451, 'Denied'));
}

// ---- §5 /query parameters
const badParams = [
  ['unknown parameter', 'foo=1'], ['repeated parameter', 'since=0&since=0'], ['since of 21 digits', 'since=000000000000000000000'],
  ['since 2^64', 'since=18446744073709551616'], ['since negative', 'since=-1'], ['since not decimal', 'since=0x1'],
  ['empty since', 'since='], ['limit 0', 'limit=0'], ['limit not decimal', 'limit=ten'],
  ['parent malformed', `parent=${hex(randomBytes(31))}`], ['parent uppercase', `parent=${hex(randomBytes(32)).toUpperCase()}`],
];
for (const [what, qs] of badParams) {
  await check('5', `/query ${what} (${qs.slice(0, 40)}): 400 InvalidParameter`, async () => isError(await query(qs), 400, 'InvalidParameter'));
}
await check('5', '/query since 2^64-1, beyond every position: 400 InvalidPosition', async () => isError(await query(`since=${MAX_U64}`), 400, 'InvalidPosition'));
await check('5', '/query since = last_position: 200, not InvalidPosition', async () => {
  const last = (await info()).last_position ?? '0';
  isPage(await query(`since=${last}`), last, 100);
});
await check('5', `/query limit max_query_limit + 1 (${maxLimit + 1}): lowered, 200`, async () => {
  isPage(await query(`since=0&limit=${maxLimit + 1}`), 0, maxLimit);
});
await check('5', '/query default page: body shape, positions increasing decimal strings, no-store', async () => {
  isPage(await query(''), 0, 100);
});
await check('5', '/query unknown parent: 200 with an empty list', async () => {
  const p = isPage(await query(`parent=${hex(randomBytes(32))}`), 0, 100);
  eq(p.block_ids.length, 0, 'ids');
});

// ---- §5 ordering and pagination
let walked;
if (!writing) {
  await check('5', '/query walk from 0 with limit 2 (3 pages): increasing positions, since progresses', async () => {
    const w = await walk('', 0, 2, 3);
    return `${w.ids.length} ids`;
  });
} else {
  await check('5', '/query parent filter, limit 1: the three children in PUT order, more true then false', async () => {
    walked = await walk(`parent=${hex(parent)}&`, 0, 1);
    eq(walked.ids.join(), Bs.map((b) => b.id).join(), 'ids');
    eq(walked.mores.slice(0, 2).join(), 'true,true', 'more on the first pages');
    eq(walked.mores.at(-1), false, 'more at the end');
  });
  await check('5', '/query without parent: the suite blocks appear in PUT order', async () => {
    const all = await walk('', BigInt(walked?.positions[0] ?? 1) - 1n, maxLimit);
    const order = Bs.map((b) => all.ids.indexOf(b.id));
    if (order.some((i) => i < 0) || order.some((i, k) => k && i <= order[k - 1])) fail(`indexes ${order}`);
    eq(all.positions[order[0]], walked.positions[0], 'position of the first child');
  });
  await check('5', '/info last_position at least the last stored position', async () => {
    const last = (await info()).last_position;
    if (last === undefined) skip('/info has no last_position (optional)');
    if (!walked) skip('no walk');
    if (BigInt(last) < BigInt(walked.positions.at(-1))) fail('last_position behind');
  });
}

// ---- §6 /subscribe
const subscribing = I.max_subscriptions_per_ip !== undefined;
const sub = (name, fn) => check('6', name, subscribing ? fn : () => skip('/info has no max_subscriptions_per_ip'));
await sub('upgrade without since: 400 InvalidParameter', async () =>
  isError(await raw(base, '/sbtp/v1/subscribe', { headers: upgradeHeaders() }), 400, 'InvalidParameter'));
await sub('upgrade with since 2^64-1: 400 InvalidPosition', async () =>
  isError(await raw(base, `/sbtp/v1/subscribe?since=${MAX_U64}`, { headers: upgradeHeaders() }), 400, 'InvalidPosition'));
await sub('upgrade with an unknown parameter: 400 InvalidParameter', async () =>
  isError(await raw(base, '/sbtp/v1/subscribe?since=0&limit=1', { headers: upgradeHeaders() }), 400, 'InvalidParameter'));
await sub('plain GET without upgrade: 400 InvalidParameter', async () => isError(await raw(base, '/sbtp/v1/subscribe?since=0'), 400, 'InvalidParameter'));

const frame = (f) => {
  if (typeof f === 'string') fail('text frame');
  if (f.length < 126 || f.length > 65917) fail(`frame of ${f.length} bytes`);
  return { position: new DataView(f.buffer, f.byteOffset).getBigUint64(0).toString(), bytes: f.subarray(8) };
};
await sub('catch-up then live: stored blocks in position order, then a new one; client data closes with 1003', async () => {
  if (!writing) {
    const first = (await query('since=0&limit=1')).json();
    const s = subscribe(base, 'since=0');
    await s.opened;
    if (first.block_ids.length) eq(frame(await s.next()).position, first.positions[0], 'first position');
    s.ws.send('x');
    eq(await s.closed(), 1003, 'close code');
    return 'without --write: first frame and 1003 only';
  }
  if (!walked) skip('no stored children to catch up on');
  const s = subscribe(base, `since=0&parent=${hex(parent)}`);
  await s.opened;
  for (let i = 0; i < Bs.length; i++) {
    const f = frame(await s.next());
    eq(f.position, walked.positions[i], `catch-up frame ${i} position`);
    eq(hex(f.bytes), hex(Bs[i].bytes), `catch-up frame ${i} bytes`);
  }
  const live = mine([parent]);
  eq((await put(live.bytes)).status, 201, 'PUT of the live block');
  const f = frame(await s.next());
  eq(hex(f.bytes), hex(live.bytes), 'live frame bytes');
  if (BigInt(f.position) <= BigInt(walked.positions.at(-1))) fail('live position not above catch-up');
  eq(hex((await get(`/sbtp/v1/block/${live.id}`)).body), hex(live.bytes), 'GET of the live block');
  s.ws.send('x');
  eq(await s.closed(), 1003, 'close code');
});

// ---- §5 rules that hold on every response
await check('5', `CORS Allow-Origin * and Expose-Headers Location, Retry-After on all ${seen.length} responses`, async () => {
  const set = (v) => (v ?? '').toLowerCase().split(',').map((s) => s.trim()).sort().join(',');
  const has = (r) => ['location', 'retry-after'].every((h) => set(r.headers.get('access-control-expose-headers')).split(',').includes(h));
  const bad = seen.filter((r) => r.headers.get('access-control-allow-origin') !== '*' || !has(r));
  if (bad.length) fail(`${bad.length} without, e.g. ${bad[0].status} ${bad[0].path.slice(0, 60)}`);
});
await check('5', `no redirect among all ${seen.length} responses`, async () => {
  const bad = seen.filter((r) => r.status >= 300 && r.status < 400);
  if (bad.length) fail(`${bad[0].status} on ${bad[0].path}`);
});

console.log(`\nSHOULD-level checks (WARN, exit code unaffected): ${shoulds.join('; ') || 'none'}`);
console.log(`${counts.PASS} passed, ${counts.FAIL} failed, ${counts.WARN} warned, ${counts.SKIP} skipped`);
process.exit(counts.FAIL ? 1 : 0);
