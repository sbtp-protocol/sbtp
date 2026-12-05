// Helpers of the relay conformance suite: BLAKE3 for short blocks, block building, frozen
// vectors, HTTP and WebSocket clients. Node >= 22 built-ins only, no dependency.
// Test-only: the BLAKE3 below is not a general BLAKE3 and not for production use.

import { createPrivateKey, createPublicKey, sign, randomBytes } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import http from 'node:http';
import https from 'node:https';

const fail = (what) => { throw new Error(what); };
/** Rejects when `promise` takes longer than `ms`. */
export const within = (promise, ms, what) => Promise.race([promise,
  new Promise((_, reject) => setTimeout(() => reject(new Error(`${what}: no answer within ${ms} ms`)), ms).unref())]);
/** Every response body is read up to this size; a larger one fails the check. */
const MAX_BODY = 1 << 20;
export const hex = (b) => Buffer.from(b).toString('hex');
export const unhex = (s) => new Uint8Array(Buffer.from(s, 'hex'));

// ---- BLAKE3 limited to ONE chunk: key material of 0 to 1,024 bytes, so blocks of at most
// 1,088 bytes (SPEC §2 hashes the block without its 64 signature bytes). No chunk tree, no
// counter, no extended output: a 32-byte root of a single chunk is all `block_id` needs for the
// blocks this suite builds (no parent or one or two, 16-byte payload: under 250 bytes). Longer
// input throws; larger vectors are only PUT as given bytes, never hashed here, so their
// block_id is not checked locally (the self-test below covers the vectors up to 1,088 bytes).
// Node's crypto has no BLAKE3, and the frozen vectors cannot give a fresh block on every run
// nor reach a relay whose min_pow_difficulty is above 0. Checked against the vectors at start.
const IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
const PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const CHUNK_START = 1, CHUNK_END = 2, ROOT = 8, KEY_CONTEXT = 32, KEY_MATERIAL = 64;
const rotr = (x, n) => (x >>> n) | (x << (32 - n));

function g(s, a, b, c, d, x, y) {
  s[a] = (s[a] + s[b] + x) | 0; s[d] = rotr(s[d] ^ s[a], 16);
  s[c] = (s[c] + s[d]) | 0; s[b] = rotr(s[b] ^ s[c], 12);
  s[a] = (s[a] + s[b] + y) | 0; s[d] = rotr(s[d] ^ s[a], 8);
  s[c] = (s[c] + s[d]) | 0; s[b] = rotr(s[b] ^ s[c], 7);
}

function compress(cv, m, len, flags) {
  const s = [...cv, IV[0], IV[1], IV[2], IV[3], 0, 0, len, flags];
  for (let r = 0; r < 7; r++) {
    g(s, 0, 4, 8, 12, m[0], m[1]); g(s, 1, 5, 9, 13, m[2], m[3]);
    g(s, 2, 6, 10, 14, m[4], m[5]); g(s, 3, 7, 11, 15, m[6], m[7]);
    g(s, 0, 5, 10, 15, m[8], m[9]); g(s, 1, 6, 11, 12, m[10], m[11]);
    g(s, 2, 7, 8, 13, m[12], m[13]); g(s, 3, 4, 9, 14, m[14], m[15]);
    m = PERM.map((i) => m[i]);
  }
  return s.slice(0, 8).map((v, i) => (v ^ s[i + 8]) >>> 0);
}

function chunk(input, key, flags) {
  if (input.length > 1024) throw new Error('blake3: the suite hashes one chunk at most');
  const n = Math.max(1, Math.ceil(input.length / 64));
  let cv = key;
  for (let i = 0; i < n; i++) {
    const block = new Uint8Array(64);
    const part = input.subarray(i * 64, i * 64 + 64);
    block.set(part);
    const dv = new DataView(block.buffer);
    const m = Array.from({ length: 16 }, (_, j) => dv.getUint32(j * 4, true));
    const f = flags | (i === 0 ? CHUNK_START : 0) | (i === n - 1 ? CHUNK_END | ROOT : 0);
    cv = compress(cv, m, part.length, f);
  }
  return cv;
}

const words = (cv) => {
  const out = new Uint8Array(32), dv = new DataView(out.buffer);
  cv.forEach((w, i) => dv.setUint32(i * 4, w, true));
  return out;
};
const CONTEXT_KEY = chunk(new TextEncoder().encode('SBTP 2026-11-18 block_id v1'), IV, KEY_CONTEXT);

/** spec §2: block_id of a block (its bytes without the 64 signature bytes). */
export const blockId = (block) => block.length < 118 ? fail('blockId: block under 118 bytes') : words(chunk(block.subarray(0, block.length - 64), CONTEXT_KEY, KEY_MATERIAL));

export function leadingZeroBits(id) {
  let n = 0;
  for (const b of id) {
    if (b === 0) { n += 8; continue; }
    return n + Math.clz32(b) - 24;
  }
  return n;
}

// ---- Blocks, signed by a test key derived from a public seed (32 x 0x01, key A of the vectors).
const SEED = Buffer.alloc(32, 1);
const KEY = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), SEED]), format: 'der', type: 'pkcs8' });
const PUBKEY = createPublicKey(KEY).export({ format: 'der', type: 'spki' }).subarray(-32);
const SIG_PREFIX = Buffer.from('SBTP-v1-block-sig');

/** spec §1 to §3: a signed block mined to `difficulty`; `timestamp` defaults to now. */
export function buildBlock({ parents = [], payload = randomBytes(16), difficulty = 0, timestamp = Date.now(), pubkey = PUBKEY }) {
  const len = 54 + 32 * parents.length + payload.length;
  const b = new Uint8Array(len + 64), dv = new DataView(b.buffer);
  b.set([0x53, 0x42, 0x01]);
  dv.setBigUint64(3, BigInt(timestamp));
  b.set(pubkey, 19);
  b[51] = parents.length;
  parents.forEach((p, i) => b.set(p, 52 + 32 * i));
  dv.setUint16(52 + 32 * parents.length, payload.length);
  b.set(payload, 54 + 32 * parents.length);
  let id;
  for (let nonce = 0n; ; nonce++) {
    dv.setBigUint64(11, nonce);
    id = blockId(b);
    if (leadingZeroBits(id) >= difficulty) break;
  }
  b.set(sign(null, Buffer.concat([SIG_PREFIX, id]), KEY), len);
  return { bytes: b, id: hex(id) };
}

/** The frozen vectors of `dir`, by name; throws if the local BLAKE3 disagrees with one. */
export function loadVectors(dir) {
  const vectors = {};
  for (const f of readdirSync(dir).filter((f) => f.endsWith('.json'))) {
    const v = JSON.parse(readFileSync(`${dir}/${f}`, 'utf8'));
    v.bytes = unhex(v.block_hex);
    vectors[v.name] = v;
    if (v.expect.block_id && v.bytes.length <= 1088 && hex(blockId(v.bytes)) !== v.expect.block_id) {
      throw new Error(`BLAKE3 self-test failed on vector ${v.name}`);
    }
  }
  return vectors;
}

// ---- HTTP. Every response goes through `seen`, for the checks that hold on every response.
export const seen = [];

export async function request(base, path, init = {}) {
  const res = await fetch(base + path, { redirect: 'manual', signal: AbortSignal.timeout(10000), ...init });
  const parts = [];
  let size = 0;
  for await (const part of res.body ?? []) {
    if ((size += part.length) > MAX_BODY) fail(`${path}: response body over 1 MiB`);
    parts.push(part);
  }
  const body = new Uint8Array(Buffer.concat(parts));
  const r = { status: res.status, headers: res.headers, body, path };
  r.json = () => JSON.parse(Buffer.from(body).toString('utf8'));
  seen.push(r);
  return r;
}

/**
 * A raw HTTP/1.1 request: for headers fetch refuses (Upgrade) and for a body that never comes.
 * Resolves with the response, or `{ upgraded: true }`; `end: false` sends the head only.
 */
export function raw(base, path, { method = 'GET', headers = {}, end = true, timeoutMs = 5000 } = {}) {
  const url = new URL(base + path);
  const lib = url.protocol === 'https:' ? https : http;
  return new Promise((resolve, reject) => {
    const req = lib.request(url, { method, headers });
    const timer = setTimeout(() => { req.destroy(); reject(new Error(`no response within ${timeoutMs} ms`)); }, timeoutMs);
    req.on('error', (e) => { clearTimeout(timer); reject(e); });
    req.on('upgrade', (_res, socket) => { clearTimeout(timer); socket.destroy(); resolve({ upgraded: true }); });
    req.on('response', (res) => {
      const parts = [];
      res.on('data', (d) => {
        parts.push(d);
        if (parts.reduce((n, p) => n + p.length, 0) > MAX_BODY) { req.destroy(); reject(new Error(`${path}: response body over 1 MiB`)); }
      });
      res.on('end', () => {
        clearTimeout(timer);
        req.destroy();
        const body = new Uint8Array(Buffer.concat(parts));
        const r = { status: res.statusCode, headers: new Headers(res.headers), body, path };
        r.json = () => JSON.parse(Buffer.from(body).toString('utf8'));
        seen.push(r);
        resolve(r);
      });
    });
    if (end) req.end(); else req.flushHeaders();
  });
}

export const upgradeHeaders = () => ({
  Connection: 'Upgrade', Upgrade: 'websocket', 'Sec-WebSocket-Version': '13',
  'Sec-WebSocket-Key': randomBytes(16).toString('base64'),
});

/** A `/subscribe` connection: `next()` gives the next binary frame, `closed()` the close code. */
export function subscribe(base, query) {
  const ws = new WebSocket(`${base.replace(/^http/, 'ws')}/sbtp/v1/subscribe?${query}`);
  ws.binaryType = 'arraybuffer';
  const queue = [], waiting = [];
  const closed = new Promise((resolve) => ws.addEventListener('close', (e) => {
    resolve(e.code);
    for (const w of waiting.splice(0)) w(null);
  }));
  ws.addEventListener('message', (e) => {
    const frame = typeof e.data === 'string' ? e.data : new Uint8Array(e.data);
    const w = waiting.shift();
    if (w) w(frame); else queue.push(frame);
  });
  const opened = within(new Promise((resolve, reject) => {
    ws.addEventListener('open', resolve);
    ws.addEventListener('error', () => reject(new Error('upgrade failed')));
  }), 10000, 'WebSocket open');
  const next = (ms = 5000) => queue.length ? Promise.resolve(queue.shift()) : new Promise((resolve, reject) => {
    const w = (f) => { clearTimeout(timer); f ? resolve(f) : reject(new Error('connection closed')); };
    const timer = setTimeout(() => { waiting.splice(waiting.indexOf(w), 1); reject(new Error(`no frame within ${ms} ms`)); }, ms);
    waiting.push(w);
  });
  return { ws, opened, closed: () => within(closed, 10000, 'WebSocket close'), next };
}
