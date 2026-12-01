// ---- Encrypted, chunked tunnel used by the Windows relay (tools/relay) ----
//
// The relay gzips a request body, splits it into chunks and seals every chunk with RELAY_KEY:
//   box = 0x01 | iv(16) | AES-256-CBC(ciphertext) | HMAC-SHA256(0x01 | len(aad) | aad | iv | ciphertext)
// (encrypt-then-MAC; the AAD binds each box to its upload id / chunk index so boxes can't be swapped).
//
//   PUT  /api/relay/:id/chunks/:index   (X-Relay-Total: n)   -> stage one chunk (idempotent)
//   POST /api/relay/:id/commit          sealed JSON envelope  -> reassemble, verify, run, sealed reply
//
// Nothing touches the database until commit, and commit runs the normal handler inside one
// transaction, so a failure part-way leaves no partial data. Every error carries `retryable`
// so the relay knows whether to try again or give up. Commits are idempotent per upload id.

const crypto = require('crypto');
const zlib = require('zlib');
const express = require('express');
const rateLimit = require('express-rate-limit');

const VERSION = 1;
const MAX_BOX = 2 * 1024 * 1024;          // one sealed chunk (relay sends 1 MB chunks)
const MAX_CHUNKS = 256;
const MAX_UPLOAD = 26 * 1024 * 1024;      // compressed bytes of one upload
const MAX_PLAIN = 25 * 1024 * 1024;       // after gunzip: same as the API's own body limit
const MAX_STAGED = 200 * 1024 * 1024;     // all unfinished uploads together
const UPLOAD_TTL = 30 * 60_000;           // drop unfinished uploads idle this long
const RESULT_TTL = 6 * 3600_000;          // remember finished uploads (answers retried commits)
const MAX_RESULTS = 20_000;
const ID_RE = /^[A-Za-z0-9-]{16,64}$/;

class RelayError extends Error {
  constructor(status, message, retryable, extra = {}) {
    super(message);
    Object.assign(this, { status, retryable, extra });
  }
}

function deriveKeys(b64) {
  const master = Buffer.from(String(b64).trim(), 'base64');
  if (master.length !== 32) throw new Error('RELAY_KEY must be 32 random bytes, base64-encoded');
  const k = (label) => crypto.createHmac('sha256', master).update(label).digest();
  return { enc: k('tally2api-relay/enc'), mac: k('tally2api-relay/mac') };
}

function tag(keys, aad, iv, ct) {
  const a = Buffer.from(aad, 'utf8');
  const len = Buffer.alloc(4);
  len.writeUInt32BE(a.length);
  return crypto.createHmac('sha256', keys.mac)
    .update(Buffer.from([VERSION])).update(len).update(a).update(iv).update(ct).digest();
}

function seal(keys, aad, plain) {
  const iv = crypto.randomBytes(16);
  const c = crypto.createCipheriv('aes-256-cbc', keys.enc, iv);
  const ct = Buffer.concat([c.update(plain), c.final()]);
  return Buffer.concat([Buffer.from([VERSION]), iv, ct, tag(keys, aad, iv, ct)]);
}

// Returns the plaintext, or null if the box was not sealed with this key for this AAD.
function open(keys, aad, box) {
  if (!Buffer.isBuffer(box) || box.length < 1 + 16 + 16 + 32 || box[0] !== VERSION) return null;
  const iv = box.subarray(1, 17);
  const ct = box.subarray(17, box.length - 32);
  if (ct.length % 16 !== 0) return null;
  if (!crypto.timingSafeEqual(box.subarray(box.length - 32), tag(keys, aad, iv, ct))) return null;
  try {
    const d = crypto.createDecipheriv('aes-256-cbc', keys.enc, iv);
    return Buffer.concat([d.update(ct), d.final()]);
  } catch {
    return null;
  }
}

const sha256 = (b) => crypto.createHash('sha256').update(b).digest('hex');
const range = (n) => Array.from({ length: n }, (_, i) => i);

// dispatch({ method, path, headers, body, receivedAt }) -> { status, body }
function mountRelay(app, { key, dispatch }) {
  const keys = deriveKeys(key);
  const uploads = new Map(); // id -> { total, parts[], received, bytes, touched }
  const results = new Map(); // id -> { at, box }  finished writes: same reply for every retried commit
  const running = new Map(); // id -> Promise<box>  a commit in progress (a retry joins it)
  let staged = 0;

  const drop = (id) => {
    const u = uploads.get(id);
    if (u) { staged -= u.bytes; uploads.delete(id); }
  };

  setInterval(() => {
    const now = Date.now();
    for (const [id, u] of uploads) if (now - u.touched > UPLOAD_TTL) drop(id);
    for (const [id, r] of results) if (now - r.at > RESULT_TTL) results.delete(id);
  }, 60_000).unref();

  const fail = (res, e) => {
    if (e.status === 503 || e.status === 429) res.set('Retry-After', '10');
    res.status(e.status).json({ error: e.message, retryable: e.retryable, ...e.extra });
  };

  const router = express.Router();
  router.use(rateLimit({
    windowMs: 60_000,
    limit: 1200,
    handler: (_req, res) => fail(res, new RelayError(429, 'too many requests', true)),
  }));
  router.use(express.raw({ type: () => true, limit: MAX_BOX }));

  router.put('/:id/chunks/:index', (req, res) => {
    const { id } = req.params;
    const index = Number(req.params.index);
    const total = Number(req.get('x-relay-total'));
    if (!ID_RE.test(id) || !Number.isInteger(index) || !Number.isInteger(total) ||
        total < 1 || total > MAX_CHUNKS || index < 0 || index >= total)
      return fail(res, new RelayError(400, 'bad chunk request', false));
    if (results.has(id)) return res.json({ ok: true, done: true });

    const plain = open(keys, `chunk|${id}|${index}|${total}`, req.body);
    if (!plain) return fail(res, new RelayError(401, 'chunk rejected: RELAY_KEY mismatch or corrupted data', false));

    let u = uploads.get(id);
    if (u && u.total !== total) { drop(id); u = null; }
    if (!u) {
      u = { total, parts: new Array(total), received: 0, bytes: 0, touched: Date.now() };
      uploads.set(id, u);
    }
    if (!u.parts[index]) {
      if (u.bytes + plain.length > MAX_UPLOAD) {
        drop(id);
        return fail(res, new RelayError(413, 'request too large (max 25 MB); send fewer vouchers per request', false));
      }
      if (staged + plain.length > MAX_STAGED) return fail(res, new RelayError(503, 'server busy, try again shortly', true));
      u.parts[index] = plain;
      u.received += 1;
      u.bytes += plain.length;
      staged += plain.length;
    }
    u.touched = Date.now();
    res.json({ ok: true, received: u.received, total });
  });

  router.post('/:id/commit', async (req, res) => {
    const { id } = req.params;
    if (!ID_RE.test(id)) return fail(res, new RelayError(400, 'bad upload id', false));
    const plain = open(keys, `commit|${id}`, req.body);
    if (!plain) return fail(res, new RelayError(401, 'commit rejected: RELAY_KEY mismatch or corrupted data', false));
    let env;
    try { env = JSON.parse(plain.toString('utf8')); } catch { env = null; }
    if (!env || env.id !== id || typeof env.method !== 'string' || typeof env.path !== 'string' ||
        !env.path.startsWith('/') || !Number.isInteger(env.total) || env.total < 0 || env.total > MAX_CHUNKS)
      return fail(res, new RelayError(400, 'bad commit envelope', false));

    try {
      let box = results.has(id) ? results.get(id).box : null;
      if (!box) {
        let p = running.get(id);
        if (!p) {
          p = execute(id, env).finally(() => running.delete(id));
          running.set(id, p);
        }
        box = await p;
      }
      res.type('application/octet-stream').send(box);
    } catch (e) {
      if (e instanceof RelayError) return fail(res, e);
      console.error('relay commit error:', e && e.message);
      fail(res, new RelayError(500, 'internal error', true));
    }
  });

  async function execute(id, env) {
    let body = Buffer.alloc(0);
    if (env.total > 0) {
      const u = uploads.get(id);
      if (!u || u.total !== env.total)
        throw new RelayError(409, 'upload not found (expired or server restarted); resend chunks', true,
          { missing: range(env.total) });
      const missing = range(u.total).filter((i) => !u.parts[i]);
      if (missing.length) throw new RelayError(409, 'chunks missing; resend them', true, { missing });

      const packed = Buffer.concat(u.parts);
      if (sha256(packed) !== env.sha256) {
        drop(id);
        throw new RelayError(409, 'checksum mismatch; resend chunks', true, { missing: range(env.total) });
      }
      try {
        body = env.gzip ? zlib.gunzipSync(packed, { maxOutputLength: MAX_PLAIN }) : packed;
      } catch (e) {
        drop(id);
        if (e instanceof RangeError || e.code === 'ERR_BUFFER_TOO_LARGE')
          throw new RelayError(413, 'request too large (max 25 MB); send fewer vouchers per request', false);
        throw new RelayError(400, 'could not decompress request', false);
      }
      if (body.length > MAX_PLAIN)
        throw new RelayError(413, 'request too large (max 25 MB); send fewer vouchers per request', false);
    }

    const r = await dispatch({
      method: env.method.toUpperCase(),
      path: env.path,
      headers: env.headers && typeof env.headers === 'object' ? env.headers : {},
      body,
      receivedAt: Number(env.receivedAt) || Date.now(),
    });
    const retryable = r.status >= 500 || r.status === 429 || r.status === 408 || !!(r.body && r.body.retryable);
    const reply = seal(keys, `reply|${id}`, zlib.gzipSync(Buffer.from(JSON.stringify({
      status: r.status,
      retryable,
      contentType: 'application/json; charset=utf-8',
      body: JSON.stringify(r.body),
    }))));

    if (!retryable) {
      drop(id); // finished (saved, or rejected for good): staged chunks are no longer needed
      if (env.method.toUpperCase() !== 'GET') {
        results.set(id, { at: Date.now(), box: reply });
        if (results.size > MAX_RESULTS) results.delete(results.keys().next().value);
      }
    }
    return reply; // retryable: keep the chunks so the retried commit doesn't need a re-upload
  }

  app.use('/api/relay', router);
}

module.exports = { mountRelay, seal, open, deriveKeys };
