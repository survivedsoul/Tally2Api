const crypto = require('crypto');
const fs = require('fs');
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const mysql = require('mysql2/promise');
const { mountRelay } = require('./relay');

const { API_KEY, HMAC_SECRET, DATABASE_URL, DB_CA_FILE, RELAY_KEY, PORT = 3000 } = process.env;
const DEBUG_ONLY = process.env.ENABLE_DEBUG_ROUTE === 'true';
const configured = !!(API_KEY && API_KEY.length >= 24 && DATABASE_URL);
if (!configured && !DEBUG_ONLY) {
  console.error('Set API_KEY (>=24 chars) and DATABASE_URL');
  process.exit(1);
}
if (!configured) console.warn('API_KEY/DATABASE_URL not set: running with debug route only; /api/sales disabled.');

// ---- DB: MySQL over TLS (always verified), parameterised queries only ----
// DATABASE_URL = mysql://user:pass@host:port/dbname
// DB_CA_FILE   = path to the provider's CA cert (on Render: a Secret File, e.g. /etc/secrets/ca.pem)
const pool = configured ? mysql.createPool({
  uri: DATABASE_URL,
  ssl: DB_CA_FILE
    ? { ca: fs.readFileSync(DB_CA_FILE, 'utf8'), rejectUnauthorized: true }
    : { rejectUnauthorized: true },
  connectionLimit: 5,      // extra requests wait in the pool's queue
  queueLimit: 200,
  enableKeepAlive: true,
  dateStrings: true, // return DATE/TIMESTAMP as plain strings (no timezone shifting)
}) : null;

const safeEqual = (a, b) => {
  const ha = crypto.createHash('sha256').update(String(a)).digest();
  const hb = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
};

// ---- Auth ----
// header(name) -> value. `now` is when the request was received: for requests that came through the
// relay this is the time the relay accepted it from Tally, so queued retries don't go "stale".
// Returns null when OK, else { status, body }.
function checkAuth(header, rawBody, now = Date.now()) {
  if (!configured) return { status: 503, body: { error: 'not configured', retryable: false } };
  const token = (header('authorization') || '').replace(/^Bearer\s+/i, '');
  if (!token || !safeEqual(token, API_KEY)) return { status: 401, body: { error: 'unauthorized', retryable: false } };

  if (HMAC_SECRET) {
    const ts = Number(header('x-timestamp'));
    const sig = header('x-signature') || '';
    if (!ts || Math.abs(now - ts) > 5 * 60 * 1000) // replay window: 5 min
      return { status: 401, body: { error: 'stale or missing timestamp', retryable: false } };
    const expected = crypto.createHmac('sha256', HMAC_SECRET).update(`${ts}.`)
      .update(rawBody || Buffer.alloc(0)).digest('hex'); // GET requests have no body
    if (!safeEqual(sig, expected)) return { status: 401, body: { error: 'bad signature', retryable: false } };
  }
  return null;
}

function authenticate(req, res, next) {
  const err = checkAuth((n) => req.get(n), req.rawBody);
  if (err) return res.status(err.status).json(err.body);
  next();
}

// ---- Validation (lenient: any text accepted; lengths match the table's columns) ----
const LIMITS = { vchid: 100, altid: 100, vchno: 100, vchtype: 100, partyname: 255 };

// Scalar -> trimmed string; missing/empty -> null; objects/arrays -> undefined (invalid).
function text(x) {
  if (x === null || x === undefined) return null;
  if (!['string', 'number', 'boolean'].includes(typeof x)) return undefined;
  const s = String(x).trim();
  return s === '' ? null : s;
}

// Tally YYYYMMDD -> YYYY-MM-DD, or null if it isn't a real calendar date (full value stays in payload).
function toDate(x) {
  const s = text(x);
  if (!s || !/^\d{8}$/.test(s)) return null;
  const iso = `${s.slice(0, 4)}-${s.slice(4, 6)}-${s.slice(6, 8)}`;
  const d = new Date(`${iso}T00:00:00Z`);
  return !isNaN(d) && d.toISOString().startsWith(iso) ? iso : null;
}

// Fits DECIMAL(14,2), else null.
function toAmount(x) {
  const s = text(x);
  if (!s) return null;
  const n = Number(s);
  return Number.isFinite(n) && Math.abs(n) < 1e12 ? n : null;
}

// Returns { row } or { error }.
function toRow(v) {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return { error: 'voucher must be an object' };
  const f = {};
  for (const [k, max] of Object.entries(LIMITS)) {
    f[k] = text(v[k]);
    if (f[k] === undefined) return { error: `${k} must be text or a number` };
    if (f[k] && f[k].length > max) return { error: `${k} longer than ${max} characters` };
  }
  if (!f.vchid) return { error: 'vchid is required' };
  return { row: [f.vchid, f.altid, f.vchno, toDate(v.vchdt), f.vchtype, f.partyname,
                 toAmount(v.nfield2), JSON.stringify(v)] };
}

const BODY_LIMIT = '25mb';  // a full Tally sync is ~7 KB per voucher
const MAX_VOUCHERS = 5000;
const CHUNK = 200;          // rows per INSERT, keeps each statement well under MySQL's max_allowed_packet
const TX_ATTEMPTS = 3;      // deadlocks between simultaneous syncs are retried here first

// Errors caused by the data itself: retrying the same request can never succeed.
const PERMANENT_DB = /^ER_(DATA_TOO_LONG|TRUNCATED|WARN_DATA|BAD_NULL|DUP_ENTRY|WRONG_VALUE|INVALID_JSON|JSON_)/;
const DEADLOCK = new Set(['ER_LOCK_DEADLOCK', 'ER_LOCK_WAIT_TIMEOUT']);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Upserts all vouchers in ONE transaction: every row is saved, or (on any failure) none are.
async function saveVouchers(payload) {
  const vouchers = payload && payload.data;
  if (!Array.isArray(vouchers) || vouchers.length === 0 || vouchers.length > MAX_VOUCHERS)
    return { status: 400, body: { error: `data must be an array of 1-${MAX_VOUCHERS} vouchers`, retryable: false } };

  const rows = [];
  for (const [i, v] of vouchers.entries()) {
    const { row, error } = toRow(v);
    if (error) return { status: 400, body: { error: `data[${i}]: ${error}`, retryable: false } };
    rows.push(row);
  }

  for (let attempt = 1; ; attempt++) {
    let conn;
    try {
      conn = await pool.getConnection();
    } catch (e) {
      console.error('DB connect error:', e.message);
      return { status: 503, body: { error: 'database unavailable, try again', retryable: true } };
    }
    try {
      await conn.beginTransaction();
      // `VALUES ?` with nested arrays is expanded and escaped by mysql2 (no string concatenation).
      for (let i = 0; i < rows.length; i += CHUNK) {
        await conn.query(
          `INSERT INTO sales_vouchers (vchid, altid, vchno, vchdt, vchtype, partyname, total_amt, payload)
           VALUES ?
           ON DUPLICATE KEY UPDATE
             altid=VALUES(altid), vchno=VALUES(vchno), vchdt=VALUES(vchdt), vchtype=VALUES(vchtype),
             partyname=VALUES(partyname), total_amt=VALUES(total_amt), payload=VALUES(payload),
             updated_at=CURRENT_TIMESTAMP`,
          [rows.slice(i, i + CHUNK)]
        );
      }
      await conn.commit();
      return { status: 200, body: { ok: true, saved: vouchers.length } };
    } catch (e) {
      await conn.rollback().catch(() => {}); // nothing from this request stays in the DB
      if (DEADLOCK.has(e.code) && attempt < TX_ATTEMPTS) {
        await sleep(150 * attempt + Math.random() * 150);
        continue;
      }
      console.error('DB error:', e.code, e.message); // never return DB internals to the caller
      if (PERMANENT_DB.test(e.code || ''))
        return { status: 422, body: { error: 'data rejected by database; nothing was saved', retryable: false } };
      return { status: 503, body: { error: 'save failed; nothing was saved, try again', retryable: true } };
    } finally {
      conn.release();
    }
  }
}

// Newest first. Paged so a large table can't exhaust memory.
async function listSales(query) {
  const limit = Math.min(Math.max(parseInt(query.limit, 10) || 1000, 1), 5000);
  const offset = Math.max(parseInt(query.offset, 10) || 0, 0);
  try {
    const [[{ total }]] = await pool.query('SELECT COUNT(*) AS total FROM sales_vouchers');
    const [rows] = await pool.query(
      `SELECT vchid, altid, vchno, vchdt, vchtype, partyname, total_amt, payload, received_at, updated_at
       FROM sales_vouchers ORDER BY updated_at DESC, vchid LIMIT ? OFFSET ?`,
      [limit, offset]
    );
    return { status: 200, body: { ok: true, total, limit, offset, count: rows.length, rows } };
  } catch (e) {
    console.error('DB error:', e.message);
    return { status: 503, body: { error: 'database unavailable, try again', retryable: true } };
  }
}

// Runs a request that arrived through the encrypted relay tunnel (see relay.js).
async function dispatch({ method, path, headers, body, receivedAt }) {
  const url = new URL(path, 'http://relay.local');
  if (url.pathname !== '/api/sales') return { status: 404, body: { error: 'not found', retryable: false } };
  const lower = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), String(v)]));
  const err = checkAuth((n) => lower[n.toLowerCase()], body, receivedAt);
  if (err) return err;

  if (method === 'GET') return listSales(Object.fromEntries(url.searchParams));
  if (method !== 'POST') return { status: 405, body: { error: 'method not allowed', retryable: false } };
  let payload;
  try {
    payload = JSON.parse(body.toString('utf8'));
  } catch {
    return { status: 400, body: { error: 'invalid JSON', retryable: false } };
  }
  return saveVouchers(payload);
}

const app = express();
app.disable('x-powered-by');
app.use(helmet());
const apiLimiter = rateLimit({ windowMs: 60_000, limit: 60 });
// The relay tunnel has its own (higher) limit: one sync is several chunk requests.
app.use((req, res, next) => (req.path.startsWith('/api/relay/') ? next() : apiLimiter(req, res, next)));

// ---- Debug route: NO auth, logs whatever it receives. Opt-in via ENABLE_DEBUG_ROUTE=true. ----
// Registered before express.json so malformed/non-JSON bodies are still captured.
if (process.env.ENABLE_DEBUG_ROUTE === 'true') {
  console.warn('WARNING: unauthenticated /debug/echo is ENABLED. Do not use in production.');
  app.all('/debug/echo', express.raw({ type: () => true, limit: '1mb' }), (req, res) => {
    const raw = Buffer.isBuffer(req.body) ? req.body.toString('utf8') : '';
    let parsed;
    try { parsed = raw ? JSON.parse(raw) : undefined; } catch { /* not JSON */ }
    console.log('[debug/echo]', JSON.stringify({
      time: new Date().toISOString(),
      method: req.method,
      url: req.originalUrl,
      ip: req.ip,
      headers: req.headers,
      body: parsed !== undefined ? parsed : raw,
    }, null, 2));
    res.json({ ok: true, received: { method: req.method, bytes: Buffer.byteLength(raw), json: parsed !== undefined } });
  });
}

if (configured && RELAY_KEY) mountRelay(app, { key: RELAY_KEY, dispatch });
else if (configured) console.warn('RELAY_KEY not set: /api/relay (Windows relay tunnel) disabled.');

app.use(express.json({
  limit: BODY_LIMIT,
  verify: (req, _res, buf) => { req.rawBody = buf; }, // exact bytes for HMAC
}));

const send = (res, r) => res.status(r.status).json(r.body);

app.get('/health', (_req, res) => res.json({ ok: true }));
app.post('/api/sales', authenticate, async (req, res) => send(res, await saveVouchers(req.body)));
// GET /api/sales?limit=1000&offset=0  (limit max 5000)
app.get('/api/sales', authenticate, async (req, res) => send(res, await listSales(req.query)));

app.use((err, _req, res, _next) => {
  if (err.type === 'entity.too.large')
    return res.status(413).json({ error: `request too large (max ${BODY_LIMIT}); send fewer vouchers per request`, retryable: false });
  if (err.type === 'entity.parse.failed') return res.status(400).json({ error: 'invalid JSON', retryable: false });
  if (err.type === 'charset.unsupported') return res.status(415).json({ error: 'unsupported charset', retryable: false });
  res.status(err.status || 400).json({ error: 'bad request', retryable: false });
});

if (require.main === module) app.listen(PORT, () => console.log(`Listening on :${PORT}`));

module.exports = { app };
