const crypto = require('crypto');
const fs = require('fs');
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const mysql = require('mysql2/promise');

const { API_KEY, HMAC_SECRET, DATABASE_URL, DB_CA_FILE, PORT = 3000 } = process.env;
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
  connectionLimit: 5,
  enableKeepAlive: true,
  dateStrings: true, // return DATE/TIMESTAMP as plain strings (no timezone shifting)
}) : null;

const safeEqual = (a, b) => {
  const ha = crypto.createHash('sha256').update(String(a)).digest();
  const hb = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
};

// ---- Auth middleware ----
function authenticate(req, res, next) {
  if (!configured) return res.status(503).json({ error: 'not configured' });
  const token = (req.get('authorization') || '').replace(/^Bearer\s+/i, '');
  if (!token || !safeEqual(token, API_KEY)) return res.status(401).json({ error: 'unauthorized' });

  if (HMAC_SECRET) {
    const ts = Number(req.get('x-timestamp'));
    const sig = req.get('x-signature') || '';
    if (!ts || Math.abs(Date.now() - ts) > 5 * 60 * 1000) // replay window: 5 min
      return res.status(401).json({ error: 'stale or missing timestamp' });
    const expected = crypto.createHmac('sha256', HMAC_SECRET).update(`${ts}.`)
      .update(req.rawBody || Buffer.alloc(0)).digest('hex'); // GET requests have no body
    if (!safeEqual(sig, expected)) return res.status(401).json({ error: 'bad signature' });
  }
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

const app = express();
app.disable('x-powered-by');
app.use(helmet());
app.use(rateLimit({ windowMs: 60_000, limit: 60 }));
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

const BODY_LIMIT = '25mb';  // a full Tally sync is ~7 KB per voucher
const MAX_VOUCHERS = 5000;
const CHUNK = 200;          // rows per INSERT, keeps each statement well under MySQL's max_allowed_packet

app.use(express.json({
  limit: BODY_LIMIT,
  verify: (req, _res, buf) => { req.rawBody = buf; }, // exact bytes for HMAC
}));

app.get('/health', (_req, res) => res.json({ ok: true }));

app.post('/api/sales', authenticate, async (req, res) => {
  const vouchers = req.body && req.body.data;
  if (!Array.isArray(vouchers) || vouchers.length === 0 || vouchers.length > MAX_VOUCHERS)
    return res.status(400).json({ error: `data must be an array of 1-${MAX_VOUCHERS} vouchers` });

  const rows = [];
  for (const [i, v] of vouchers.entries()) {
    const { row, error } = toRow(v);
    if (error) return res.status(400).json({ error: `data[${i}]: ${error}` });
    rows.push(row);
  }

  // Multi-row upserts in chunks of CHUNK rows, all in one transaction: all saved or none.
  // `VALUES ?` with nested arrays is expanded and escaped by mysql2 (no string concatenation).
  const conn = await pool.getConnection().catch((e) => { console.error('DB error:', e.message); return null; });
  if (!conn) return res.status(500).json({ error: 'internal error' });
  try {
    await conn.beginTransaction();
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
    res.json({ ok: true, saved: vouchers.length });
  } catch (e) {
    await conn.rollback().catch(() => {});
    console.error('DB error:', e.message); // never return DB internals to the caller
    res.status(500).json({ error: 'internal error' });
  } finally {
    conn.release();
  }
});

// ---- Read back: newest first. Paged so a large table can't exhaust memory. ----
// GET /api/sales?limit=1000&offset=0  (limit max 5000)
app.get('/api/sales', authenticate, async (req, res) => {
  const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 1000, 1), 5000);
  const offset = Math.max(parseInt(req.query.offset, 10) || 0, 0);
  try {
    const [[{ total }]] = await pool.query('SELECT COUNT(*) AS total FROM sales_vouchers');
    const [rows] = await pool.query(
      `SELECT vchid, altid, vchno, vchdt, vchtype, partyname, total_amt, payload, received_at, updated_at
       FROM sales_vouchers ORDER BY updated_at DESC, vchid LIMIT ? OFFSET ?`,
      [limit, offset]
    );
    res.json({ ok: true, total, limit, offset, count: rows.length, rows });
  } catch (e) {
    console.error('DB error:', e.message);
    res.status(500).json({ error: 'internal error' });
  }
});

app.use((err, _req, res, _next) => {
  if (err.type === 'entity.too.large')
    return res.status(413).json({ error: `request too large (max ${BODY_LIMIT}); send fewer vouchers per request` });
  if (err.type === 'entity.parse.failed') return res.status(400).json({ error: 'invalid JSON' });
  if (err.type === 'charset.unsupported') return res.status(415).json({ error: 'unsupported charset' });
  res.status(err.status || 400).json({ error: 'bad request' });
});

app.listen(PORT, () => console.log(`Listening on :${PORT}`));
