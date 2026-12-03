'use strict';
/*
 * Website server for Dr. Shahab Yousefi.
 * Zero npm dependencies: serves public/, a small JSON API, and uploaded files.
 * All data lives in DATA_DIR (db.json + uploads/), so the host only needs
 * one persistent disk mounted there.
 */
const http = require('http');
const fs = require('fs');
const fsp = fs.promises;
const path = require('path');
const crypto = require('crypto');
const { pipeline } = require('stream/promises');

const PORT = Number(process.env.PORT) || 3000;
const ROOT = __dirname;
const PUBLIC_DIR = path.join(ROOT, 'public');
const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(ROOT, 'data'));
const UPLOAD_DIR = path.join(DATA_DIR, 'uploads');
const DB_FILE = path.join(DATA_DIR, 'db.json');
const DB_BACKUP = DB_FILE + '.bak';
const SEED_FILE = path.join(ROOT, 'seed.json');

const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || '').trim().toLowerCase();
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const SESSION_DAYS = 7;

const JSON_LIMIT = 40 * 1024 * 1024;          // item/settings saves (may carry base64 images)
const UPLOAD_LIMIT = 2 * 1024 * 1024 * 1024;  // single uploaded file (videos)
const IMAGE_LIMIT = 15 * 1024 * 1024;         // single embedded base64 image

const CONTENT_COLS = ['books', 'films', 'articles', 'psychoHistory', 'workshops', 'grief'];
const PREPEND_COLS = new Set(['articles', 'psychoHistory']); // newest first, as the admin UI expects
const REG_STATUSES = new Set(['pending', 'approved', 'paid', 'finalized', 'rejected']);

const MEDIA_TYPES = {
  'image/jpeg': 'jpg', 'image/png': 'png', 'image/gif': 'gif', 'image/webp': 'webp', 'image/avif': 'avif',
  'video/mp4': 'mp4', 'video/webm': 'webm', 'video/quicktime': 'mov', 'video/x-m4v': 'm4v',
};
const EXT_TYPES = {
  html: 'text/html; charset=utf-8', css: 'text/css; charset=utf-8', js: 'text/javascript; charset=utf-8',
  txt: 'text/plain; charset=utf-8', woff2: 'font/woff2', ico: 'image/x-icon', svg: 'image/svg+xml',
  jpg: 'image/jpeg', png: 'image/png', gif: 'image/gif', webp: 'image/webp', avif: 'image/avif',
  mp4: 'video/mp4', webm: 'video/webm', mov: 'video/quicktime', m4v: 'video/x-m4v',
};

/* ---------- storage ---------- */

fs.mkdirSync(UPLOAD_DIR, { recursive: true });

function emptyDb() {
  return {
    settings: null,
    books: [], films: [], articles: [], psychoHistory: [], workshops: [], grief: [],
    registrations: {},
  };
}

function loadDb() {
  for (const file of [DB_FILE, DB_BACKUP, SEED_FILE]) {
    try {
      const data = JSON.parse(fs.readFileSync(file, 'utf8'));
      if (file !== DB_FILE) console.log(`[db] loaded from ${path.basename(file)}`);
      return { ...emptyDb(), ...data };
    } catch (e) {
      if (e.code !== 'ENOENT') console.error(`[db] could not read ${file}:`, e.message);
    }
  }
  return emptyDb();
}

const db = loadDb();
let writeChain = Promise.resolve();

function persist() {
  const snapshot = JSON.stringify(db);
  writeChain = writeChain.then(async () => {
    const tmp = DB_FILE + '.tmp';
    await fsp.writeFile(tmp, snapshot);
    try { await fsp.copyFile(DB_FILE, DB_BACKUP); } catch (e) { if (e.code !== 'ENOENT') throw e; }
    await fsp.rename(tmp, DB_FILE);
  }).catch(e => console.error('[db] write failed:', e));
  return writeChain;
}
if (!fs.existsSync(DB_FILE)) persist();

function newFileName(ext) {
  return `${Date.now().toString(36)}-${crypto.randomBytes(8).toString('hex')}.${ext}`;
}

/* Replace any base64 data: image URLs inside a value with files on disk. */
async function externalizeImages(value) {
  if (typeof value === 'string') {
    const m = /^data:(image\/[a-z+.-]+);base64,/i.exec(value);
    if (!m) return value;
    const ext = MEDIA_TYPES[m[1].toLowerCase()];
    if (!ext) return '';
    const buf = Buffer.from(value.slice(m[0].length), 'base64');
    if (buf.length > IMAGE_LIMIT) throw httpError(413, 'تصویر بیش از حد بزرگ است');
    const name = newFileName(ext);
    await fsp.writeFile(path.join(UPLOAD_DIR, name), buf);
    return `/uploads/${name}`;
  }
  if (Array.isArray(value)) return Promise.all(value.map(externalizeImages));
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) out[k] = await externalizeImages(v);
    return out;
  }
  return value;
}

/* ---------- auth ---------- */

const SECRET = (() => {
  if (process.env.SESSION_SECRET) return process.env.SESSION_SECRET;
  const file = path.join(DATA_DIR, '.session-secret');
  try { return fs.readFileSync(file, 'utf8').trim(); } catch {}
  const s = crypto.randomBytes(32).toString('hex');
  fs.writeFileSync(file, s, { mode: 0o600 });
  return s;
})();

function sign(payload) {
  return crypto.createHmac('sha256', SECRET).update(payload).digest('base64url');
}
function makeSession() {
  const payload = Buffer.from(JSON.stringify({ exp: Date.now() + SESSION_DAYS * 864e5 })).toString('base64url');
  return `${payload}.${sign(payload)}`;
}
function safeEqual(a, b) {
  const ha = crypto.createHash('sha256').update(String(a)).digest();
  const hb = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}
function isAdmin(req) {
  const m = /(?:^|;\s*)sid=([^;]+)/.exec(req.headers.cookie || '');
  if (!m) return false;
  const [payload, sig] = m[1].split('.');
  if (!payload || !sig || !safeEqual(sig, sign(payload))) return false;
  try { return JSON.parse(Buffer.from(payload, 'base64url').toString()).exp > Date.now(); } catch { return false; }
}
function sessionCookie(req, value, maxAge) {
  const secure = (req.headers['x-forwarded-proto'] || '').split(',')[0].trim() === 'https' ? '; Secure' : '';
  return `sid=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${secure}`;
}

/* Simple in-memory rate limiter: `limit` hits per `windowMs` per key. */
const hits = new Map();
function rateLimited(key, limit, windowMs) {
  const now = Date.now();
  const list = (hits.get(key) || []).filter(t => now - t < windowMs);
  list.push(now);
  hits.set(key, list);
  return list.length > limit;
}
setInterval(() => {
  const now = Date.now();
  for (const [k, list] of hits) if (!list.some(t => now - t < 3600e3)) hits.delete(k);
}, 600e3).unref();

function clientIp(req) {
  return (req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.socket.remoteAddress || '';
}

/* ---------- http helpers ---------- */

function httpError(status, message) {
  const e = new Error(message);
  e.status = status;
  return e;
}

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'X-Frame-Options': 'SAMEORIGIN',
  'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' blob:; font-src 'self'; connect-src 'self'; frame-ancestors 'self'; base-uri 'self'; form-action 'self'",
};

function send(res, status, body, headers = {}) {
  res.writeHead(status, { ...SECURITY_HEADERS, ...headers });
  res.end(body);
}
function sendJson(res, status, obj, headers = {}) {
  send(res, status, JSON.stringify(obj), { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...headers });
}

async function readBody(req, limit) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > limit) throw httpError(413, 'حجم درخواست بیش از حد مجاز است');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}
async function readJson(req) {
  if (!/^application\/json\b/i.test(req.headers['content-type'] || '')) throw httpError(415, 'Expected JSON');
  try { return JSON.parse((await readBody(req, JSON_LIMIT)).toString('utf8') || 'null'); }
  catch (e) { throw e.status ? e : httpError(400, 'Invalid JSON'); }
}

/*
 * Cross-site request protection: the session cookie is SameSite=Lax, admin JSON
 * endpoints require Content-Type: application/json and uploads require a custom
 * header, so a foreign page can neither send the cookie nor skip CORS preflight.
 */

function requireAdmin(req) {
  if (!isAdmin(req)) throw httpError(401, 'ابتدا وارد شوید');
}

function str(v, max) {
  return typeof v === 'string' ? v.trim().slice(0, max) : '';
}
function idOf(raw) {
  const s = decodeURIComponent(raw);
  if (!/^[\w.-]{1,64}$/.test(s)) throw httpError(400, 'Bad id');
  return /^\d+$/.test(s) ? Number(s) : s;
}
function sameId(a, b) { return String(a) === String(b); }

/* ---------- API ---------- */

function publicData(admin) {
  const out = {
    admin,
    settings: db.settings,
    books: db.books, films: db.films, articles: db.articles, psychoHistory: db.psychoHistory,
    workshops: db.workshops,
    grief: admin ? db.grief : db.grief.filter(g => g.replied),
  };
  if (admin) out.registrations = db.registrations;
  return out;
}

async function handleApi(req, res, url) {
  const method = req.method;
  const parts = url.pathname.split('/').filter(Boolean).slice(1); // drop "api"

  if (method === 'GET' && parts[0] === 'data' && parts.length === 1) {
    return sendJson(res, 200, publicData(isAdmin(req)));
  }

  if (method === 'POST' && parts[0] === 'login') {
    if (rateLimited('login:' + clientIp(req), 10, 15 * 60e3)) throw httpError(429, 'تلاش بیش از حد؛ ۱۵ دقیقه دیگر دوباره امتحان کنید');
    const body = await readJson(req) || {};
    if (!ADMIN_EMAIL || !ADMIN_PASSWORD) throw httpError(503, 'ورود مدیر هنوز روی سرور تنظیم نشده است');
    const okEmail = safeEqual(str(body.email, 200).toLowerCase(), ADMIN_EMAIL);
    const okPass = safeEqual(typeof body.password === 'string' ? body.password : '', ADMIN_PASSWORD);
    if (!(okEmail && okPass)) throw httpError(401, 'ایمیل یا رمز عبور اشتباه است');
    return sendJson(res, 200, { ok: true }, { 'Set-Cookie': sessionCookie(req, makeSession(), SESSION_DAYS * 86400) });
  }

  if (method === 'POST' && parts[0] === 'logout') {
    return sendJson(res, 200, { ok: true }, { 'Set-Cookie': sessionCookie(req, '', 0) });
  }

  // Public: share a grief experience (hidden until the admin replies).
  if (method === 'POST' && parts[0] === 'grief' && parts.length === 1) {
    if (rateLimited('post:' + clientIp(req), 20, 10 * 60e3)) throw httpError(429, 'تعداد ارسال‌ها زیاد است؛ کمی بعد دوباره امتحان کنید');
    const body = await readJson(req) || {};
    const text = str(body.text, 5000);
    if (!text) throw httpError(400, 'متن را بنویسید');
    const g = { id: Date.now(), name: str(body.name, 100) || 'ناشناس', text, reply: '', replied: false, showPending: false, createdAt: new Date().toISOString() };
    db.grief.push(g);
    await persist();
    return sendJson(res, 201, { ok: true });
  }

  // Workshop registrations: public create, admin update/delete.
  if (parts[0] === 'workshops' && parts[2] === 'registrations') {
    const wid = idOf(parts[1]);
    const w = db.workshops.find(x => sameId(x.id, wid));
    if (!w) throw httpError(404, 'کارگاه پیدا نشد');
    const key = String(w.id);
    const list = db.registrations[key] || (db.registrations[key] = []);

    if (method === 'POST' && parts.length === 3) {
      if (rateLimited('post:' + clientIp(req), 20, 10 * 60e3)) throw httpError(429, 'تعداد ارسال‌ها زیاد است؛ کمی بعد دوباره امتحان کنید');
      if (w.regOpen === false || w.offlineEnabled) throw httpError(400, 'ثبت‌نام این کارگاه بسته است');
      const body = await readJson(req) || {};
      const name = str(body.name, 200), email = str(body.email, 200), phone = str(body.phone, 50);
      if (!name || !email || !phone) throw httpError(400, 'نام، ایمیل و شماره تلفن الزامی است');
      const answers = (Array.isArray(body.answers) ? body.answers : []).slice(0, 50)
        .map(a => ({ q: str(a && a.q, 500), a: str(a && a.a, 5000) }));
      const r = { id: Date.now(), name, email, phone, answers, status: 'pending', sessionLink: '', sessionInfo: '', createdAt: new Date().toISOString() };
      list.push(r);
      await persist();
      return sendJson(res, 201, { ok: true });
    }

    requireAdmin(req);
    const rid = idOf(parts[3] || '');
    const r = list.find(x => sameId(x.id, rid));
    if (!r) throw httpError(404, 'ثبت‌نام پیدا نشد');
    if (method === 'PUT') {
      const body = await readJson(req) || {};
      if (body.status !== undefined) {
        if (!REG_STATUSES.has(body.status)) throw httpError(400, 'Bad status');
        r.status = body.status;
      }
      if (body.sessionLink !== undefined) r.sessionLink = str(body.sessionLink, 1000);
      if (body.sessionInfo !== undefined) r.sessionInfo = str(body.sessionInfo, 5000);
      await persist();
      return sendJson(res, 200, r);
    }
    if (method === 'DELETE') {
      db.registrations[key] = list.filter(x => x !== r);
      await persist();
      return sendJson(res, 200, { ok: true });
    }
  }

  // Admin: create/update/delete content items.
  if (parts[0] === 'items' && parts.length === 3 && CONTENT_COLS.includes(parts[1])) {
    requireAdmin(req);
    const col = parts[1], id = idOf(parts[2]);
    const arr = db[col];
    if (method === 'PUT') {
      const body = await readJson(req);
      if (!body || typeof body !== 'object' || Array.isArray(body)) throw httpError(400, 'Bad item');
      delete body.registrations;
      const item = await externalizeImages({ ...body, id });
      const i = arr.findIndex(x => sameId(x.id, id));
      if (i >= 0) arr[i] = item;
      else if (PREPEND_COLS.has(col)) arr.unshift(item);
      else arr.push(item);
      await persist();
      return sendJson(res, 200, item);
    }
    if (method === 'DELETE') {
      db[col] = arr.filter(x => !sameId(x.id, id));
      if (col === 'workshops') delete db.registrations[String(id)];
      await persist();
      return sendJson(res, 200, { ok: true });
    }
  }

  if (method === 'PUT' && parts[0] === 'settings' && parts.length === 1) {
    requireAdmin(req);
    const body = await readJson(req);
    if (!body || typeof body !== 'object' || Array.isArray(body)) throw httpError(400, 'Bad settings');
    db.settings = await externalizeImages(body);
    await persist();
    return sendJson(res, 200, db.settings);
  }

  // Admin: upload one raw file (image or video). Body is the file itself.
  if (method === 'POST' && parts[0] === 'upload' && parts.length === 1) {
    requireAdmin(req);
    if (req.headers['x-requested-with'] !== 'upload') throw httpError(400, 'Missing header');
    const type = (req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
    const ext = MEDIA_TYPES[type];
    if (!ext) throw httpError(415, 'نوع فایل پشتیبانی نمی‌شود');
    const declared = Number(req.headers['content-length']);
    if (declared > UPLOAD_LIMIT) throw httpError(413, 'فایل بیش از حد بزرگ است');
    const name = newFileName(ext);
    const dest = path.join(UPLOAD_DIR, name);
    let size = 0;
    try {
      await pipeline(req, async function* (source) {
        for await (const chunk of source) {
          size += chunk.length;
          if (size > UPLOAD_LIMIT) throw httpError(413, 'فایل بیش از حد بزرگ است');
          yield chunk;
        }
      }, fs.createWriteStream(dest));
    } catch (e) {
      await fsp.rm(dest, { force: true });
      throw e;
    }
    return sendJson(res, 201, { url: `/uploads/${name}` });
  }

  throw httpError(404, 'Not found');
}

/* ---------- static files ---------- */

async function serveFile(req, res, file, cacheControl) {
  let stat;
  try { stat = await fsp.stat(file); } catch { return send(res, 404, 'Not found', { 'Content-Type': 'text/plain; charset=utf-8' }); }
  if (!stat.isFile()) return send(res, 404, 'Not found', { 'Content-Type': 'text/plain; charset=utf-8' });
  const ext = path.extname(file).slice(1).toLowerCase();
  const headers = {
    'Content-Type': EXT_TYPES[ext] || 'application/octet-stream',
    'Cache-Control': cacheControl,
    'Accept-Ranges': 'bytes',
    'Last-Modified': stat.mtime.toUTCString(),
  };
  const range = /^bytes=(\d*)-(\d*)$/.exec(req.headers.range || '');
  let start = 0, end = stat.size - 1, status = 200;
  if (range && (range[1] || range[2])) {
    if (range[1]) { start = Number(range[1]); if (range[2]) end = Math.min(Number(range[2]), end); }
    else start = Math.max(0, stat.size - Number(range[2]));
    if (start > end || start >= stat.size) {
      return send(res, 416, '', { 'Content-Range': `bytes */${stat.size}` });
    }
    status = 206;
    headers['Content-Range'] = `bytes ${start}-${end}/${stat.size}`;
  }
  headers['Content-Length'] = end - start + 1;
  res.writeHead(status, { ...SECURITY_HEADERS, ...headers });
  if (req.method === 'HEAD') return res.end();
  fs.createReadStream(file, { start, end }).on('error', () => res.destroy()).pipe(res);
}

async function handleStatic(req, res, url) {
  let p;
  try { p = decodeURIComponent(url.pathname); } catch { return send(res, 400, 'Bad request'); }
  if (p.startsWith('/uploads/')) {
    const name = p.slice('/uploads/'.length);
    if (!/^[\w-]+\.[a-z0-9]+$/.test(name)) return send(res, 404, 'Not found');
    return serveFile(req, res, path.join(UPLOAD_DIR, name), 'public, max-age=31536000, immutable');
  }
  if (p === '/' || p === '/index.html') return serveFile(req, res, path.join(PUBLIC_DIR, 'index.html'), 'no-cache');
  const file = path.join(PUBLIC_DIR, path.normalize(p));
  if (!file.startsWith(PUBLIC_DIR + path.sep)) return send(res, 404, 'Not found');
  const cache = p.startsWith('/fonts/') ? 'public, max-age=31536000, immutable' : 'public, max-age=3600';
  return serveFile(req, res, file, cache);
}

/* ---------- server ---------- */

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  try {
    if (url.pathname.startsWith('/api/')) return await handleApi(req, res, url);
    if (req.method !== 'GET' && req.method !== 'HEAD') throw httpError(405, 'Method not allowed');
    return await handleStatic(req, res, url);
  } catch (e) {
    const status = e.status || 500;
    if (status >= 500) console.error(`[${req.method} ${url.pathname}]`, e);
    if (!res.headersSent) sendJson(res, status, { error: status >= 500 ? 'خطای سرور' : e.message });
    else res.destroy();
  }
});
server.requestTimeout = 0; // large video uploads can take a long time on slow connections

if (require.main === module) {
  server.listen(PORT, () => {
    console.log(`Listening on :${PORT} (data: ${DATA_DIR})`);
    if (!ADMIN_EMAIL || !ADMIN_PASSWORD) console.warn('[auth] ADMIN_EMAIL / ADMIN_PASSWORD are not set: admin login is disabled.');
    else if (ADMIN_PASSWORD.length < 10) console.warn('[auth] ADMIN_PASSWORD is short; use at least 10 characters.');
  });
}

module.exports = { server, db };
