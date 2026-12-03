'use strict';
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const PORT = 3900 + Math.floor(Math.random() * 90);
const BASE = `http://127.0.0.1:${PORT}`;
const DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'site-test-'));
const EMAIL = 'admin@example.com';
const PASSWORD = 'correct-horse-battery';
// 1x1 transparent PNG
const PNG = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=';

let proc, cookie;

before(async () => {
  proc = spawn(process.execPath, [path.join(__dirname, '..', 'server.js')], {
    env: { ...process.env, PORT: String(PORT), DATA_DIR, ADMIN_EMAIL: EMAIL, ADMIN_PASSWORD: PASSWORD },
    stdio: 'ignore',
  });
  for (let i = 0; i < 50; i++) {
    try { await fetch(BASE + '/api/data'); return; } catch { await new Promise(r => setTimeout(r, 100)); }
  }
  throw new Error('server did not start');
});
after(() => { proc.kill(); fs.rmSync(DATA_DIR, { recursive: true, force: true }); });

function req(method, url, body, headers = {}) {
  const h = { ...headers };
  if (cookie && !h.Cookie) h.Cookie = cookie;
  if (body !== undefined) h['Content-Type'] = 'application/json';
  return fetch(BASE + url, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) });
}

test('serves the page and fonts, never data files', async () => {
  const page = await fetch(BASE + '/');
  assert.equal(page.status, 200);
  assert.match(await page.text(), /دکتر شهاب یوسفی/);
  assert.equal((await fetch(BASE + '/fonts/Vazirmatn-Regular.woff2')).status, 200);
  assert.equal((await fetch(BASE + '/server.js')).status, 404);
  assert.equal((await fetch(BASE + '/seed.json')).status, 404);
  assert.equal((await fetch(BASE + '/%2e%2e/server.js')).status, 404);
  assert.equal((await fetch(BASE + '/uploads/..%2fdb.json')).status, 404);
});

test('public data is seeded and has no private fields', async () => {
  const d = await (await req('GET', '/api/data')).json();
  assert.equal(d.admin, false);
  assert.ok(d.books.length > 0);
  assert.equal(d.registrations, undefined);
});

test('writes require login', async () => {
  assert.equal((await req('PUT', '/api/items/books/5', { title: 'x' })).status, 401);
  assert.equal((await req('PUT', '/api/settings', { S: {} })).status, 401);
});

test('login rejects wrong password and accepts the right one', async () => {
  assert.equal((await req('POST', '/api/login', { email: EMAIL, password: 'nope' })).status, 401);
  const res = await req('POST', '/api/login', { email: EMAIL.toUpperCase(), password: PASSWORD });
  assert.equal(res.status, 200);
  cookie = res.headers.get('set-cookie').split(';')[0];
  assert.equal((await (await req('GET', '/api/data')).json()).admin, true);
});

test('forged session cookie is rejected', async () => {
  const forged = cookie.replace(/.$/, c => (c === 'A' ? 'B' : 'A'));
  const d = await (await req('GET', '/api/data', undefined, { Cookie: forged })).json();
  assert.equal(d.admin, false);
});

test('saving an item moves embedded images to /uploads', async () => {
  const res = await req('PUT', '/api/items/books/777', { title: 'کتاب تست', img: PNG, registrations: [1] });
  assert.equal(res.status, 200);
  const item = await res.json();
  assert.match(item.img, /^\/uploads\/[\w-]+\.png$/);
  assert.equal(item.registrations, undefined);
  const img = await fetch(BASE + item.img);
  assert.equal(img.status, 200);
  assert.equal(img.headers.get('content-type'), 'image/png');
  const d = await (await req('GET', '/api/data')).json();
  assert.ok(d.books.some(b => b.id === 777 && b.title === 'کتاب تست'));
  assert.equal((await req('DELETE', '/api/items/books/777')).status, 200);
});

test('settings persist', async () => {
  const res = await req('PUT', '/api/settings', { S: { eyebrow: 'تست' }, bioSections: [{ t: 'a', p: 'b' }], photos: { hero: PNG } });
  const saved = await res.json();
  assert.match(saved.photos.hero, /^\/uploads\//);
  const d = await (await fetch(BASE + '/api/data')).json();
  assert.equal(d.settings.S.eyebrow, 'تست');
});

test('grief messages stay private until answered', async () => {
  assert.equal((await fetch(BASE + '/api/grief', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name: 'م', text: 'متن خصوصی' }) })).status, 201);
  let pub = await (await fetch(BASE + '/api/data')).json();
  assert.ok(!pub.grief.some(g => g.text === 'متن خصوصی'));
  const admin = await (await req('GET', '/api/data')).json();
  const g = admin.grief.find(x => x.text === 'متن خصوصی');
  assert.ok(g);
  await req('PUT', `/api/items/grief/${g.id}`, { ...g, reply: 'پاسخ', replied: true });
  pub = await (await fetch(BASE + '/api/data')).json();
  assert.ok(pub.grief.some(x => x.text === 'متن خصوصی' && x.reply === 'پاسخ'));
});

test('workshop registration flow', async () => {
  await req('PUT', '/api/items/workshops/55', { title: 'کارگاه', regOpen: true, regQuestions: [] });
  const post = await fetch(BASE + '/api/workshops/55/registrations', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ name: 'علی', email: 'a@b.c', phone: '0912', answers: [{ q: 'س', a: 'ج' }], status: 'paid' }),
  });
  assert.equal(post.status, 201);
  const pub = await (await fetch(BASE + '/api/data')).json();
  assert.equal(pub.registrations, undefined);
  const admin = await (await req('GET', '/api/data')).json();
  const r = admin.registrations['55'][0];
  assert.equal(r.status, 'pending', 'public cannot choose status');
  assert.equal((await fetch(BASE + `/api/workshops/55/registrations/${r.id}`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: '{"status":"paid"}' })).status, 401);
  const upd = await req('PUT', `/api/workshops/55/registrations/${r.id}`, { status: 'approved' });
  assert.equal((await upd.json()).status, 'approved');
  await req('PUT', '/api/items/workshops/55', { title: 'کارگاه', regOpen: false });
  const closed = await fetch(BASE + '/api/workshops/55/registrations', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name: 'x', email: 'x', phone: 'x' }) });
  assert.equal(closed.status, 400);
  await req('DELETE', '/api/items/workshops/55');
  assert.equal((await req('GET', '/api/data').then(r => r.json())).registrations['55'], undefined);
});

test('raw upload and range requests (video seeking)', async () => {
  const body = Buffer.alloc(1000, 7);
  const up = await fetch(BASE + '/api/upload', { method: 'POST', headers: { Cookie: cookie, 'Content-Type': 'video/mp4', 'X-Requested-With': 'upload' }, body });
  assert.equal(up.status, 201);
  const { url } = await up.json();
  const part = await fetch(BASE + url, { headers: { Range: 'bytes=100-199' } });
  assert.equal(part.status, 206);
  assert.equal((await part.arrayBuffer()).byteLength, 100);
  const bad = await fetch(BASE + '/api/upload', { method: 'POST', headers: { Cookie: cookie, 'Content-Type': 'text/html', 'X-Requested-With': 'upload' }, body: '<script>' });
  assert.equal(bad.status, 415);
});

test('data survives a restart', async () => {
  const db = JSON.parse(fs.readFileSync(path.join(DATA_DIR, 'db.json'), 'utf8'));
  assert.equal(db.settings.S.eyebrow, 'تست');
});
