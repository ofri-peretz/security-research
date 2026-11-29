import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import * as E from './lib/engagement.mjs';
import * as C from './lib/capture.mjs';

let server;
let port;
let seen;
const homes = [];

before(async () => {
  server = http.createServer((req, res) => {
    seen = req.headers;
    if (req.url.startsWith('/bin')) {
      res.setHeader('X-Session-Id', 'respsecret');
      res.end(Buffer.from([0xff, 0xfe, 0x00, 0x80]));
      return;
    }
    res.setHeader('Set-Cookie', 'sid=abc123; HttpOnly');
    res.setHeader('X-Auth-Token', 'resptoken');
    res.end('hello');
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  port = server.address().port;
});
after(async () => {
  await new Promise((r) => server.close(r));
  for (const h of homes) fs.rmSync(h, { recursive: true, force: true });
});

function workspace({ signed = true, hosts = [`127.0.0.1:${port}`] } = {}) {
  const h = fs.mkdtempSync(path.join(os.tmpdir(), 'cap-'));
  homes.push(h);
  const dir = E.createWorkspace({
    slug: 'acme',
    client: 'Acme',
    tester: 'T',
    today: '2026-12-01',
    h,
  });
  const f = path.join(dir, 'engagement.json');
  const e = JSON.parse(fs.readFileSync(f, 'utf8'));
  e.scope = { hosts };
  e.authorization = signed
    ? { signed: true, date: '2026-12-01', by: 'Client CISO' }
    : { signed: false, date: '', by: '' };
  fs.writeFileSync(f, JSON.stringify(e));
  return { h, dir };
}
const url = () => `http://127.0.0.1:${port}/x`;
const cap = (h, id = 'M-01', extra = {}) =>
  C.capture({ slug: 'acme', id, method: 'GET', url: url(), h, ...extra });

test('a host outside scope.hosts is refused and nothing is written', async () => {
  const { h, dir } = workspace({ hosts: ['api.example.com'] });
  await assert.rejects(cap(h), /not in scope/);
  assert.equal(fs.readdirSync(path.join(dir, 'evidence')).length, 0);
});

test('unsigned authorization is refused', async () => {
  const { h } = workspace({ signed: false });
  await assert.rejects(cap(h), /not signed/);
});

test('the template starts unsigned with no hosts', () => {
  const t = JSON.parse(
    fs.readFileSync(
      path.join(
        import.meta.dirname,
        '..',
        'report/templates/saas-engagement.json',
      ),
      'utf8',
    ),
  );
  assert.equal(t.authorization.signed, false);
  assert.deepEqual(t.scope.hosts, []);
});

test('Authorization, Cookie and Set-Cookie are hashed in the entry but still sent', async () => {
  const { h } = workspace();
  const { entry, file } = await cap(h, 'M-01', {
    headers: [
      'Authorization: Bearer s3cret',
      'Cookie: sid=topsecret',
      'X-A: 1',
    ],
  });
  assert.equal(seen.authorization, 'Bearer s3cret');
  const text = fs.readFileSync(file, 'utf8');
  for (const s of ['s3cret', 'topsecret', 'abc123'])
    assert.ok(!text.includes(s));
  assert.match(entry.request.headers.authorization, /^sha256:[0-9a-f]{64}$/);
  assert.match(entry.request.headers.cookie, /^sha256:[0-9a-f]{64}$/);
  assert.match(entry.response.headers['set-cookie'], /^sha256:[0-9a-f]{64}$/);
  assert.equal(entry.request.headers['x-a'], '1');
  assert.equal(entry.response.body, 'hello');
});

test('captured entries form a verifiable chain across M-ids', async () => {
  const { h, dir } = workspace();
  const a = await cap(h, 'M-01');
  const b = await cap(h, 'M-01');
  const c = await cap(h, 'M-02');
  assert.equal(a.entry.prev, null);
  assert.equal(b.entry.prev, a.entry.hash);
  assert.equal(c.entry.prev, b.entry.hash);
  assert.equal(C.verifyChain(dir).length, 3);
  assert.deepEqual(E.mergedSarif(dir, 'T').runs, []);
});

test('editing one byte of an earlier entry breaks verification and mergedSarif', async () => {
  const { h, dir } = workspace();
  const a = await cap(h);
  await cap(h);
  fs.writeFileSync(
    a.file,
    fs.readFileSync(a.file, 'utf8').replace('"status": 200', '"status": 201'),
  );
  assert.throws(() => C.verifyChain(dir), /chain broken/);
  assert.throws(() => E.mergedSarif(dir, 'T'), /chain broken/);
});

test('manual entries must cite evidence that is in the chain', async () => {
  const { h, dir } = workspace();
  const { entry } = await cap(h);
  const m = (evidence) => ({
    id: 'M-01',
    title: 't',
    location: 'https://x.test/a',
    detail: 'd',
    evidence,
  });
  const write = (x) =>
    fs.writeFileSync(path.join(dir, 'manual.json'), JSON.stringify([x]));
  write(m(['0'.repeat(64)]));
  assert.throws(() => E.mergedSarif(dir, 'T'), /not in the chain/);
  write(m(['nope']));
  assert.throws(() => E.mergedSarif(dir, 'T'), /64-hex/);
  write(m([entry.hash]));
  assert.equal(E.mergedSarif(dir, 'T').runs.length, 1);
});

const eng = (hosts) => ({
  authorization: { signed: true, date: '2026-12-01', by: 'C' },
  scope: { hosts },
});

test('a bare host only allows the default port; other ports need host:port', () => {
  assert.throws(
    () => C.checkAllowed(eng(['example.com']), 'http://example.com:22/'),
    /not in scope/,
  );
  assert.doesNotThrow(() =>
    C.checkAllowed(eng(['example.com:22']), 'http://example.com:22/'),
  );
  assert.doesNotThrow(() =>
    C.checkAllowed(eng(['example.com']), 'https://example.com/'),
  );
  assert.doesNotThrow(() =>
    C.checkAllowed(eng(['example.com']), 'http://example.com:80/'),
  );
  assert.throws(
    () => C.checkAllowed(eng(['example.com']), 'https://example.com:8443/'),
    /not in scope/,
  );
});

test('secret-looking headers and query params are redacted but sent', async () => {
  const { h } = workspace();
  const { entry, file } = await C.capture({
    slug: 'acme',
    id: 'M-01',
    method: 'GET',
    url: `${url()}?api_key=k3y&q=ok`,
    headers: ['X-Api-Key: ak-secret', 'X-Auth-Token: at-secret'],
    h,
  });
  assert.equal(seen['x-api-key'], 'ak-secret');
  const text = fs.readFileSync(file, 'utf8');
  for (const s of ['ak-secret', 'at-secret', 'k3y', 'resptoken'])
    assert.ok(!text.includes(s), s);
  assert.match(entry.request.headers['x-api-key'], /^sha256:[0-9a-f]{64}$/);
  assert.match(entry.request.headers['x-auth-token'], /^sha256:[0-9a-f]{64}$/);
  assert.match(entry.response.headers['x-auth-token'], /^sha256:[0-9a-f]{64}$/);
  const u = new URL(entry.request.url);
  assert.match(u.searchParams.get('api_key'), /^sha256:[0-9a-f]{64}$/);
  assert.equal(u.searchParams.get('q'), 'ok');
});

test('a body that is not UTF-8 is stored as base64 and its hash round-trips', async () => {
  const { h, dir } = workspace();
  const { entry, file } = await C.capture({
    slug: 'acme',
    id: 'M-01',
    method: 'GET',
    url: `http://127.0.0.1:${port}/bin`,
    h,
  });
  assert.equal(entry.response.encoding, 'base64');
  assert.deepEqual(
    [...Buffer.from(entry.response.body, 'base64')],
    [0xff, 0xfe, 0x00, 0x80],
  );
  assert.match(entry.response.headers['x-session-id'], /^sha256:/);
  assert.equal(JSON.parse(fs.readFileSync(file, 'utf8')).hash, entry.hash);
  assert.equal(C.verifyChain(dir).length, 1);
  const t = await cap(h);
  assert.equal(t.entry.response.encoding, undefined);
});

async function three() {
  const { h, dir } = workspace();
  const a = await cap(h, 'M-01');
  const b = await cap(h, 'M-01');
  const c = await cap(h, 'M-02');
  return { dir, a, b, c };
}

test('tail truncation is caught when the recorded head is given', async () => {
  const { dir, b, c } = await three();
  assert.equal(C.verifyChain(dir, { head: c.entry.hash }).length, 3);
  fs.rmSync(c.file);
  assert.equal(C.verifyChain(dir).length, 2);
  assert.throws(
    () => C.verifyChain(dir, { head: c.entry.hash }),
    /head .* does not match/,
  );
  assert.equal(C.verifyChain(dir, { head: b.entry.hash }).length, 2);
});

test('swapping two entries between their files is caught', async () => {
  const { dir, a, b } = await three();
  const ta = fs.readFileSync(a.file, 'utf8');
  fs.writeFileSync(a.file, fs.readFileSync(b.file, 'utf8'));
  fs.writeFileSync(b.file, ta);
  assert.throws(() => C.verifyChain(dir), /chain broken/);
});

test('moving an entry to another filename index or directory is caught', async () => {
  const { dir, a, b, c } = await three();
  // seq 2 stored as 5.json in its own directory
  fs.renameSync(b.file, path.join(path.dirname(b.file), '5.json'));
  assert.throws(() => C.verifyChain(dir), /filename|index/);
  fs.renameSync(path.join(path.dirname(b.file), '5.json'), b.file);
  assert.equal(C.verifyChain(dir).length, 3);
  // entry M-02 moved under M-01
  fs.mkdirSync(path.join(dir, 'evidence', 'M-01'), { recursive: true });
  fs.renameSync(c.file, path.join(dir, 'evidence', 'M-01', '3.json'));
  assert.throws(() => C.verifyChain(dir), /directory|id/);
  void a;
});

test('editing prev (with the hash recomputed) is caught', async () => {
  const { dir, b } = await three();
  const e = JSON.parse(fs.readFileSync(b.file, 'utf8'));
  e.prev = '0'.repeat(64);
  e.hash = C.entryHash(e);
  fs.writeFileSync(b.file, JSON.stringify(e));
  assert.throws(() => C.verifyChain(dir), /prev/);
});

test('a capture racing for a position already claimed fails and writes nothing', async () => {
  const { h, dir } = workspace();
  await cap(h);
  // another capture has claimed seq 2 but not finished
  fs.writeFileSync(path.join(dir, 'evidence', '.claim-2'), '');
  await assert.rejects(cap(h), /EEXIST/);
  assert.equal(C.verifyChain(dir).length, 1);
});
