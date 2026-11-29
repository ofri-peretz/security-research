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
    res.setHeader('Set-Cookie', 'sid=abc123; HttpOnly');
    res.end('hello');
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  port = server.address().port;
});
after(async () => {
  await new Promise((r) => server.close(r));
  for (const h of homes) fs.rmSync(h, { recursive: true, force: true });
});

function workspace({ signed = true, hosts = ['127.0.0.1'] } = {}) {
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
