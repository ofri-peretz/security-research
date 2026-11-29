// Evidence capture: one HTTP request, recorded as a link in a hash chain under
// <client dir>/evidence/<M-id>/<n>.json. See docs/specs/2026-11-29-evidence-capture.md.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { clientDir } from './engagement.mjs';
import { home } from './findings.mjs';

const MAX_BODY = 1024 * 1024;
const SECRET_HEADERS = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
]);
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');

function canonical(v) {
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`;
  if (v && typeof v === 'object')
    return `{${Object.keys(v)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`)
      .join(',')}}`;
  return JSON.stringify(v ?? null);
}

export function entryHash(entry) {
  const { hash: _hash, ...rest } = entry;
  return sha(canonical(rest));
}

export function redactHeaders(pairs) {
  const out = new Map();
  for (const [k, v] of pairs) {
    const name = k.toLowerCase();
    const value = SECRET_HEADERS.has(name) ? `sha256:${sha(v)}` : v;
    out.set(name, out.has(name) ? [].concat(out.get(name), value) : value);
  }
  return Object.fromEntries(out);
}

/** Reads and verifies the whole chain. Throws on any break. Returns entries ordered by seq. */
export function verifyChain(dir) {
  const root = path.join(dir, 'evidence');
  const entries = [];
  if (fs.existsSync(root))
    for (const id of fs.readdirSync(root))
      for (const f of fs.readdirSync(path.join(root, id)))
        if (f.endsWith('.json')) {
          const file = path.join(root, id, f);
          try {
            entries.push({
              file,
              e: JSON.parse(fs.readFileSync(file, 'utf8')),
            });
          } catch {
            throw new Error(`evidence chain broken: ${file} is not valid JSON`);
          }
        }
  entries.sort((a, b) => a.e.seq - b.e.seq);
  let prev = null;
  entries.forEach(({ file, e }, i) => {
    const bad = (why) => {
      throw new Error(`evidence chain broken at ${file}: ${why}`);
    };
    if (e.seq !== i + 1) bad(`expected seq ${i + 1}, found ${e.seq}`);
    if (entryHash(e) !== e.hash) bad('content does not match its hash');
    if (e.prev !== prev) bad('prev does not match the previous entry');
    prev = e.hash;
  });
  return entries.map(({ e }) => e);
}

/** Throws unless the engagement is authorized and the URL's host is listed in scope.hosts. */
export function checkAllowed(engagement, url) {
  const a = engagement.authorization;
  if (a?.signed !== true || !a.date || !a.by)
    throw new Error(
      'refused: engagement.json authorization is not signed (needs signed: true, date, by)',
    );
  const u = new URL(url);
  if (u.protocol !== 'http:' && u.protocol !== 'https:')
    throw new Error(`refused: only http and https, not ${u.protocol}`);
  const hosts = engagement.scope?.hosts;
  if (
    !Array.isArray(hosts) ||
    !(hosts.includes(u.hostname) || hosts.includes(u.host))
  )
    throw new Error(`refused: ${u.host} is not in scope.hosts`);
  return u;
}

/** Sends one request and appends it to the chain. Returns { file, entry }. */
export async function capture({
  slug,
  id,
  method,
  url,
  headers = [],
  data,
  h = home(),
}) {
  const dir = clientDir(slug, h);
  if (!/^M-\d{2,}$/.test(id ?? '')) throw new Error('id must look like "M-01"');
  const engagement = JSON.parse(
    fs.readFileSync(path.join(dir, 'engagement.json'), 'utf8'),
  );
  checkAllowed(engagement, url);
  const chain = verifyChain(dir);

  const reqHeaders = headers.map((line) => {
    const i = line.indexOf(':');
    if (i < 1) throw new Error(`header must look like "K: V": ${line}`);
    return [line.slice(0, i).trim(), line.slice(i + 1).trim()];
  });
  const m = method.toUpperCase();
  const res = await fetch(url, {
    method: m,
    headers: reqHeaders,
    body: data === undefined || m === 'GET' || m === 'HEAD' ? undefined : data,
    redirect: 'manual',
  });
  const buf = Buffer.from(await res.arrayBuffer());
  const resPairs = [...res.headers].filter(([k]) => k !== 'set-cookie');
  for (const c of res.headers.getSetCookie()) resPairs.push(['set-cookie', c]);

  const dirM = path.join(dir, 'evidence', id);
  fs.mkdirSync(dirM, { recursive: true, mode: 0o700 });
  const n = fs.readdirSync(dirM).filter((f) => f.endsWith('.json')).length + 1;
  const entry = {
    seq: chain.length + 1,
    id,
    n,
    timestamp: new Date().toISOString(),
    request: {
      method: m,
      url,
      headers: redactHeaders(reqHeaders),
      body: data ?? null,
    },
    response: {
      status: res.status,
      headers: redactHeaders(resPairs),
      body: buf.subarray(0, MAX_BODY).toString('utf8'),
      ...(buf.length > MAX_BODY ? { truncated: true } : {}),
    },
    prev: chain.at(-1)?.hash ?? null,
  };
  entry.hash = entryHash(entry);
  const file = path.join(dirM, `${n}.json`);
  fs.writeFileSync(file, JSON.stringify(entry, null, 2) + '\n', {
    mode: 0o600,
    flag: 'wx',
  });
  return { file, entry };
}
