// Evidence capture: one HTTP request, recorded as a link in a hash chain under
// <client dir>/evidence/<M-id>/<n>.json. See docs/specs/2026-11-29-evidence-capture.md.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { clientDir } from './engagement.mjs';
import { home } from './findings.mjs';

const MAX_BODY = 1024 * 1024;
const SECRET_NAME = /auth|token|api[-_]?key|secret|session|csrf|cookie/i;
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
    const value = SECRET_NAME.test(name) ? `sha256:${sha(v)}` : v;
    out.set(name, out.has(name) ? [].concat(out.get(name), value) : value);
  }
  return Object.fromEntries(out);
}

export function redactUrl(url) {
  const u = new URL(url);
  for (const [k, v] of Array.from(u.searchParams))
    if (SECRET_NAME.test(k)) u.searchParams.set(k, `sha256:${sha(v)}`);
  return u.href === new URL(url).href ? url : u.href;
}

/**
 * Reads and verifies the whole chain. Throws on any break. Returns entries ordered by seq.
 * With { head }, also throws unless the newest entry's hash equals it (catches tail truncation).
 */
export function verifyChain(dir, { head } = {}) {
  const root = path.join(dir, 'evidence');
  const entries = [];
  if (fs.existsSync(root))
    for (const id of fs.readdirSync(root))
      if (fs.statSync(path.join(root, id)).isDirectory())
        for (const f of fs.readdirSync(path.join(root, id)))
          if (f.endsWith('.json')) {
            const file = path.join(root, id, f);
            try {
              entries.push({
                file,
                id,
                index: Number(f.slice(0, -5)),
                e: JSON.parse(fs.readFileSync(file, 'utf8')),
              });
            } catch {
              throw new Error(
                `evidence chain broken: ${file} is not valid JSON`,
              );
            }
          }
  entries.sort((a, b) => a.e.seq - b.e.seq);
  let prev = null;
  entries.forEach(({ file, id, index, e }, i) => {
    const bad = (why) => {
      throw new Error(`evidence chain broken at ${file}: ${why}`);
    };
    if (e.seq !== i + 1) bad(`expected seq ${i + 1}, found ${e.seq}`);
    if (index !== e.seq)
      bad(`seq ${e.seq} does not match its filename index ${index}`);
    if (e.id !== id) bad(`entry id ${e.id} does not match its directory ${id}`);
    if (entryHash(e) !== e.hash) bad('content does not match its hash');
    if (e.prev !== prev) bad('prev does not match the previous entry');
    prev = e.hash;
  });
  if (head !== undefined && (entries.at(-1)?.e.hash ?? null) !== head)
    throw new Error(
      `evidence chain head ${entries.at(-1)?.e.hash ?? 'none'} does not match the expected head ${head}`,
    );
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
  // A bare host allows only the scheme's default port; any other port needs "host:port".
  const defaultPort = u.protocol === 'https:' ? '443' : '80';
  const ok =
    Array.isArray(hosts) &&
    (hosts.includes(`${u.hostname}:${u.port || defaultPort}`) ||
      (!u.port || u.port === defaultPort ? hosts.includes(u.hostname) : false));
  if (!ok) throw new Error(`refused: ${u.host} is not in scope.hosts`);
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
  const chain = verifyChain(dir);
  const buf = Buffer.from(await res.arrayBuffer());
  const resPairs = [...res.headers].filter(([k]) => k !== 'set-cookie');
  for (const c of res.headers.getSetCookie()) resPairs.push(['set-cookie', c]);

  const dirM = path.join(dir, 'evidence', id);
  fs.mkdirSync(dirM, { recursive: true, mode: 0o700 });
  const n = fs.readdirSync(dirM).filter((f) => f.endsWith('.json')).length + 1;
  const seq = chain.length + 1;
  // Claim the position first so a concurrent capture at the same seq fails loudly.
  fs.closeSync(
    fs.openSync(path.join(dir, 'evidence', `.claim-${seq}`), 'wx', 0o600),
  );
  const shown = buf.subarray(0, MAX_BODY);
  const text = shown.toString('utf8');
  const isText = Buffer.from(text, 'utf8').equals(shown);
  const entry = {
    seq,
    id,
    n,
    timestamp: new Date().toISOString(),
    request: {
      method: m,
      url: redactUrl(url),
      headers: redactHeaders(reqHeaders),
      body: data ?? null,
    },
    response: {
      status: res.status,
      headers: redactHeaders(resPairs),
      body: isText ? text : shown.toString('base64'),
      ...(isText ? {} : { encoding: 'base64' }),
      ...(buf.length > MAX_BODY ? { truncated: true } : {}),
    },
    prev: chain.at(-1)?.hash ?? null,
  };
  entry.hash = entryHash(entry);
  const file = path.join(dirM, `${seq}.json`);
  try {
    fs.writeFileSync(file, JSON.stringify(entry, null, 2) + '\n', {
      mode: 0o600,
      flag: 'wx',
    });
  } catch (e) {
    fs.rmSync(path.join(dir, 'evidence', `.claim-${seq}`), { force: true });
    throw e;
  }
  return { file, entry };
}
