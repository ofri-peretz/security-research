#!/usr/bin/env node
// Weekly standards reconciler: re-fetches MITRE CWE (OWASP Top 10 + CWE Top 25 views) and NVD
// (CWE, CVSS, status of every CVE we claim), regenerates docs/standards/mapping.{md,json}, then
// files one issue per (repo, kind) of finding on the repo that owns the fix.
//   node scripts/reconcile-standards.mjs [--dry-run] [--offline]
// --offline skips both downloads (rebuild + issues from committed data). --dry-run prints the
// issues instead of filing them. GH_TOKEN must write issues on the target repos; when it cannot,
// the issue goes to security-research instead, naming the repo it is for.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const ROOT = path.join(import.meta.dirname, '..');
const CVES = path.join(ROOT, 'report', 'data', 'cves.json');
const dry = process.argv.includes('--dry-run');
const offline = process.argv.includes('--offline');
const run = (cmd, args, opts = {}) =>
  execFileSync(cmd, args, { encoding: 'utf8', ...opts });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function refreshCwe() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cwe-'));
  const zip = path.join(dir, 'cwec.zip');
  const res = await fetch('https://cwe.mitre.org/data/xml/cwec_latest.xml.zip');
  if (!res.ok) throw new Error(`MITRE CWE download: HTTP ${res.status}`);
  fs.writeFileSync(zip, Buffer.from(await res.arrayBuffer()));
  run('unzip', ['-q', '-o', zip, '-d', dir]);
  const xml = fs.readdirSync(dir).find((f) => f.endsWith('.xml'));
  if (!xml) throw new Error('MITRE zip held no .xml');
  console.log(
    run('node', [
      path.join(ROOT, 'report', 'build-cwe.mjs'),
      path.join(dir, xml),
    ]).trim(),
  );
}

// NVD API 2.0 -> { cwes, cvss: {version, vector, score, severity}, status, published } or null.
export function nvdFact(json) {
  const cve = json?.vulnerabilities?.[0]?.cve;
  if (!cve) return null;
  const cwes = [
    ...new Set(
      (cve.weaknesses ?? [])
        .flatMap((w) => w.description.map((d) => d.value))
        .filter((v) => /^CWE-\d+$/.test(v)),
    ),
  ].sort();
  let cvss = null;
  for (const key of [
    'cvssMetricV40',
    'cvssMetricV31',
    'cvssMetricV30',
    'cvssMetricV2',
  ]) {
    const list = cve.metrics?.[key] ?? [];
    const m = list.find((x) => x.type === 'Primary') ?? list[0];
    if (!m) continue;
    const d = m.cvssData;
    cvss = {
      version: d.version,
      vector: d.vectorString,
      score: d.baseScore,
      severity: d.baseSeverity ?? m.baseSeverity,
    };
    break;
  }
  return {
    cwes,
    cvss,
    status: cve.vulnStatus,
    published: cve.published?.slice(0, 10),
  };
}

async function refreshNvd() {
  const data = JSON.parse(fs.readFileSync(CVES, 'utf8'));
  const ids = [...new Set(data.claims.map((c) => c.cve))].sort();
  const key = process.env.NVD_API_KEY;
  const today = new Date().toISOString().slice(0, 10);
  for (const id of ids) {
    const res = await fetch(
      `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(id)}`,
      {
        headers: key ? { apiKey: key } : {},
      },
    );
    // NVD answers 404 for an unknown id; anything else non-OK is transient, so keep the old fact.
    const fact =
      res.status === 404
        ? null
        : res.ok
          ? nvdFact(await res.json())
          : undefined;

    const old = data.nvd[id];
    if (fact === undefined)
      console.warn(`NVD ${id}: HTTP ${res.status}, kept previous`);
    else if (fact === null)
      data.nvd[id] = null; // eslint-disable-line secure-coding/detect-object-injection -- as above
    else {
      const { fetched: _fetched, ...prev } = old ?? {};
      // Only a changed fact moves `fetched`, so a quiet week leaves the repo untouched.
      // eslint-disable-next-line secure-coding/detect-object-injection -- as above
      data.nvd[id] =
        JSON.stringify(prev) === JSON.stringify(fact)
          ? old
          : { ...fact, fetched: today };
    }
    await sleep(key ? 700 : 6500); // NVD: 5 req/30s without a key, 50 with one.
  }
  fs.writeFileSync(CVES, JSON.stringify(data, null, 2) + '\n');
  console.log(`NVD: ${ids.length} CVEs checked`);
}

function canWrite(repo) {
  try {
    return (
      JSON.parse(run('gh', ['api', `repos/${repo}`, '--jq', '.permissions']))
        .push === true
    );
  } catch {
    return false;
  }
}

function file(issues, { SELF_REPO, KINDS }) {
  const writable = new Map();
  const titles = new Set();
  for (const i of issues) {
    if (!writable.has(i.repo)) writable.set(i.repo, canWrite(i.repo));
    const repo = writable.get(i.repo) ? i.repo : SELF_REPO;
    const title = repo === i.repo ? i.title : `${i.title} (${i.repo})`;
    titles.add(`${repo}\0${title}`);
    const body =
      repo === i.repo
        ? i.body
        : `For **${i.repo}** (this token cannot open issues there).\n\n${i.body}`;
    upsert(repo, title, body);
  }
  // Close issues whose list went empty: every title this reconciler owns, on every repo it touched.
  const owned = Object.values(KINDS).map((k) => `standards: ${k}`);
  for (const repo of new Set([
    SELF_REPO,
    ...[...writable].filter(([, w]) => w).map(([r]) => r),
  ]))
    for (const open of list(repo))
      if (
        owned.some((t) => open.title.startsWith(t)) &&
        !titles.has(`${repo}\0${open.title}`)
      ) {
        console.log(`close ${repo}#${open.number} ${open.title}`);
        if (!dry)
          run('gh', [
            'issue',
            'close',
            String(open.number),
            '-R',
            repo,
            '-c',
            'Nothing left on this list as of the latest reconcile.',
          ]);
      }
}

const list = (repo) =>
  JSON.parse(
    run('gh', [
      'issue',
      'list',
      '-R',
      repo,
      '--state',
      'open',
      '--search',
      'standards: in:title',
      '--json',
      'number,title,body',
      '-L',
      '100',
    ]),
  );

function upsert(repo, title, body) {
  const hit = list(repo).find((i) => i.title === title);
  if (hit?.body.trim() === body.trim())
    return console.log(`same  ${repo}#${hit.number} ${title}`);
  console.log(
    `${hit ? `edit  ${repo}#${hit.number}` : `open  ${repo}`} ${title}`,
  );
  if (dry) return;
  const args = hit
    ? ['issue', 'edit', String(hit.number), '-R', repo, '--body-file', '-']
    : ['issue', 'create', '-R', repo, '-t', title, '--body-file', '-'];
  run('gh', args, { input: body });
}

if (import.meta.main) {
  if (!offline) {
    await refreshCwe();
    await refreshNvd();
  }
  console.log(
    run('node', [path.join(ROOT, 'report', 'build-mapping.mjs')]).trim(),
  );
  // Imported after the rewrite so validate.mjs reads the fresh cwe.json.
  const m = await import('../report/mapping.mjs');
  const found = m.findings(await m.loadRules(), m.loadCves());
  const issues = m.issues(found);
  for (const i of issues)
    console.log(`${i.repo} ${i.kind} ${i.body.split('\n- [ ]').length - 1}`);
  if (dry)
    for (const i of issues)
      process.stdout.write(`\n## ${i.repo}: ${i.title}\n${i.body}\n`);
  file(issues, m);
}
