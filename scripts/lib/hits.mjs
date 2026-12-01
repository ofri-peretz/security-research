// Hits from a hunt: dedupe against known advisories, then rank for triage and keep precision.
import fs from 'node:fs';
import path from 'node:path';
import { home } from './findings.mjs';
import { readJson, writeJson } from './targets.mjs';

export const hitId = (h) => `${h.rule}@${h.file}:${h.line}`;

/** Our plugins tag messages "🔒 CWE-78 OWASP:A05 CVSS:9.8 | text | HIGH"; keep CWE and CVSS. */
export function hitsFromEslint(results, root) {
  const hits = [];
  for (const r of results)
    for (const m of r.messages) {
      if (!m.ruleId) continue;
      hits.push({
        rule: m.ruleId,
        file: path.relative(root, r.filePath).split(path.sep).join('/'),
        line: m.line,
        level: m.severity === 2 ? 'error' : 'warning',
        cwe: /CWE-\d+/.exec(m.message)?.[0] ?? null,
        cvss: Number(/CVSS:(\d+(?:\.\d+)?)/.exec(m.message)?.[1]) || null,
      });
    }
  return hits;
}

/** The advisories already published for a package, or null when GitHub could not be asked. */
export function fetchAdvisories(pkg, io) {
  try {
    return JSON.parse(
      io.gh([
        'api',
        `/advisories?ecosystem=npm&affects=${encodeURIComponent(pkg)}&per_page=100`,
      ]),
    );
  } catch {
    return null;
  }
}

/** A hit is known when an advisory has its CWE and names its file; `known` holds the GHSA id. */
export function markKnown(hits, advisories) {
  for (const hit of hits) {
    const file = hit.file.replace(/^package\//, '').toLowerCase();
    const base = path.posix.basename(file);
    const adv = (advisories ?? []).find((a) => {
      const text = `${a.summary} ${a.description}`.toLowerCase();
      return (
        hit.cwe &&
        a.cwes?.some((c) => c.cwe_id === hit.cwe) &&
        (text.includes(file) || text.includes(base))
      );
    });
    hit.known = adv ? adv.ghsa_id : false;
  }
  return hits;
}

const ENTRY = /(^|\/)(index|main|server|app|cli)[^/]*\.[cm]?js$|(^|\/)bin\//;
const REQUEST =
  /\b(req|request)\b[\s\S]{0,200}\b(res|response|reply)\b|createServer\(|\.(get|post|put|delete|patch|use|tool|registerTool)\(\s*['"`]|addEventListener\(\s*['"]fetch/;

/** Severity (plugin CVSS, else the rule level), then entry point or request handler, known last. */
export function rankHits(hits, readSrc) {
  const scored = hits.map((h) => {
    const text = readSrc(h.file) ?? '';
    return {
      ...h,
      id: hitId(h),
      severity: h.cvss ?? (h.level === 'error' ? 7 : 4),
      entry: ENTRY.test(h.file),
      request: REQUEST.test(text),
    };
  });
  const reach = (h) => Number(h.entry) + Number(h.request);
  return scored.sort(
    (a, b) =>
      Number(!!a.known) - Number(!!b.known) ||
      b.severity - a.severity ||
      reach(b) - reach(a) ||
      a.id.localeCompare(b.id),
  );
}

/** Writes hits.json for a hunt: hits plus the dedupe result. */
export function writeHits(dir, pkg, hits, io) {
  const advisories = fetchAdvisories(pkg, io);
  markKnown(hits, advisories);
  writeJson(path.join(dir, 'hits.json'), {
    package: pkg,
    advisoriesChecked: advisories !== null,
    hits,
  });
  return { checked: advisories !== null, known: hits.filter((x) => x.known) };
}

/** Ranks a hunt's hits into triage.json, keeping verdicts already recorded. */
export function triage(dir) {
  const { package: pkg, hits } = readJson(
    path.join(dir, 'hits.json'),
    null,
  ) ?? {
    hits: [],
  };
  const file = path.join(dir, 'triage.json');
  const old = new Map(
    (readJson(file, { ranked: [] }).ranked ?? []).map((r) => [r.id, r.verdict]),
  );
  const ranked = rankHits(hits, (f) => {
    try {
      return fs.readFileSync(path.join(dir, 'src', f), 'utf8');
    } catch {
      return null;
    }
  }).map((r) => ({ ...r, verdict: old.get(r.id) ?? null }));
  writeJson(file, { package: pkg, ranked });
  return ranked;
}

/** Per-rule true/false positive counts across every triaged hunt. */
export function precision(h = home()) {
  const root = path.join(h, 'hunts');
  const byRule = new Map();
  for (const d of fs.existsSync(root) ? fs.readdirSync(root) : []) {
    for (const r of readJson(path.join(root, d, 'triage.json'), { ranked: [] })
      .ranked) {
      if (!r.verdict) continue;
      const e = byRule.get(r.rule) ?? { tp: 0, fp: 0 };
      if (r.verdict === 'tp') e.tp++;
      else e.fp++;
      byRule.set(r.rule, e);
    }
  }
  const out = Object.fromEntries(
    [...byRule].map(([rule, e]) => [
      rule,
      { ...e, precision: e.tp / (e.tp + e.fp) },
    ]),
  );
  writeJson(path.join(h, 'precision.json'), out);
  return out;
}

export function recordVerdict(dir, id, verdict, h = home()) {
  if (!['tp', 'fp'].includes(verdict)) throw new Error('verdict is tp or fp');
  const file = path.join(dir, 'triage.json');
  if (!fs.existsSync(file)) triage(dir);
  const t = readJson(file);
  const hit = t.ranked.find((r) => r.id === id);
  if (!hit) throw new Error(`no hit ${id} in ${file}`);
  hit.verdict = verdict;
  writeJson(file, t);
  return precision(h);
}
