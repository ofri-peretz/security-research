// The daily scout: three triggers, each writes to the private queue only.
//   1. a new GHSA in a CWE class we have rules for → queue/scout.json, for a variant hunt
//   2. a new release of a package we hunted       → targets.json, `pkg@latest`
//   3. a new plugin release                        → targets.json, re-hunt every hunted `pkg@version`
// `sr hunt --queue` then works targets.json; huntOne keeps the previous SARIF to diff against.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { home, REPO } from './findings.mjs';
import { queueFile, readJson, writeJson } from './targets.mjs';

const DAY = 86400000;

// Walks up from the package's entry file, so it works under npx too, where dependencies sit
// beside this package rather than inside it.
export function installedVersion(name) {
  let dir = path.dirname(new URL(import.meta.resolve(name)).pathname);
  for (; dir !== path.dirname(dir); dir = path.dirname(dir)) {
    const f = path.join(dir, 'package.json');
    if (!fs.existsSync(f)) continue;
    const pkg = JSON.parse(fs.readFileSync(f, 'utf8'));
    if (pkg.name === name) return pkg.version;
  }
  return '?';
}

/** Every installed eslint-plugin-*: its version and which of its rules cover each CWE. */
export async function pluginInfo() {
  const { devDependencies = {} } = JSON.parse(
    fs.readFileSync(path.join(REPO, 'package.json'), 'utf8'),
  );
  const versions = {};
  const cwes = {};
  for (const name of Object.keys(devDependencies).filter((d) =>
    d.startsWith('eslint-plugin-'),
  )) {
    // eslint-disable-next-line node-security/no-dynamic-dependency-loading -- name is one of our own devDependencies, filtered to eslint-plugin-*
    const p = (await import(name)).default;
    // eslint-disable-next-line secure-coding/detect-object-injection -- name is a devDependency key
    versions[name] = installedVersion(name);
    for (const [id, rule] of Object.entries(p.rules ?? {})) {
      const c = rule.meta?.docs?.cwe;
      for (const cwe of [c].flat().filter(Boolean))
        // eslint-disable-next-line secure-coding/detect-object-injection -- cwe is a CWE id from our own plugins' rule meta
        (cwes[cwe] ??= []).push(`${name.slice(14)}/${id}`);
    }
  }
  return { versions, cwes };
}

const npmLatest = (pkg) =>
  execFileSync('npm', ['view', pkg, 'version'], { encoding: 'utf8' }).trim();

/** Newest hunted version of each package, from finished hunts (summary.json). */
export function huntedPackages(h = home()) {
  const dir = path.join(h, 'hunts');
  if (!fs.existsSync(dir)) return {};
  const out = {};
  for (const d of fs.readdirSync(dir)) {
    const f = path.join(dir, d, 'summary.json');
    if (!fs.existsSync(f)) continue;
    const { name, version } = JSON.parse(fs.readFileSync(f, 'utf8'));
    if (
      !out[name] ||
      version.localeCompare(out[name], undefined, { numeric: true }) > 0
    )
      // eslint-disable-next-line secure-coding/detect-object-injection -- name is a package name from our own private store
      out[name] = version;
  }
  return out;
}

/**
 * io: { gh(args), latest(pkg) }. plugins: { versions, cwes } from pluginInfo().
 * Returns what it queued; never reaches anyone outside this machine.
 */
export function scout(io, plugins, h = home(), now = new Date()) {
  const stateFile = queueFile('scout-state.json', h);
  const state = readJson(stateFile, {});
  const since = (state.lastRun ?? new Date(now - 7 * DAY).toISOString()).slice(
    0,
    10,
  );

  // 1. advisories in our classes. ponytail: one page of 100 per run; daily runs stay well under.
  const ids = Object.keys(plugins.cwes).map((c) => c.replace(/^CWE-/, ''));
  const q = `advisories?ecosystem=npm&per_page=100&published=%3E%3D${since}&cwes=${ids.join(',')}`;
  const advisories = [];
  try {
    for (const a of JSON.parse(io.gh(['api', q]))) {
      const cwes = (a.cwes ?? []).map((c) => c.cwe_id);
      advisories.push({
        ghsa: a.ghsa_id,
        published: a.published_at?.slice(0, 10),
        package: a.vulnerabilities?.[0]?.package?.name ?? null,
        summary: a.summary,
        cwes,
        rules: cwes.flatMap((c) => plugins.cwes[c] ?? []),
      });
    }
  } catch (e) {
    advisories.error = String(e.message ?? e);
  }
  const scoutFile = queueFile('scout.json', h);
  const seen = readJson(scoutFile, []);
  const fresh = advisories.filter((a) => !seen.some((s) => s.ghsa === a.ghsa));
  writeJson(scoutFile, [
    ...seen,
    ...fresh.map((a) => ({ ...a, status: 'new' })),
  ]);

  // 2 and 3: hunt targets
  const targetsFile = queueFile('targets.json', h);
  const queue = readJson(targetsFile, { items: [] });
  const queued = [];
  const add = (spec, reason) => {
    if (queue.items.some((i) => i.package === spec && i.status === 'queued'))
      return;
    const item = { package: spec, reason, status: 'queued' };
    queue.items.push(item);
    queued.push(item);
  };
  const hunted = huntedPackages(h);
  for (const [name, version] of Object.entries(hunted)) {
    try {
      const latest = io.latest(name);
      if (latest && latest !== version)
        add(`${name}@${latest}`, `new release (hunted ${version})`);
    } catch {}
  }
  const changed = Object.entries(plugins.versions).filter(
    ([p, v]) => state.plugins && state.plugins[p] !== v,
  );
  if (changed.length)
    for (const [name, version] of Object.entries(hunted))
      add(
        `${name}@${version}`,
        `plugins updated: ${changed.map(([p, v]) => `${p}@${v}`).join(', ')}`,
      );
  writeJson(targetsFile, queue);
  writeJson(stateFile, {
    lastRun: now.toISOString(),
    plugins: plugins.versions,
  });
  return { advisories: fresh, queued, since, error: advisories.error };
}

export const realScoutIo = (gh) => ({ gh, latest: npmLatest });
