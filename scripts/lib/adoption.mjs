// The adoption loop scans and reports from its own ledger. Reading it here keeps the two
// agents from hunting the same repo twice or filing a second report on it.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const ledgerFile = () =>
  process.env.SR_ADOPTION_LEDGER ??
  path.join(
    os.homedir(),
    'repos/ofriperetz.dev/adoption-campaign/ledger/events.jsonl',
  );

const norm = (r) =>
  r
    .toLowerCase()
    .replace(/^https?:\/\/github\.com\//, '')
    .replace(/\.git$|\/$/g, '');
const LOOKED = new Set(['scan', 'finding', 'fp', 'report', 'dropped']);

// ponytail: re-reads the JSONL per call (~2.5k lines); cache if it grows past ~50k.
export function ledgerEvents(repo, file = ledgerFile()) {
  if (!fs.existsSync(file)) return [];
  const r = norm(repo);
  return fs
    .readFileSync(file, 'utf8')
    .split('\n')
    .filter(Boolean)
    .flatMap((l) => {
      try {
        const e = JSON.parse(l);
        return norm(e.repo ?? '') === r ? [e] : [];
      } catch {
        return [];
      }
    });
}

export const adoptionLooked = (repo, file) =>
  ledgerEvents(repo, file).some((e) => LOOKED.has(e.kind));
export const adoptionReported = (repo, file) =>
  ledgerEvents(repo, file).find((e) => e.kind === 'report');

/** Tells the adoption loop we filed, in its own event shape. */
export function addReport(repo, detail, url, file = ledgerFile()) {
  if (!fs.existsSync(path.dirname(file))) return;
  const e = {
    ts: new Date().toISOString().replace(/\.\d+Z$/, 'Z'),
    repo: norm(repo),
    kind: 'report',
    detail,
  };
  if (url) e.url = url;
  fs.appendFileSync(file, JSON.stringify(e) + '\n');
}
