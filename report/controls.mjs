// The control matrix: which controls each tested domain and each finding gives evidence for.
// The mapping is data (data/controls.json), reviewed once. It is evidence for the client's
// auditor, never a conclusion of compliance.
import fs from 'node:fs';
import path from 'node:path';
// render.mjs imports this file too; statusLabel is only called at runtime, so the cycle is safe.
import { statusLabel as statusOf } from './render.mjs';

const MAP = JSON.parse(
  fs.readFileSync(
    path.join(import.meta.dirname, 'data', 'controls.json'),
    'utf8',
  ),
);
export const STANDARDS = MAP.standards;

/** Control IDs a tester may cite on a finding, by standard. */
export const KNOWN = Object.fromEntries(
  Object.entries(MAP.controls).map(([k, v]) => [k, new Set(Object.keys(v))]),
);

/** Citations on findings that controls.json does not know, as readable problems. */
export function unknownCitations(findings) {
  return findings.flatMap((f) =>
    (f.soc2 ?? [])
      .filter((c) => !KNOWN.SOC2.has(c))
      .map(
        (c) =>
          `${f.id}: SOC 2 criterion "${c}" is not in report/data/controls.json; check the ID, or add it there with its title after review`,
      ),
  );
}

const EVIDENCE = new Set(['pass', 'fail']);

/**
 * @param {{engagement: object, findings: object[]}} input findings as returned by enrich()
 * @returns {{rows: object[]}} one row per control with evidence, in standard then control order
 */
export function controlMatrix({ engagement, findings }) {
  const unknown = unknownCitations(findings);
  if (unknown.length) throw new Error(unknown.join('\n'));
  const rows = new Map();
  const row = (standard, control) => {
    const key = `${standard}\u0000${control}`;
    if (!rows.has(key))
      rows.set(key, {
        standard,
        control,
        title: MAP.controls[standard][control],
        coverage: [],
        findings: [],
      });
    return rows.get(key);
  };
  const add = (list, entry, map) => {
    for (const [standard, controls] of Object.entries(map))
      for (const c of controls) {
        const r = row(standard, c);
        if (!r[list].some((x) => x.id === entry.id)) r[list].push(entry);
      }
  };

  const itemOf = new Map();
  for (const c of engagement.coverage ?? []) {
    if (!EVIDENCE.has(c.result)) continue;
    const entry = { id: c.id, test: c.test, result: c.result };
    const own = MAP.items[c.id] ?? {};
    add('coverage', entry, own);
    add('coverage', entry, MAP.everyItem);
    for (const id of c.findings ?? []) itemOf.set(id, own);
  }
  for (const f of findings) {
    const entry = { id: f.id, severity: f.severity, status: statusOf(f) };
    add('findings', entry, MAP.everyFinding);
    // "Corrected and retested" is only true once a retest passed.
    if (f.status === 'retested') add('findings', entry, MAP.retestedFinding);
    add('findings', entry, itemOf.get(f.id) ?? {});
    if (f.soc2?.length) add('findings', entry, { SOC2: f.soc2 });
  }

  const order = Object.keys(MAP.standards);
  const num = (a, b) => a.localeCompare(b, 'en', { numeric: true });
  return {
    rows: [...rows.values()].sort(
      (a, b) =>
        order.indexOf(a.standard) - order.indexOf(b.standard) ||
        num(a.control, b.control),
    ),
  };
}
