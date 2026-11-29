#!/usr/bin/env node
// Builds data/cwe.json from MITRE's catalog (https://cwe.mitre.org/data/xml/cwec_latest.xml.zip,
// unzipped). Keeps only what validation and docs/standards/mapping.md need: name, abstraction,
// mapping usage, the primary parent (View 1000 ChildOf), and the OWASP Top Ten / CWE Top 25
// memberships MITRE publishes as views, so those lists are never hand-maintained here.
//   node report/build-cwe.mjs path/to/cwec_vX.Y.xml
// ponytail: regex over MITRE's regular XML; switch to a real parser if their format changes.
import fs from 'node:fs';
import path from 'node:path';

// eslint-disable-next-line node-security/no-arbitrary-file-access -- dev script; the path is the operator's own CLI argument (plugin FP: CLI args are the intended input)
const xml = fs.readFileSync(process.argv[2], 'utf8');
const version = xml.match(
  /<Weakness_Catalog[^>]*Version="([^"]+)"[^>]*Date="([^"]+)"/,
);
const unescape = (s) =>
  s
    .replace(/&apos;/g, "'")
    .replace(/&quot;/g, '"')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&amp;/g, '&');
const entries = {};
const bodies = {};
for (const [kind, tag] of [
  ['weakness', 'Weakness'],
  // CWE 5.0 renamed <Category> to <Grouping>; older catalogs still use Category.
  ['category', 'Category'],
  ['category', 'Grouping'],
  ['view', 'View'],
]) {
  const re = new RegExp(
    `<${tag} ID="(\\d+)" Name="([^"]*)"([^>]*)>([\\s\\S]*?)</${tag}>`,
    'g',
  );
  for (const [, id, name, attrs, body] of xml.matchAll(re)) {
    const usage =
      body.match(/<Mapping_Notes>[\s\S]*?<Usage>([^<]+)<\/Usage>/)?.[1] ??
      (kind === 'weakness' ? 'Allowed' : 'Prohibited');
    // eslint-disable-next-line secure-coding/detect-object-injection -- id is a \d+ regex capture (plugin FP: numeric keys from a regex aren't recognized)
    entries[id] = {
      name: unescape(name),
      kind,
      abstraction: attrs.match(/Abstraction="([^"]+)"/)?.[1] ?? null,
      status: attrs.match(/Status="([^"]+)"/)?.[1] ?? null,
      usage,
      parents: [
        ...body.matchAll(
          /<Related_Weakness Nature="ChildOf" CWE_ID="(\d+)" View_ID="1000"/g,
        ),
      ].map((m) => m[1]),
    };
    // eslint-disable-next-line secure-coding/detect-object-injection -- id is a \d+ regex capture
    bodies[id] = body;
  }
}
// Members of view `v`: <Has_Member CWE_ID=".." View_ID="v"/> inside `body`.
const members = (body, v) =>
  [
    ...(body ?? '').matchAll(
      // eslint-disable-next-line secure-coding/detect-non-literal-regexp -- v is a numeric View id from MITRE's own XML; no quantifier is interpolated
      new RegExp(`<Has_Member CWE_ID="(\\d+)" View_ID="${v}"`, 'g'),
    ),
  ].map((m) => m[1]);
const views = Object.entries(entries).filter(([, e]) => e.kind === 'view');
const latest = (re, n) =>
  views
    .map(([id, e]) => [id, e.name.match(re)?.[1]])
    .filter(([, year]) => year)
    .sort((a, b) => a[1] - b[1])
    .slice(-n);
const lists = {};
// ponytail: the two newest OWASP Top Ten editions; widen n if rules start citing older ones.
for (const [v, year] of latest(/OWASP Top Ten (?:RC\d+ )?\((\d{4})\)/, 2)) {
  const categories = {};
  for (const g of members(bodies[v], v)) {
    const m = entries[g]?.name.match(/Category (A\d\d:\d{4}) - (.+)$/);
    // eslint-disable-next-line secure-coding/detect-object-injection -- g is a \d+ capture
    if (m) categories[m[1]] = { name: m[2], cwes: members(bodies[g], v) };
  }
  lists[`OWASP Top 10 ${year}`] = { view: v, categories };
}
for (const [v, year] of latest(/the (\d{4}) CWE Top 25/, 1)) {
  lists[`CWE Top 25 ${year}`] = { view: v, cwes: members(bodies[v], v) };
}
const out = {
  source: 'MITRE CWE',
  version: version[1],
  date: version[2],
  lists,
  entries,
};
fs.writeFileSync(
  path.join(import.meta.dirname, 'data', 'cwe.json'),
  JSON.stringify(out) + '\n',
);
console.log(
  `cwe.json: CWE ${version[1]} (${version[2]}), ${Object.keys(entries).length} entries, lists: ${Object.keys(lists).join(', ')}`,
);
