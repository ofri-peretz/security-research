#!/usr/bin/env node
// Writes docs/standards/mapping.{md,json}.  --check: exit 1 if either is stale.
import fs from 'node:fs';
import path from 'node:path';
import {
  buildMapping,
  loadCves,
  loadRules,
  renderMarkdown,
} from './mapping.mjs';

const dir = path.join(import.meta.dirname, '..', 'docs', 'standards');
const m = buildMapping(await loadRules(), loadCves());
const files = {
  'mapping.json': JSON.stringify(m, null, 2) + '\n',
  'mapping.md': renderMarkdown(m),
};
const read = (f) => {
  try {
    return fs.readFileSync(path.join(dir, f), 'utf8');
  } catch {
    return null;
  }
};
const stale = Object.entries(files).filter(([f, body]) => read(f) !== body);
if (process.argv.includes('--check')) {
  if (stale.length) {
    console.error(
      `docs/standards/${stale.map(([f]) => f).join(', ')} out of date with the installed plugins or report/data. Run: npm run mapping`,
    );
    process.exit(1);
  }
  console.log(`mapping up to date: ${m.rows.length} CWEs`);
} else {
  for (const [f, body] of stale) fs.writeFileSync(path.join(dir, f), body);
  console.log(
    `mapping: ${m.rows.length} CWEs, ${stale.length} file(s) written`,
  );
}
