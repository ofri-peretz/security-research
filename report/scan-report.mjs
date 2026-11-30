// An automated scan report built from `sr scan` SARIF alone: results grouped by rule, each rule's
// CWE from docs/standards/mapping.json. No human triage, so no CVSS vector and no verdicts; an
// assessment report (report/cli.mjs) is what carries those.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { resultsOf } from './sarif.mjs';
import { validateCwe } from './validate.mjs';

const NOTICE =
  'Automated scan. Results are not triaged: each is a lead to confirm by reading the code, not a finding.';
const mapping = JSON.parse(
  fs.readFileSync(
    path.join(import.meta.dirname, '..', 'docs', 'standards', 'mapping.json'),
    'utf8',
  ),
);
export const CWE_OF = Object.fromEntries(
  mapping.rows.flatMap((r) => r.rules.map((x) => [x.id, r.cwe])),
);
const sha = (t) => crypto.createHash('sha256').update(t).digest('hex');
const esc = (t) =>
  String(t).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

export function scanReport(sarifText, { target, date }) {
  const byRule = new Map();
  for (const { key, run, result } of resultsOf(JSON.parse(sarifText))) {
    const id = `${run.tool.driver.name}/${result.ruleId}`;
    if (!byRule.has(id))
      byRule.set(id, {
        rule: result.ruleId,
        tool: run.tool.driver.name,
        cwe: CWE_OF[result.ruleId] ?? null,
        message: result.message.text,
        results: [],
      });
    byRule.get(id).results.push(key);
  }
  const tools = JSON.parse(sarifText).runs.map((r) => ({
    name: r.tool.driver.name,
    version: r.tool.driver.version,
  }));
  return {
    kind: 'scan',
    notice: NOTICE,
    target,
    date,
    tools,
    findings: [...byRule.values()],
    inputs: { 'results.sarif': sha(sarifText) },
  };
}

export function renderScan(r) {
  const rows = r.findings
    .map(
      (f) =>
        `<tr><td><code>${esc(f.rule)}</code></td><td>${esc(f.cwe ?? 'unmapped')}</td><td>${f.results.length}</td><td>${esc(f.message)}<br><small>${f.results.map((k) => esc(k.split('@')[1])).join('<br>')}</small></td></tr>`,
    )
    .join('\n');
  return `<!doctype html>
<html lang="en"><meta charset="utf-8"><title>Scan: ${esc(r.target)}</title>
<style>body{font:14px/1.5 system-ui,sans-serif;max-width:60rem;margin:2rem auto;padding:0 1rem}table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #ccc;padding:.4rem;text-align:left;vertical-align:top}</style>
<h1>Automated scan: ${esc(r.target)}</h1>
<p><strong>${esc(r.notice)}</strong></p>
<p>${esc(r.date)}. Tools: ${r.tools.map((t) => esc(`${t.name} ${t.version}`)).join(', ')}. results.sarif sha256 <code>${esc(r.inputs['results.sarif'])}</code></p>
<table><tr><th>Rule</th><th>CWE</th><th>Results</th><th>Message and locations</th></tr>
${rows || '<tr><td colspan="4">No results.</td></tr>'}
</table>
</html>
`;
}

/** A scan report must match the SARIF it claims to come from, result for result. */
export function validateScan(r, sarifText, errors) {
  if (r.notice !== NOTICE)
    errors.push('scan report: the automated-scan notice is missing or edited');
  if (!r.target || !r.date)
    errors.push('scan report: target and date are required');
  if (!Array.isArray(r.tools) || r.tools.some((t) => !t.name || !t.version))
    errors.push('scan report: tools must each have name and version');
  if (r.inputs?.['results.sarif'] !== sha(sarifText))
    errors.push(
      'scan report: results.sarif does not match the recorded sha256',
    );
  const keys = resultsOf(JSON.parse(sarifText))
    .map((x) => x.key)
    .sort();
  const claimed = (r.findings ?? []).flatMap((f) => f.results ?? []).sort();
  if (JSON.stringify(keys) !== JSON.stringify(claimed))
    errors.push('scan report: findings do not list exactly the SARIF results');
  for (const f of r.findings ?? []) {
    if (f.cwe !== (CWE_OF[f.rule] ?? null))
      errors.push(
        `scan report: ${f.rule} cwe ${f.cwe} disagrees with mapping.json`,
      );
    if (f.cwe) validateCwe(f.cwe, `scan report: ${f.rule}`, errors);
  }
}
