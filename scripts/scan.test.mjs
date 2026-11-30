// The two "done when"s of ROADMAP section 6, first slice: the mcp-server preset lints the MCP lab
// with no false positives, and `sr scan` output passes the report validator.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { ESLint } from 'eslint';
import { mcpServer } from '../presets/mcp-server.mjs';
import { validate } from '../report/validate.mjs';

const root = path.resolve(import.meta.dirname, '..');
const lab = path.join(root, 'protocol-ctf/challenges/ai-agents/ai-1');
const fixed = path.join(root, 'protocol-ctf/solutions/ai-1/fixed-server.mjs');
const fixtures = path.join(import.meta.dirname, 'fixtures/scan-ai-1');
const want = JSON.parse(
  fs.readFileSync(
    path.join(import.meta.dirname, 'lab-expectations.json'),
    'utf8',
  ),
).labs['ai-1'];
const read = (f) => JSON.parse(fs.readFileSync(f, 'utf8'));

test('mcp-server preset: the MCP lab reports its planted bug and nothing else', async () => {
  const lint = async (cwd, files) => {
    const eslint = new ESLint({
      cwd,
      overrideConfigFile: true,
      overrideConfig: mcpServer(),
    });
    return (await eslint.lintFiles(files)).flatMap((r) =>
      r.messages.map((m) => m.ruleId),
    );
  };
  assert.deepEqual(await lint(lab, ['.']), [want.rootCauseRule]);
  for (const rule of await lint(path.dirname(fixed), [fixed]))
    assert.ok(
      rule in want.fixedHits,
      `false positive on the fixed server: ${rule}`,
    );
});

test('sr scan: results.sarif and the report pass validate()', () => {
  const out = fs.mkdtempSync(path.join(os.tmpdir(), 'sr-scan-'));
  try {
    const sr = path.join(import.meta.dirname, 'sr.mjs');
    execFileSync(process.execPath, [
      sr,
      'scan',
      lab,
      '--out',
      path.join(out, 'draft'),
    ]);
    const draft = read(path.join(out, 'draft/findings.draft.json'));
    assert.deepEqual(Object.keys(draft.triage), [
      'eslint/node-security/no-shell-injection@server.mjs:26',
    ]);

    execFileSync(process.execPath, [
      sr,
      'scan',
      lab,
      '--out',
      out,
      '--engagement',
      path.join(fixtures, 'engagement.json'),
      '--findings',
      path.join(fixtures, 'findings.json'),
    ]);
    const errors = validate({
      engagement: read(path.join(fixtures, 'engagement.json')),
      sarif: read(path.join(out, 'results.sarif')),
      findings: read(path.join(fixtures, 'findings.json')),
    });
    assert.deepEqual(errors, []);
    assert.ok(fs.existsSync(path.join(out, 'report.html')));
  } finally {
    fs.rmSync(out, { recursive: true, force: true });
  }
});
