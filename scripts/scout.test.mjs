import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { scout } from './lib/scout.mjs';
import { review } from './lib/review.mjs';

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'sr-scout-'));
const put = (file, text) => {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
};
const json = (p) => JSON.parse(fs.readFileSync(p, 'utf8'));

test('scout: advisories in our CWEs, new releases, plugin updates; each queued once', () => {
  const h = tmp();
  for (const [n, v] of [
    ['foo', '1.0.0'],
    ['bar', '2.0.0'],
  ])
    put(
      path.join(h, 'hunts', `${n}@${v}`, 'summary.json'),
      JSON.stringify({ name: n, version: v }),
    );
  put(path.join(h, 'hunts', 'crashed@1.0.0', 'src', 'x.js'), ''); // no summary.json: not hunted
  const calls = [];
  const io = {
    gh(args) {
      calls.push(args.join(' '));
      return JSON.stringify([
        {
          ghsa_id: 'GHSA-aaaa',
          published_at: '2026-12-05T00:00:00Z',
          summary: 'cmd injection',
          cwes: [{ cwe_id: 'CWE-78' }],
          vulnerabilities: [{ package: { name: 'zed' } }],
        },
      ]);
    },
    latest: (n) => ({ foo: '1.1.0', bar: '2.0.0' })[n],
  };
  const plugins = (v) => ({
    versions: { 'eslint-plugin-node-security': v },
    cwes: { 'CWE-78': ['node-security/detect-child-process'] },
  });

  const r1 = scout(io, plugins('1'), h, new Date('2026-12-06T08:00:00Z'));
  assert.match(calls[0], /published=%3E%3D2026-11-29/);
  assert.match(calls[0], /cwes=78/);
  assert.deepEqual(
    r1.advisories.map((a) => [a.ghsa, a.rules.length]),
    [['GHSA-aaaa', 1]],
  );
  assert.deepEqual(
    r1.queued.map((i) => i.package),
    ['foo@1.1.0'],
  );

  const r2 = scout(io, plugins('1'), h, new Date('2026-12-07T08:00:00Z'));
  assert.match(calls[1], /published=%3E%3D2026-12-06/);
  assert.equal(r2.advisories.length, 0, 'an advisory is reported once');
  assert.equal(r2.queued.length, 0, 'a queued release is not queued twice');

  const r3 = scout(io, plugins('2'), h, new Date('2026-12-08T08:00:00Z'));
  assert.deepEqual(r3.queued.map((i) => i.package).sort(), [
    'bar@2.0.0',
    'foo@1.0.0',
  ]);
  assert.match(r3.queued[0].reason, /eslint-plugin-node-security@2/);
  assert.equal(json(path.join(h, 'queue', 'scout.json')).length, 1);
  assert.equal(json(path.join(h, 'queue', 'targets.json')).items.length, 3);
});

test('review: stack-detected plugins, TS parsed, junk skipped, Claude read-only with no repo settings', async () => {
  const repo = tmp();
  const out = tmp();
  put(
    path.join(repo, 'package.json'),
    JSON.stringify({ dependencies: { express: '^5' } }),
  );
  put(
    path.join(repo, 'src', 'run.ts'),
    "import { exec } from 'node:child_process';\nexport const run = (x: string): void => { exec(`ls ${x}`); };\n",
  );
  put(path.join(repo, 'src', 'types.d.ts'), 'declare const x: number;\n');
  put(path.join(repo, 'node_modules', 'dep', 'i.js'), 'eval(x)\n');
  const calls = [];
  const { written, stats } = await review(
    repo,
    { out, today: '2026-12-06' },
    (bin, args, opts) => {
      calls.push({ bin, args, opts });
      return '# review\nnone found\n';
    },
  );
  assert.ok(stats.plugins.includes('eslint-plugin-express-security'));
  assert.equal(stats.ts, true);
  assert.equal(stats.files, 1, 'd.ts and node_modules are skipped');
  assert.equal(stats.unparsable, 0, 'TypeScript parses');
  const sarif = json(written.sarif);
  assert.ok(
    sarif.runs[0].results.some((r) =>
      r.locations[0].physicalLocation.artifactLocation.uri.endsWith('run.ts'),
    ),
    'the shell call in the .ts file is found',
  );
  const [c] = calls;
  assert.equal(c.bin, 'claude');
  assert.equal(c.opts.cwd, repo);
  const flag = (f) => c.args[c.args.indexOf(f) + 1];
  assert.equal(flag('--allowedTools'), 'Read,Grep,Glob');
  assert.match(flag('--disallowedTools'), /Bash/);
  assert.equal(
    flag('--setting-sources'),
    'user',
    "the repo's hooks never load",
  );
  assert.ok(c.args.includes('--strict-mcp-config'));
  assert.match(flag('-p'), /untrusted data/);
  assert.match(
    flag('-p'),
    /run\.ts:2/,
    'Claude is told where each lint hit is',
  );
  assert.equal(
    fs.readFileSync(written.claude, 'utf8'),
    '# review\nnone found\n',
  );
  fs.rmSync(repo, { recursive: true, force: true });
  fs.rmSync(out, { recursive: true, force: true });
});
