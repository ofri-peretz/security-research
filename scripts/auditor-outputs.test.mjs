import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const CLI = path.join(import.meta.dirname, 'engagement.mjs');
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'eng-'));
const sshKeygenMissing =
  spawnSync('ssh-keygen', ['-?'], { encoding: 'utf8' }).error?.code ===
  'ENOENT';

// Locally a missing ssh-keygen skips the signing test. In CI it must fail, or a runner image
// without it would let the signature path go untested while the suite stays green.
test(
  'auditor outputs: control matrix, assessment summary, and a signature that verifies',
  {
    skip: sshKeygenMissing && !process.env.CI && 'ssh-keygen is not installed',
  },
  () => {
    if (process.env.CI)
      assert.ok(!sshKeygenMissing, 'ssh-keygen must be installed in CI');
    const h = tmp();
    const cli = (...args) =>
      spawnSync(process.execPath, [CLI, ...args], {
        encoding: 'utf8',
        env: { ...process.env, SR_HOME: h },
      });
    try {
      assert.equal(
        cli('new', 'acme', 'Acme Inc.', '--tester', 'Tester One').status,
        0,
      );
      const dir = path.join(h, 'clients', 'acme');
      const e = JSON.parse(
        fs.readFileSync(path.join(dir, 'engagement.json'), 'utf8'),
      );
      Object.assign(e, {
        target: { name: 'Acme app', version: 'v1.0.0' },
        boundary: 'app.acme.test, tenants A and B',
        period: { start: '2026-12-01', end: '2026-12-05' },
        methodology: 'Grey box, WSTG v4.2',
        rulesOfEngagement: 'Signed 2026-11-30; staging only',
        levelOfEffort: 'One tester, five days',
        summary: 'One high finding in tenant isolation.',
        tools: [{ name: 'Burp Suite', version: '2026.11' }],
        timeline: [{ date: '2026-12-01', event: 'Testing started' }],
      });
      e.tester.independence = 'Independent of the client and its code';
      e.coverage = e.coverage.map((c) => {
        if (c.id === 'D-04')
          return { ...c, result: 'fail', findings: ['F-01'] };
        if (c.id === 'D-01') return { ...c, result: 'pass' };
        return { ...c, result: 'out-of-scope', reason: 'not in scope' };
      });
      fs.writeFileSync(path.join(dir, 'engagement.json'), JSON.stringify(e));
      fs.writeFileSync(
        path.join(dir, 'manual.json'),
        JSON.stringify([
          {
            id: 'M-01',
            title: 'Tenant B reads tenant A orders',
            location: 'https://api.acme.test/v1/orders/{id}',
            detail: 'GET as tenant B returns tenant A order.',
          },
        ]),
      );
      const finding = {
        id: 'F-01',
        title: 'Cross-tenant order read',
        cwe: 'CWE-639',
        cvss: {
          vector:
            'CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N',
          rationale: 'Any tenant user reads any order.',
        },
        difficulty: { level: 'Low', basis: 'Change one ID.' },
        description: 'Order lookup ignores tenant.',
        exploitScenario: 'Tenant B user iterates order IDs.',
        impact: 'All orders are readable.',
        remediation: { shortTerm: 'Scope the query by tenant.' },
        status: 'open',
        results: ['manual-testing/M-01@https://api.acme.test/v1/orders/{id}:1'],
      };
      fs.writeFileSync(
        path.join(dir, 'findings.json'),
        JSON.stringify({ findings: [finding], triage: {} }),
      );
      assert.equal(
        cli('summary', 'acme').status,
        1,
        'no summary before a build',
      );
      assert.equal(cli('attest', 'acme').status, 1, 'attest is gone');
      assert.equal(cli('sign', 'acme', '--key', 'x').status, 1);
      const bad = structuredClone(finding);
      bad.soc2 = ['CC9.9'];
      fs.writeFileSync(
        path.join(dir, 'findings.json'),
        JSON.stringify({ findings: [bad], triage: {} }),
      );
      const refused = cli('build', 'acme');
      assert.equal(refused.status, 1, 'an unknown SOC 2 control is refused');
      assert.match(refused.stderr, /CC9\.9/);
      assert.match(refused.stderr, /controls\.json/);
      fs.writeFileSync(
        path.join(dir, 'findings.json'),
        JSON.stringify({ findings: [finding], triage: {} }),
      );
      const built = cli('build', 'acme');
      assert.equal(built.status, 0, built.stderr);

      const controls = JSON.parse(
        fs.readFileSync(path.join(dir, 'out', 'controls.json'), 'utf8'),
      );
      const cc63 = controls.rows.find(
        (r) => r.standard === 'SOC2' && r.control === 'CC6.3',
      );
      assert.deepEqual(
        cc63.coverage.map((c) => c.id),
        ['D-04'],
      );
      assert.deepEqual(
        cc63.findings.map((f) => f.id),
        ['F-01'],
      );
      assert.match(
        fs.readFileSync(path.join(dir, 'out', 'report.html'), 'utf8'),
        /<h2>Control matrix<\/h2>/,
      );

      assert.equal(cli('summary', 'acme', '--date', '2026-12-06').status, 0);
      const letter = fs.readFileSync(
        path.join(dir, 'out', 'assessment-summary.html'),
        'utf8',
      );
      for (const secret of [
        'Cross-tenant order read',
        'CWE-639',
        'api.acme.test',
        'iterates order IDs',
        'F-01',
      ])
        assert.ok(!letter.includes(secret), `letter leaks ${secret}`);
      assert.match(letter, /not a SOC 2 report/);
      assert.doesNotMatch(letter, /attest/i);

      const key = path.join(h, 'tester_key');
      const gen = spawnSync(
        'ssh-keygen',
        ['-q', '-t', 'ed25519', '-N', '', '-C', 'tester', '-f', key],
        { encoding: 'utf8' },
      );
      assert.equal(gen.status, 0, gen.stderr);
      const signed = cli('sign', 'acme', '--key', key, '--identity', 'tester');
      assert.equal(signed.status, 0, signed.stderr);
      assert.match(signed.stdout, /ssh-keygen -Y verify/);
      assert.ok(fs.existsSync(path.join(dir, 'out', 'controls.json.sig')));
      assert.ok(
        !fs.existsSync(path.join(dir, 'out', 'retest-letter.html.sig')),
      );

      // A retest letter, once written, is signed too. The recipe quotes a hostile principal.
      assert.equal(
        cli(
          'retest',
          'acme',
          'F-01',
          '--commit',
          'abc1234',
          '--result',
          'fail',
          '--by',
          'Tester One',
          '--evidence',
          'still readable',
        ).status,
        0,
      );
      assert.equal(cli('letter', 'acme').status, 0);
      const odd = `O'Brien Test`;
      const resigned = cli('sign', 'acme', '--key', key, '--identity', odd);
      assert.equal(resigned.status, 0, resigned.stderr);
      assert.ok(fs.existsSync(path.join(dir, 'out', 'retest-letter.html.sig')));
      assert.ok(
        resigned.stdout.includes(`-I 'O'\\''Brien Test'`),
        resigned.stdout,
      );
      assert.ok(
        resigned.stdout.includes(`'O'\\''Brien Test ssh-ed25519 `),
        resigned.stdout,
      );

      const allowed = path.join(h, 'allowed_signers');
      fs.writeFileSync(
        allowed,
        `tester ${fs.readFileSync(`${key}.pub`, 'utf8').trim()}\n`,
      );
      const verify = (name) =>
        spawnSync(
          'ssh-keygen',
          [
            '-Y',
            'verify',
            '-f',
            allowed,
            '-I',
            'tester',
            '-n',
            'security-report',
            '-s',
            path.join(dir, 'out', `${name}.sig`),
          ],
          {
            input: fs.readFileSync(path.join(dir, 'out', name)),
            encoding: 'utf8',
          },
        );
      for (const name of [
        'report.json',
        'report.html',
        'assessment-summary.html',
        'controls.json',
        'retest-letter.html',
      ])
        assert.equal(verify(name).status, 0, `${name}: ${verify(name).stderr}`);
      fs.appendFileSync(
        path.join(dir, 'out', 'report.html'),
        '<!-- edited -->',
      );
      assert.notEqual(verify('report.html').status, 0, 'an edit must fail');
    } finally {
      fs.rmSync(h, { recursive: true, force: true });
    }
  },
);
