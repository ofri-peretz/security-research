import assert from 'node:assert/strict';
import { test } from 'node:test';
import { cell, findings, issues } from './mapping.mjs';
import { nvdFact } from '../scripts/reconcile-standards.mjs';

const rule = (id, cwe, cvss = 7) => ({
  id,
  plugin: 'x',
  repo: 'o/eslint',
  cwe,
  cvss,
  url: '',
});
const kinds = (f) => f.map((x) => `${x.kind}:${x.item.split(':')[0]}`);

test('a rule citing a Pillar or a malformed CWE is a rule-cwe finding on its repo', () => {
  const f = findings(
    {
      rules: [
        rule('a/ok', 'CWE-79'),
        rule('a/pillar', 'CWE-707'),
        rule('a/bad', 'CWE-020'),
      ],
    },
    { claims: [], nvd: {} },
  );
  const cwe = f.filter((x) => x.kind === 'rule-cwe');
  assert.deepEqual(
    cwe.map((x) => x.repo),
    ['o/eslint', 'o/eslint'],
  );
  assert.ok(cwe.every((x) => !x.item.includes('a/ok')));
});

test('CVE claims: missing rule, missing NVD record, unrelated CWE, CVSS off by the band', () => {
  const rules = [rule('a/xss', 'CWE-79', 9.8)];
  const cves = {
    claims: [
      { cve: 'CVE-1', rule: 'a/gone', caught: true, summary: '' },
      { cve: 'CVE-2', rule: 'a/xss', caught: true, summary: '' },
      { cve: 'CVE-3', rule: 'a/xss', caught: true, summary: '' },
      { cve: 'CVE-4', rule: null, caught: false, summary: 'no rule yet' },
      { cve: 'CVE-5', rule: 'a/xss', caught: true, summary: '' },
    ],
    nvd: {
      'CVE-1': { cwes: ['CWE-79'], cvss: { score: 6 } },
      'CVE-2': null,
      'CVE-3': { cwes: ['CWE-89'], cvss: { score: 5.4 } },
      'CVE-4': { cwes: ['CWE-94'], cvss: { score: 9 } },
      'CVE-5': { cwes: ['CWE-80'], cvss: { score: 5.4 } },
    },
  };
  const k = kinds(findings({ rules }, cves));
  // CVE-3 is misattributed (CWE-89 vs CWE-79), so only CVE-5 calibrates the rule.
  for (const want of [
    'claim-rule:CVE-1',
    'cve-invalid:CVE-2',
    'cve-cwe:CVE-3',
    'cvss-calibration:`a/xss` defaults to 9.8; NVD scores its CVEs CVE-5 5.4',
    'rule-gap:CVE-4 (NVD',
  ])
    assert.ok(k.includes(want), `missing ${want} in ${k.join(' | ')}`);
});

test('a CWE that is a MITRE parent of the rule CWE is not a cve-cwe mismatch', () => {
  // CWE-80 (basic XSS) is ChildOf CWE-79.
  const f = findings(
    { rules: [rule('a/xss', 'CWE-79')] },
    {
      claims: [{ cve: 'C', rule: 'a/xss', caught: true, summary: '' }],
      nvd: { C: { cwes: ['CWE-80'], cvss: null } },
    },
  );
  assert.ok(!f.some((x) => x.kind === 'cve-cwe'));
});

test('issues group per (repo, kind), dedupe items, and keep a stable title', () => {
  const out = issues([
    { kind: 'rule-cwe', repo: 'o/a', item: 'x' },
    { kind: 'rule-cwe', repo: 'o/a', item: 'x' },
    { kind: 'rule-cwe', repo: 'o/b', item: 'y' },
    { kind: 'rule-gap', repo: 'o/a', item: 'z' },
  ]);
  assert.equal(out.length, 3);
  const a = out.find((i) => i.repo === 'o/a' && i.kind === 'rule-cwe');
  assert.match(a.title, /^standards: /);
  assert.equal(a.body.split('\n- [ ] x').length, 2);
});

test('nvdFact prefers the newest CVSS version and the primary source, drops NVD-CWE-*', () => {
  const metric = (type, version, score) => ({
    type,
    cvssData: {
      version,
      vectorString: `v${version}`,
      baseScore: score,
      baseSeverity: 'HIGH',
    },
  });
  const fact = nvdFact({
    vulnerabilities: [
      {
        cve: {
          vulnStatus: 'Analyzed',
          published: '2025-01-02T00:00:00',
          weaknesses: [
            { description: [{ value: 'CWE-79' }, { value: 'NVD-CWE-Other' }] },
          ],
          metrics: {
            cvssMetricV31: [
              metric('Secondary', '3.1', 5),
              metric('Primary', '3.1', 8.1),
            ],
            cvssMetricV2: [metric('Primary', '2.0', 4)],
          },
        },
      },
    ],
  });
  assert.deepEqual(fact, {
    cwes: ['CWE-79'],
    cvss: { version: '3.1', vector: 'v3.1', score: 8.1, severity: 'HIGH' },
    status: 'Analyzed',
    published: '2025-01-02',
  });
  assert.equal(nvdFact({ vulnerabilities: [] }), null);
});

test('markdown cells escape backslashes before pipes', () => {
  assert.equal(cell('a|b'), 'a\\|b');
  assert.equal(cell('a\\|b'), 'a\\\\\\|b');
});
