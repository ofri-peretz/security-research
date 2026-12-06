import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import * as F from './lib/findings.mjs';
import { buildTargets, runQueue, queueFile } from './lib/targets.mjs';
import { markKnown, rankHits, triage, recordVerdict } from './lib/hits.mjs';
import { draft, loadOutbox, sendOutbox, markSent } from './lib/outbox.mjs';
import { reconcile, stats } from './lib/tracking.mjs';
import { adoptionLooked, addReport } from './lib/adoption.mjs';

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'sr-factory-'));
// Every test writes to a throwaway adoption ledger, never the real one.
const LEDGER = path.join(tmp(), 'ledger', 'events.jsonl');
fs.mkdirSync(path.dirname(LEDGER), { recursive: true });
process.env.SR_ADOPTION_LEDGER = LEDGER;
const rm = (...d) =>
  d.forEach((x) => fs.rmSync(x, { recursive: true, force: true }));
const json = (p) => JSON.parse(fs.readFileSync(p, 'utf8'));
const put = (file, text) => {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
};

/** `gh` stub: routes by a substring of the joined args, records every call. */
function fakeGh(routes) {
  const calls = [];
  return {
    calls,
    gh(args, input) {
      const line = args.join(' ');
      calls.push({ line, input });
      for (const [needle, reply] of Object.entries(routes))
        if (line.includes(needle))
          if (reply instanceof Error) throw reply;
          else return typeof reply === 'string' ? reply : JSON.stringify(reply);
      throw new Error(`404 ${line}`);
    },
  };
}

const complete = (over = {}) => ({
  ...F.newFinding({
    id: 'SR-2026-001',
    repo: 'acme/widget',
    pkg: 'acme-widget',
    title: 'Command injection in widget',
    today: '2026-01-01',
  }),
  authorization: 'Open-source package, tested locally on a copy.',
  cwe: 'CWE-78',
  cvss: {
    vector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N',
    rationale: 'Unauthenticated, one request.',
  },
  summary: 'A tool argument reaches a shell.',
  details: 'exec() with an interpolated argument.',
  impact: 'Remote code execution.',
  remediation: 'Use execFile with an argument array.',
  ...over,
});

const PVR = { 'private-vulnerability-reporting': { enabled: true } };

test('targets: keeps popular, reportable, unhunted packages, ranked by downloads', async () => {
  const h = tmp();
  try {
    put(path.join(h, 'hunts', 'hunted-pkg@1.0.0', 'summary.json'), '{}');
    const pkg = (name, repo) => ({
      package: { name, version: '1.0.0', links: { repository: repo } },
    });
    const downloads = {
      'pvr-pkg': 50000,
      'mail-pkg': 20000,
      'tiny-pkg': 100,
      'hunted-pkg': 90000,
      'gitlab-pkg': 90000,
      'silent-pkg': 80000,
    };
    const io = {
      async json(url) {
        if (url.includes('/-/v1/search'))
          return {
            objects: [
              pkg('mail-pkg', 'https://github.com/o/mail'),
              pkg('tiny-pkg', 'https://github.com/o/tiny'),
              pkg('hunted-pkg', 'https://github.com/o/hunted'),
              pkg('gitlab-pkg', 'https://gitlab.com/o/x'),
              pkg('silent-pkg', 'https://github.com/o/silent'),
              pkg('pvr-pkg', 'git+https://github.com/o/pvr.git'),
            ],
          };
        return { downloads: downloads[url.split('/').pop()] };
      },
      ...fakeGh({
        'repos/o/pvr/private': { enabled: true },
        'repos/o/mail/private': { enabled: false },
        'repos/o/mail/contents/SECURITY.md': 'Report to security@mail.example.',
      }),
    };
    const items = await buildTargets({ minDownloads: 10000, limit: 20 }, io, h);
    assert.deepEqual(
      items.map((t) => [t.package, t.channel, t.to]),
      [
        ['pvr-pkg', 'pvr', 'o/pvr'],
        ['mail-pkg', 'email', 'security@mail.example'],
      ],
    );
    assert.deepEqual(json(queueFile('targets.json', h)).items, items);
    const one = await buildTargets({ limit: 1 }, io, h);
    assert.equal(one.length, 1);
  } finally {
    rm(h);
  }
});

test('queue: resumes after a crash, skips hunted packages, re-hunts a half-finished one', async () => {
  const h = tmp();
  try {
    const item = (package_, status = 'queued') => ({
      package: package_,
      status,
    });
    put(
      queueFile('targets.json', h),
      JSON.stringify({
        items: [item('one', 'done'), item('two'), item('three'), item('four')],
      }),
    );
    put(path.join(h, 'hunts', 'three@1.0.0', 'summary.json'), '{}');
    put(path.join(h, 'hunts', 'two@1.0.0', 'results.sarif'), '{}'); // crashed mid-hunt
    const hunted = [];
    await runQueue(
      async (p) => {
        hunted.push(p);
        if (p === 'four') throw new Error('npm view failed');
      },
      h,
      () => {},
    );
    assert.deepEqual(hunted, ['two', 'four']);
    assert.deepEqual(
      json(queueFile('targets.json', h)).items.map((i) => i.status),
      ['done', 'done', 'skipped', 'failed'],
    );
    hunted.length = 0;
    await runQueue(
      async (p) => hunted.push(p),
      h,
      () => {},
    );
    assert.deepEqual(hunted, [], 'a second run does nothing');
  } finally {
    rm(h);
  }
});

test('dedupe: a hit is known only when an advisory has its CWE and names its file', () => {
  const advisories = [
    {
      ghsa_id: 'GHSA-aaaa-bbbb-cccc',
      summary: 'Command injection in lib/run.js',
      description: '',
      cwes: [{ cwe_id: 'CWE-78' }],
    },
  ];
  const hits = [
    { rule: 'r1', file: 'package/lib/run.js', line: 3, cwe: 'CWE-78' },
    { rule: 'r2', file: 'package/lib/run.js', line: 9, cwe: 'CWE-22' },
    { rule: 'r3', file: 'package/lib/other.js', line: 1, cwe: 'CWE-78' },
  ];
  assert.deepEqual(
    markKnown(hits, advisories).map((x) => x.known),
    ['GHSA-aaaa-bbbb-cccc', false, false],
  );
  assert.equal(markKnown([{ ...hits[0] }], null)[0].known, false);
});

test('triage: ranks by severity, then reachability, known last; verdicts feed precision', () => {
  const h = tmp();
  try {
    const dir = path.join(h, 'hunts', 'acme@1.0.0');
    put(path.join(dir, 'src', 'package', 'lib', 'util.js'), 'exports.x = 1;');
    put(
      path.join(dir, 'src', 'package', 'lib', 'handler.js'),
      "server.tool('run', (req, res) => exec(req.body));",
    );
    put(path.join(dir, 'src', 'package', 'index.js'), 'run();');
    const hit = (rule, file, over = {}) => ({
      rule,
      file: `package/${file}`,
      line: 1,
      level: 'warning',
      cwe: 'CWE-78',
      cvss: null,
      ...over,
    });
    put(
      path.join(dir, 'hits.json'),
      JSON.stringify({
        package: 'acme',
        hits: [
          hit('low-util', 'lib/util.js'),
          hit('low-handler', 'lib/handler.js'),
          hit('high-util', 'lib/util.js', { cvss: 9.8 }),
          hit('known-high', 'lib/util.js', { cvss: 9.9, known: 'GHSA-x' }),
          hit('err-entry', 'index.js', { level: 'error' }),
        ],
      }),
    );
    assert.deepEqual(
      triage(dir).map((r) => r.rule),
      ['high-util', 'err-entry', 'low-handler', 'low-util', 'known-high'],
    );
    const id = 'low-handler@package/lib/handler.js:1';
    recordVerdict(dir, id, 'tp', h);
    recordVerdict(dir, 'low-util@package/lib/util.js:1', 'fp', h);
    const again = triage(dir);
    assert.equal(
      again.find((r) => r.id === id).verdict,
      'tp',
      'verdicts survive a re-rank',
    );
    assert.deepEqual(json(path.join(h, 'precision.json')), {
      'low-handler': { tp: 1, fp: 0, precision: 1 },
      'low-util': { tp: 0, fp: 1, precision: 0 },
    });
    assert.throws(() => recordVerdict(dir, id, 'maybe', h), /tp or fp/);
    assert.throws(() => recordVerdict(dir, 'nope', 'tp', h), /no hit/);
    assert.equal(rankHits([], () => null).length, 0);
  } finally {
    rm(h);
  }
});

test('draft: chooses PVR, else the SECURITY.md address, else refuses; the item starts unapproved', () => {
  const h = tmp();
  try {
    F.saveFinding(complete(), h);
    const pvr = draft('SR-2026-001', fakeGh(PVR), h, '2026-02-01');
    assert.deepEqual(
      { ...pvr, file: path.relative(h, pvr.file) },
      {
        id: 'SR-2026-001',
        channel: 'pvr',
        to: 'acme/widget',
        file: path.join('drafts', '2026-02-01', 'SR-2026-001.md'),
        approved: false,
        sent: null,
      },
    );
    const body = fs.readFileSync(pvr.file, 'utf8');
    for (const part of [
      'acme-widget',
      'CVSS v4.0',
      'request a CVE',
      'pull request',
    ])
      assert.match(body, new RegExp(part));
    const mail = draft(
      'SR-2026-001',
      fakeGh({
        'private-vulnerability-reporting': { enabled: false },
        'contents/SECURITY.md': 'mail security@acme.example please',
      }),
      h,
      '2026-02-01',
    );
    assert.deepEqual(
      [mail.channel, mail.to],
      ['email', 'security@acme.example'],
    );
    assert.equal(loadOutbox(h).length, 1, 're-drafting replaces the entry');
    assert.throws(
      () => draft('SR-2026-001', fakeGh({}), h, '2026-02-01'),
      /no reporting channel/,
    );
  } finally {
    rm(h);
  }
});

const outboxWith = (h, over) => {
  F.saveFinding(complete(), h);
  put(
    queueFile('outbox.json', h),
    JSON.stringify([
      {
        id: 'SR-2026-001',
        channel: 'pvr',
        to: 'acme/widget',
        file: 'x.md',
        approved: false,
        sent: null,
        ...over,
      },
    ]),
  );
};
const posts = (io) => io.calls.filter((c) => c.line.includes('-X POST'));

test('send: never sends an item that is not approved', () => {
  const h = tmp();
  try {
    outboxWith(h, {});
    const io = fakeGh({});
    const res = sendOutbox({ send: true }, io, h, '2026-02-01', () => {});
    assert.deepEqual(res, [{ id: 'SR-2026-001', action: 'unapproved' }]);
    assert.equal(io.calls.length, 0);
    assert.equal(loadOutbox(h)[0].sent, null);
  } finally {
    rm(h);
  }
});

test('send: dry run by default, files an approved PVR item with --send', () => {
  const h = tmp();
  try {
    outboxWith(h, { approved: true });
    const io = fakeGh({
      'security-advisories/reports': {
        ghsa_id: 'GHSA-1',
        html_url: 'https://gh/1',
      },
      'repos/acme/widget/security-advisories': [],
    });
    const dry = sendOutbox({}, io, h, '2026-02-01', () => {});
    assert.equal(dry[0].action, 'would-file');
    assert.equal(posts(io).length, 0);
    sendOutbox({ send: true }, io, h, '2026-02-01', () => {});
    assert.equal(posts(io).length, 1);
    const f = F.loadFinding('SR-2026-001', h);
    assert.deepEqual(
      [f.status, f.ghsa, f.timeline.reported],
      ['reported', 'GHSA-1', '2026-02-01'],
    );
    assert.equal(loadOutbox(h)[0].sent, '2026-02-01');
  } finally {
    rm(h);
  }
});

test('send: refuses to file when existing reports cannot be listed', () => {
  const h = tmp();
  try {
    outboxWith(h, { approved: true });
    const io = fakeGh({
      'repos/acme/widget/security-advisories?': new Error('HTTP 403'),
    });
    assert.throws(
      () => sendOutbox({ send: true }, io, h, '2026-02-01', () => {}),
      /not filing/,
    );
    assert.equal(posts(io).length, 0);
  } finally {
    rm(h);
  }
});

test('send: records an existing PVR report and does not file a second one', () => {
  const h = tmp();
  try {
    outboxWith(h, { approved: true });
    const io = fakeGh({
      'repos/acme/widget/security-advisories': [
        {
          ghsa_id: 'GHSA-other',
          author: { login: 'someone' },
          summary: 'Command injection in widget',
        },
        {
          ghsa_id: 'GHSA-old',
          author: { login: 'ofri-peretz' },
          summary: 'Another title',
        },
        {
          ghsa_id: 'GHSA-mine',
          html_url: 'https://gh/mine',
          created_at: '2026-01-20T10:00:00Z',
          author: { login: 'ofri-peretz' },
          summary: 'Command injection in widget',
        },
      ],
    });
    const res = sendOutbox({ send: true }, io, h, '2026-02-01', () => {});
    assert.equal(res[0].action, 'existing');
    assert.equal(posts(io).length, 0);
    const f = F.loadFinding('SR-2026-001', h);
    assert.deepEqual(
      [f.status, f.ghsa, f.timeline.reported],
      ['reported', 'GHSA-mine', '2026-01-20'],
    );
  } finally {
    rm(h);
  }
});

test('send: an email item is never sent, only printed; mark-sent records it', () => {
  const h = tmp();
  try {
    outboxWith(h, {
      approved: true,
      channel: 'email',
      to: 'security@acme.example',
    });
    const io = fakeGh({});
    const log = [];
    const res = sendOutbox({ send: true }, io, h, '2026-02-01', (l) =>
      log.push(l),
    );
    assert.equal(res[0].action, 'email-ready');
    assert.equal(io.calls.length, 0);
    assert.match(log.join('\n'), /Check Gmail SENT first/);
    assert.equal(loadOutbox(h)[0].sent, null);
    markSent(
      'SR-2026-001',
      { gmail: 'msg1', to: 'security@acme.example' },
      h,
      '2026-02-02',
    );
    const f = F.loadFinding('SR-2026-001', h);
    assert.deepEqual(
      [f.status, f.report.url, f.timeline.reported],
      ['reported', 'mailto:security@acme.example', '2026-02-02'],
    );
    assert.deepEqual(
      [loadOutbox(h)[0].sent, loadOutbox(h)[0].gmail],
      ['2026-02-02', 'msg1'],
    );
  } finally {
    rm(h);
  }
});

test('reconcile: refreshes GitHub state and drafts day 30, 60 and 85 follow-ups once each', () => {
  const h = tmp();
  try {
    F.saveFinding(
      complete({
        status: 'reported',
        ghsa: 'GHSA-1',
        timeline: {
          opened: '2026-01-01',
          reported: '2026-03-01',
          fixed: null,
          published: null,
        },
      }),
      h,
    );
    const io = fakeGh({
      'security-advisories/GHSA-1': {
        state: 'draft',
        cve_id: 'CVE-2026-0001',
        credits_detailed: [
          { user: { login: 'ofri-peretz' }, state: 'accepted' },
        ],
      },
    });
    const run = (today) => reconcile(io, h, today, () => {}).map((x) => x.day);
    assert.deepEqual(run('2026-03-30'), [], 'day 29');
    assert.deepEqual(run('2026-03-31'), [30]);
    assert.deepEqual(run('2026-04-02'), [], 'once only');
    assert.deepEqual(run('2026-05-03'), [60], 'day 63: only the latest due');
    assert.deepEqual(run('2026-05-27'), [85]);
    assert.deepEqual(run('2026-06-30'), []);
    const f = F.loadFinding('SR-2026-001', h);
    assert.deepEqual(
      [f.advisory_state, f.cve, f.credit_state],
      ['draft', 'CVE-2026-0001', 'accepted'],
    );
    assert.deepEqual(
      f.followups.map((x) => x.day),
      [30, 60, 85],
    );
    assert.ok(
      fs.existsSync(
        path.join(h, 'drafts', '2026-03-31', 'SR-2026-001-followup-30.md'),
      ),
    );
  } finally {
    rm(h);
  }
});

test('stats: counts aggregates, names only published findings, refuses an open-finding term', () => {
  const h = tmp();
  const repo = tmp();
  try {
    const t = (reported, fixed, published = null) => ({
      opened: '2026-01-01',
      reported,
      fixed,
      published,
    });
    F.saveFinding(
      complete({
        id: 'SR-2026-001',
        status: 'published',
        timeline: t('2026-02-01', '2026-02-11', '2026-03-01'),
      }),
      h,
    );
    F.saveFinding(
      complete({
        id: 'SR-2026-002',
        title: 'Path traversal in secret-open-pkg',
        target: {
          repo: 'x/secret-open-pkg',
          ecosystem: 'npm',
          package: 'secret-open-pkg',
        },
        status: 'reported',
        timeline: t('2026-02-05', null),
      }),
      h,
    );
    put(path.join(h, 'hunts', 'a@1.0.0', 'summary.json'), '{}');
    put(path.join(h, 'hunts', 'b@1.0.0', 'summary.json'), '{}');

    assert.throws(() => stats({ write: true }, h, repo), /no \.open-findings/);

    put(path.join(repo, '.open-findings'), '# SR-2026-002\nsecret-open-pkg\n');
    const text = stats({ write: true }, h, repo);
    assert.match(text, /Packages hunted \| 2 \|/);
    assert.match(text, /Findings opened \| 2 \|/);
    assert.match(text, /Reported \| 2 \|/);
    assert.match(text, /Published \| 1 \|/);
    assert.match(text, /Median days from report to fix \| 10 \|/);
    assert.match(text, /acme-widget/);
    assert.doesNotMatch(text, /secret-open-pkg/);
    assert.equal(
      fs.readFileSync(path.join(repo, 'docs', 'track-record.md'), 'utf8'),
      text,
    );

    // Plant an open term in the output: the guard must refuse and write nothing.
    fs.rmSync(path.join(repo, 'docs'), { recursive: true });
    put(path.join(repo, '.open-findings'), 'acme-widget\n');
    assert.throws(() => stats({ write: true }, h, repo), /open-finding term/);
    assert.equal(
      fs.existsSync(path.join(repo, 'docs', 'track-record.md')),
      false,
    );
  } finally {
    rm(h, repo);
  }
});

test('adoption sync: skips repos the adoption loop looked at, refuses a second report, logs ours', () => {
  const h = tmp();
  fs.writeFileSync(
    LEDGER,
    JSON.stringify({
      ts: '2026-11-27T00:00:00Z',
      repo: 'acme/widget',
      kind: 'report',
      detail: 'x',
    }) + '\n',
  );
  assert.equal(adoptionLooked('https://github.com/Acme/Widget'), true);
  assert.equal(adoptionLooked('acme/other'), false);
  F.saveFinding(complete(), h);
  const io = fakeGh({ 'private-vulnerability-reporting': { enabled: true } });
  assert.throws(
    () => draft('SR-2026-001', io, h, '2026-12-06'),
    /adoption loop already reported/,
  );
  fs.writeFileSync(LEDGER, '');
  addReport('acme/widget', 'SR-2026-001', 'https://example.test/a');
  const [e] = fs
    .readFileSync(LEDGER, 'utf8')
    .trim()
    .split('\n')
    .map((l) => JSON.parse(l));
  assert.deepEqual(
    [e.repo, e.kind, e.detail],
    ['acme/widget', 'report', 'SR-2026-001'],
  );
  fs.writeFileSync(LEDGER, '');
  rm(h);
});
