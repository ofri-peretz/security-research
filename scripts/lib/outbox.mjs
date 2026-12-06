// Draft, approve, send: the outbox is one file the owner approves in a pass.
// Email never goes out from here (that is Gmail's job); PVR goes out only when approved.
import fs from 'node:fs';
import path from 'node:path';
import * as F from './findings.mjs';
import { detectChannel } from './channel.mjs';
import { queueFile, readJson, writeJson } from './targets.mjs';
import { addReport, adoptionReported } from './adoption.mjs';

const OWNER = 'ofri-peretz';
const outboxFile = (h) => queueFile('outbox.json', h);
export const loadOutbox = (h = F.home()) => readJson(outboxFile(h), []);

export function renderReport(f) {
  const { description } = F.privateReport(f);
  return [
    `# ${f.title}`,
    `**Affected:** \`${f.target.package}\` (${f.target.repo}), ${f.affected.fixed ? `< ${f.affected.fixed}` : `>= ${f.affected.introduced}`}`,
    description,
    '## CVE',
    "Once you've confirmed the issue, could you request a CVE through the GitHub advisory (or tell us if you'd prefer we do)? We'd like the fix to carry one so downstream scanners pick it up.",
    '## Fix',
    "We're glad to open a pull request with the fix and a regression test if that helps. Say the word and we'll send it against the branch you prefer.",
  ].join('\n\n');
}

export function writeDraft(name, text, h, today) {
  const file = path.join(h, 'drafts', today, name);
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  fs.writeFileSync(file, text + '\n', { mode: 0o600 });
  return file;
}

export function draft(id, io, h = F.home(), today) {
  const f = F.loadFinding(id, h);
  const errors = F.validateFinding(f);
  if (errors.length) throw new Error(`${id} isn't ready: ${errors.join('; ')}`);
  const { channel, to } = detectChannel(f.target.repo, io);
  if (!channel) throw new Error(`${f.target.repo} has no reporting channel`);
  const box = loadOutbox(h);
  const old = box.find((e) => e.id === id);
  if (old?.sent) throw new Error(`${id} was already sent`);
  const theirs = adoptionReported(f.target.repo);
  if (theirs)
    throw new Error(
      `${id}: the adoption loop already reported to ${f.target.repo} on ${theirs.ts.slice(0, 10)}; check it's a different bug before drafting`,
    );
  const file = writeDraft(`${id}.md`, renderReport(f), h, today);
  const entry = { id, channel, to, file, approved: false, sent: null };
  writeJson(outboxFile(h), [...box.filter((e) => e.id !== id), entry]);
  return entry;
}

// Fails closed: if we can't list existing reports we can't rule out a duplicate, so don't file.
function existingReport(f, io) {
  let list;
  try {
    list = JSON.parse(
      io.gh(['api', `repos/${f.target.repo}/security-advisories?per_page=100`]),
    );
  } catch (e) {
    throw new Error(
      `${f.id}: can't list existing reports on ${f.target.repo} (${e.message}); not filing, check by hand`,
      { cause: e },
    );
  }
  return list.find((a) => a.author?.login === OWNER && a.summary === f.title);
}

function record(f, ghsa, url, date) {
  f.status = 'reported';
  f.ghsa = ghsa ?? null;
  f.report = { url: url ?? null };
  f.timeline.reported ??= date;
  addReport(f.target.repo, f.id, url);
}

/** Dry run unless `send`. Returns what happened to each item that was looked at. */
export function sendOutbox(
  { send = false },
  io,
  h = F.home(),
  today,
  log = console.log,
) {
  const box = loadOutbox(h);
  const out = [];
  for (const item of box) {
    if (item.sent) continue;
    if (!item.approved) {
      out.push({ id: item.id, action: 'unapproved' });
      continue;
    }
    if (item.channel === 'email') {
      log(
        `${item.id}: ready to email ${item.to}, draft ${item.file}. Check Gmail SENT first; send it from Gmail, then: sr mark-sent ${item.id} --gmail <msgId> --to ${item.to}`,
      );
      out.push({ id: item.id, action: 'email-ready' });
      continue;
    }
    const f = F.loadFinding(item.id, h);
    const found = existingReport(f, io);
    if (found) {
      if (send) {
        record(
          f,
          found.ghsa_id,
          found.html_url,
          (found.created_at ?? today).slice(0, 10),
        );
        F.saveFinding(f, h);
        item.sent = today;
      }
      log(`${item.id}: already filed as ${found.ghsa_id}, not filing again`);
      out.push({ id: item.id, action: 'existing' });
      continue;
    }
    if (f.status !== 'triage') {
      log(`${item.id}: finding is ${f.status}, not filing`);
      out.push({ id: item.id, action: 'skipped' });
      continue;
    }
    if (!send) {
      log(`DRY RUN: would file ${item.id} on ${item.to}. Re-run with --send.`);
      out.push({ id: item.id, action: 'would-file' });
      continue;
    }
    const res = JSON.parse(
      io.gh(
        [
          'api',
          '-X',
          'POST',
          `repos/${f.target.repo}/security-advisories/reports`,
          '--input',
          '-',
        ],
        JSON.stringify(F.privateReport(f)),
      ),
    );
    record(f, res.ghsa_id, res.html_url, today);
    F.saveFinding(f, h);
    item.sent = today;
    log(`${item.id}: filed ${res.html_url}`);
    out.push({ id: item.id, action: 'filed' });
  }
  writeJson(outboxFile(h), box);
  return out;
}

/** Records an email the owner sent from Gmail. */
export function markSent(id, { gmail, to }, h = F.home(), today) {
  if (!gmail || !to)
    throw new Error('usage: mark-sent <id> --gmail <msgId> --to <addr>');
  const f = F.loadFinding(id, h);
  record(f, null, `mailto:${to}`, today);
  f.timeline.reported = today;
  F.saveFinding(f, h);
  const box = loadOutbox(h);
  const item = box.find((e) => e.id === id);
  if (item) Object.assign(item, { sent: today, gmail });
  writeJson(outboxFile(h), box);
}
