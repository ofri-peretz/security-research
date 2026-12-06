// Intake and the hunt queue: `sr targets` writes a ranked queue, `sr hunt --queue` works it.
import fs from 'node:fs';
import path from 'node:path';
import { home } from './findings.mjs';
import { detectChannel, repoOf } from './channel.mjs';
import { adoptionLooked } from './adoption.mjs';

const safe = (pkg) => pkg.replace('/', '__');
export const queueFile = (name, h = home()) => path.join(h, 'queue', name);

export function readJson(file, fallback) {
  return fs.existsSync(file)
    ? JSON.parse(fs.readFileSync(file, 'utf8'))
    : fallback;
}

export function writeJson(file, value) {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  fs.writeFileSync(file, JSON.stringify(value, null, 2) + '\n', {
    mode: 0o600,
  });
}

/** A hunt counts once it finished: a crash leaves a directory without summary.json. */
export function isHunted(pkg, h = home()) {
  const dir = path.join(h, 'hunts');
  if (!fs.existsSync(dir)) return false;
  return fs
    .readdirSync(dir)
    .some(
      (d) =>
        d.startsWith(`${safe(pkg)}@`) &&
        fs.existsSync(path.join(dir, d, 'summary.json')),
    );
}

export async function buildTargets(
  { category = 'mcp', minDownloads = 10000, limit = 20 },
  io,
  h = home(),
) {
  const q = new URLSearchParams({
    text: category,
    size: String(Math.min(250, limit * 5)),
  });
  const { objects } = await io.json(
    `https://registry.npmjs.org/-/v1/search?${q}`,
  );
  const cands = objects
    .map(({ package: p }) => ({
      package: p.name,
      version: p.version,
      repo: repoOf(p.links?.repository ?? p.repository?.url),
    }))
    .filter(
      (c) => c.repo && !isHunted(c.package, h) && !adoptionLooked(c.repo),
    );
  await Promise.all(
    cands.map(async (c) => {
      try {
        c.downloads =
          (
            await io.json(
              `https://api.npmjs.org/downloads/point/last-week/${c.package}`,
            )
          ).downloads ?? 0;
      } catch {
        c.downloads = 0;
      }
    }),
  );
  const items = [];
  for (const c of cands
    .filter((x) => x.downloads >= minDownloads)
    .sort((a, b) => b.downloads - a.downloads)) {
    if (items.length >= limit) break;
    const ch = detectChannel(c.repo, io);
    if (ch.channel) items.push({ ...c, ...ch, status: 'queued' });
  }
  writeJson(queueFile('targets.json', h), { items });
  return items;
}

/** Hunts each queued item in order, saving status after each so a crash resumes where it stopped. */
export async function runQueue(huntFn, h = home(), log = console.log) {
  const file = queueFile('targets.json', h);
  const queue = readJson(file, { items: [] });
  for (const item of queue.items) {
    if (item.status !== 'queued') continue;
    if (isHunted(item.package, h)) item.status = 'skipped';
    else {
      try {
        await huntFn(item.package);
        item.status = 'done';
      } catch (e) {
        item.status = 'failed';
        item.error = String(e.message ?? e);
      }
      log(`queue: ${item.package} ${item.status}`);
    }
    writeJson(file, queue);
  }
  return queue.items;
}
