// Network and `gh` access for the factory, injectable so tests run offline, plus the reporting
// channel of a repo: GitHub private vulnerability reporting (PVR), else a SECURITY.md address.
import { execFileSync } from 'node:child_process';

export const realIo = {
  async json(url) {
    const res = await fetch(url);
    if (!res.ok) throw new Error(`${res.status} ${url}`);
    return res.json();
  },
  gh: (args, input) =>
    execFileSync('gh', args, {
      encoding: 'utf8',
      input,
      maxBuffer: 64 * 1024 * 1024,
      stdio: ['pipe', 'pipe', 'pipe'],
    }),
};

/** "owner/name" from a registry repository URL, or null when it is not on GitHub. */
export function repoOf(url) {
  const m = /github\.com[/:]([\w.-]+)\/([\w.-]+?)(?:\.git)?(?:[/#].*)?$/.exec(
    url ?? '',
  );
  return m ? `${m[1]}/${m[2]}` : null;
}

/** { channel: 'pvr' | 'email' | null, to } */
export function detectChannel(repo, io) {
  try {
    const pvr = JSON.parse(
      io.gh(['api', `repos/${repo}/private-vulnerability-reporting`]),
    );
    if (pvr.enabled) return { channel: 'pvr', to: repo };
  } catch {}
  try {
    const text = io.gh([
      'api',
      `repos/${repo}/contents/SECURITY.md`,
      '-H',
      'Accept: application/vnd.github.raw',
    ]);
    const m = /[\w.+-]+@[\w-]+(?:\.[\w-]+)+/.exec(text);
    if (m) return { channel: 'email', to: m[0] };
  } catch {}
  return { channel: null, to: null };
}
