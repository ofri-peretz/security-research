// CLI wiring for the hunt factory commands; sr.mjs only dispatches here.
import { parseArgs } from 'node:util';
import * as F from './findings.mjs';
import { realIo } from './channel.mjs';
import { buildTargets } from './targets.mjs';
import { recordVerdict, triage } from './hits.mjs';
import { draft, markSent, sendOutbox } from './outbox.mjs';
import { reconcile, stats } from './tracking.mjs';

const today = () => new Date().toISOString().slice(0, 10);
const opts = (rest, options) =>
  parseArgs({ args: rest, allowPositionals: true, options });

export const commands = (io = realIo) => ({
  async targets(rest) {
    const { values: v } = opts(rest, {
      category: { type: 'string' },
      'min-downloads': { type: 'string' },
      limit: { type: 'string' },
    });
    const items = await buildTargets(
      {
        category: v.category,
        minDownloads: v['min-downloads'] && Number(v['min-downloads']),
        limit: v.limit && Number(v.limit),
      },
      io,
    );
    for (const t of items)
      console.log(
        `${String(t.downloads).padStart(9)}  ${t.package}  ${t.channel}`,
      );
    console.log(`${items.length} queued in ${F.home()}/queue/targets.json`);
  },

  triage(rest) {
    const {
      values: v,
      positionals: [dir, verdict],
    } = opts(rest, {
      verdict: { type: 'string' },
    });
    if (!dir)
      throw new Error('usage: triage <hunt-dir> [--verdict <hitId> tp|fp]');
    if (v.verdict) {
      console.log(
        JSON.stringify(recordVerdict(dir, v.verdict, verdict), null, 2),
      );
      return;
    }
    for (const r of triage(dir).slice(0, 15))
      console.log(
        `${String(r.severity).padStart(4)}  ${r.known ? 'known ' : ''}${r.entry ? 'entry ' : ''}${r.request ? 'request ' : ''}${r.id}`,
      );
  },

  draft(rest) {
    const e = draft(rest[0], io, F.home(), today());
    console.log(
      `${e.id}: ${e.channel} -> ${e.to}, draft ${e.file}. Approve it in queue/outbox.json.`,
    );
  },

  send(rest) {
    sendOutbox({ send: rest.includes('--send') }, io, F.home(), today());
  },

  'mark-sent'(rest) {
    const {
      values: v,
      positionals: [id],
    } = opts(rest, {
      gmail: { type: 'string' },
      to: { type: 'string' },
    });
    markSent(id, v, F.home(), today());
    console.log(`${id} recorded as reported to ${v.to}`);
  },

  reconcile() {
    reconcile(io, F.home(), today());
  },

  stats(rest) {
    process.stdout.write(stats({ write: rest.includes('--write') }));
  },
});
