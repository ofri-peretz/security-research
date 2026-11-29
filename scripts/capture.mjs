#!/usr/bin/env node
// Records one HTTP request for an engagement as a link in the evidence hash chain.
//
//   npm run capture -- <slug> <M-id> <METHOD> <url> [--header 'K: V']... [--data <body>]
//   npm run capture -- verify <slug> [--head <hash>]   (--head fails if the chain's newest hash differs)
//
// Refuses hosts outside engagement.json scope.hosts and unsigned authorization.
import { parseArgs } from 'node:util';
import { capture, verifyChain } from './lib/capture.mjs';
import { clientDir } from './lib/engagement.mjs';

const { values: o, positionals: p } = parseArgs({
  allowPositionals: true,
  options: {
    header: { type: 'string', multiple: true },
    head: { type: 'string' },
    data: { type: 'string' },
  },
});
const fail = (msg) => {
  console.error(msg);
  process.exit(1);
};
try {
  if (p[0] === 'verify' && p[1]) {
    const chain = verifyChain(clientDir(p[1]), { head: o.head });
    console.log(
      `chain ok: ${chain.length} entries, head ${chain.at(-1)?.hash ?? 'none'}`,
    );
  } else if (p.length === 4) {
    const [slug, id, method, url] = p;
    const { file, entry } = await capture({
      slug,
      id,
      method,
      url,
      headers: o.header ?? [],
      data: o.data,
    });
    console.log(`${file}\n${entry.hash}`);
  } else {
    fail(
      "usage: capture <slug> <M-id> <METHOD> <url> [--header 'K: V']... [--data <body>] | capture verify <slug> [--head <hash>]",
    );
  }
} catch (e) {
  fail(e.message);
}
