---
slug: evidence-capture
intent: docs/intents/2026-11-29-evidence-capture.md
opened: 2026-11-29
---

**Status:** drafted 2026-11-29, built in the same change as the tests.

# Evidence capture

One recorder sends one HTTP request for an engagement and writes what was sent and received to
the client workspace as a hash chain. `manual.json` entries cite that evidence by hash, and the
merged SARIF step refuses entries whose evidence is missing or altered.

## Engagement record

`engagement.json` gains two fields (added to `report/templates/saas-engagement.json`):

- `scope.hosts`: array of hostnames the recorder may contact. An entry matches a URL when it
  equals the URL's hostname, or its `host:port`. The template ships it empty, so nothing is in
  scope until the tester lists hosts.
- `authorization`: `{ "signed": false, "date": "", "by": "" }`. The recorder runs only when
  `signed` is `true` and `date` and `by` are non-empty. It mirrors `authorization.md`; the
  tester sets it after the client signs.

## Entry format

File: `<client dir>/evidence/<M-id>/<n>.json`, `n` counting from 1 within the M-id. Keys:

```json
{
  "seq": 1,
  "id": "M-01",
  "n": 1,
  "timestamp": "2026-11-29T10:00:00.000Z",
  "request": { "method": "GET", "url": "...", "headers": {}, "body": null },
  "response": { "status": 200, "headers": {}, "body": "..." },
  "prev": null,
  "hash": "<64 hex>"
}
```

- `seq` is the position in the whole engagement (all M-ids share one chain).
- `timestamp` is UTC, ISO 8601.
- Bodies are UTF-8 text, cut at 1 MiB (`response.truncated: true` when cut).
- Redirects are not followed (`redirect: manual`), so a response can't move the request out of
  scope; the 3xx response is the evidence.

## Chain rule

`hash` is the SHA-256 (hex) of the entry's canonical JSON without the `hash` key (keys sorted,
no whitespace). `prev` is the previous entry's `hash` by `seq`, `null` for `seq` 1.
Verification reads every entry, orders by `seq`, and fails when `seq` has a gap, a `hash` does
not match its content, or a `prev` does not match. Deleting the newest entry is not detectable
from the files alone; `verify` prints the head hash so the tester can record it.

## Scope rule

Before any network call the recorder refuses: a non-http(s) URL, a host not in `scope.hosts`,
authorization not signed. Nothing is written for a refused request.

## Redaction rule

Header values for `Authorization`, `Proxy-Authorization`, `Cookie` and `Set-Cookie` are replaced
by `sha256:<hex of the value>` in the entry. The real values are sent but never stored. The
entry hash covers the redacted form.

## Citing evidence

A `manual.json` entry may carry `evidence: ["<entry hash>", ...]` (64-hex strings).
`mergedSarif` verifies the whole chain when any entry exists, and refuses when a cited hash is
not in the chain. Entries without `evidence` still build (the share of cited entries is a
measure, not yet a gate).

## CLI

`node scripts/capture.mjs <slug> <M-id> <METHOD> <url> [--header 'K: V']... [--data <body>]`
(`npm run capture -- ...`). Prints the entry path and hash. `node scripts/capture.mjs verify
<slug>` checks the chain.

## Tests

`scripts/capture.test.mjs` against a local `127.0.0.1` server: out-of-scope host refused;
unsigned authorization refused; Cookie and Authorization redacted (and still sent); chain
verifies; one edited byte breaks verification and `mergedSarif`; a manual entry citing an
unknown hash is refused; a cited real hash builds.
