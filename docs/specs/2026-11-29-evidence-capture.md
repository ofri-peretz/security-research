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
  is `host:port` of the URL, or is the bare hostname and the URL uses the scheme's default port
  (80 for http, 443 for https). A non-default port needs an explicit `host:port` entry. The template ships it empty, so nothing is in
  scope until the tester lists hosts.
- `authorization`: `{ "signed": false, "date": "", "by": "" }`. The recorder runs only when
  `signed` is `true` and `date` and `by` are non-empty. It mirrors `authorization.md`; the
  tester sets it after the client signs.

## Entry format

File: `<client dir>/evidence/<M-id>/<seq>.json`, named by the entry's `seq`; `n` counts from 1
within the M-id. A `.claim-<seq>` marker is created exclusively before the write so two captures
racing for one position fail loudly; entries are written with the `wx` flag. Keys:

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
- Bodies are UTF-8 text, or base64 with `encoding: "base64"` when the bytes are not valid UTF-8, cut at 1 MiB (`response.truncated: true` when cut).
- Redirects are not followed (`redirect: manual`), so a response can't move the request out of
  scope; the 3xx response is the evidence.

## Chain rule

`hash` is the SHA-256 (hex) of the entry's canonical JSON without the `hash` key (keys sorted,
no whitespace). `prev` is the previous entry's `hash` by `seq`, `null` for `seq` 1.
Verification reads every entry, orders by `seq`, and fails when `seq` has a gap, an entry's
`seq` differs from its filename, its `id` differs from its directory, a `hash` does not match
its content, or a `prev` does not match. Deleting the newest entry is not detectable from the
files alone; `verify` prints the head hash so the tester can record it, and
`verify <slug> --head <hash>` fails when the chain's newest hash differs from the recorded one.

## Scope rule

Before any network call the recorder refuses: a non-http(s) URL, a host not in `scope.hosts`,
authorization not signed. Nothing is written for a refused request.

## Redaction rule

Values of request and response headers whose name matches `/auth|token|api[-_]?key|secret|session|csrf|cookie/i`
(which covers Authorization, Cookie, Set-Cookie, X-Api-Key, X-Auth-Token), and of URL query
params whose name matches the same pattern, are replaced by `sha256:<hex of the value>` in the
entry; the param or header name is kept. The real values are sent but never stored. The entry
hash covers the redacted form.

Limits: bodies (request and response) are stored as recorded and are not redacted. A secret in
a body, or in a header or param whose name does not match the pattern, is stored. Review
entries before sharing them.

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
unknown hash is refused; a cited real hash builds. Bare-host port rule; X-Api-Key, X-Auth-Token and `?api_key=` redaction
(`q` kept); non-UTF-8 body as base64; tail truncation caught with `--head`; swapped entries,
edited `prev`, and seq/filename or id/directory mismatches caught; a claimed seq fails the write.
