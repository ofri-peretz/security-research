---
slug: standards-reconciler
opened: 2026-11-29
repo: ofri-peretz/security-research
---

# Every rule's CWE, CVSS and CVE claim is checked against MITRE and NVD each week

**Status:** built under the standing autonomy grant. The design is in this file and the code;
the human gate is the PR review.

## What

- `docs/standards/mapping.md` (and `.json`): every CWE that our published rules or CVE claims
  touch, with its OWASP Top 10 (2021 and 2025) category, CWE Top 25 rank, the rules that report
  it with their CVSS, and the CVEs with NVD's CVSS. A CWE Top 25 entry with no rule shows **gap**.
- `npm run reconcile`, weekly in `.github/workflows/standards-reconcile.yml`: re-fetches MITRE's
  catalog and NVD, regenerates the mapping, opens a PR when the data moved, and files one issue
  per (repo, kind) on the repo that owns the fix. The kinds are a rule citing a CWE MITRE
  discourages, a CVE whose NVD CWE is unrelated to the rule's, a rule CVSS that is 3+ points from
  NVD's scores for the CVEs it catches, a claim naming a rule that does not exist, and a rule gap
  (a CVE or Top 25 CWE no rule covers).
- `npm run verify` fails when the committed mapping is stale.

## Why

The first offline run found 62 rules citing discouraged, Pillar or malformed CWEs. It also found
that 35 of 49 rule ids in eslint's CVE examples no longer exist, and that our CWE catalog held none
of MITRE 5.0's groupings, because MITRE renamed Category to Grouping. Nothing caught any of these.
Accuracy claims in a security plugin need a check that runs without anyone remembering it.

## Constraints

- No new dependencies: `fetch`, `unzip` and `gh` only.
- Issue bodies are rewritten each run and close when empty, so a fixed item drops off without a
  human.
- Only public data (MITRE, NVD, published rule metadata). Nothing from private findings.
