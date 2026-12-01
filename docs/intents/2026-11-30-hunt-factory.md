---
slug: hunt-factory
opened: 2026-11-30
repo: ofri-peretz/security-research
---

**Status:** built 2026-11-30, PR pending. Accepted by the owner 2026-11-30 ("Accept, build it"). Opened the same day at the owner's request: "productizing our security research…
a 'software factory' to bug hunting and report them (without reveal open exploits)". Design→Build accepted.

## What

Turn the [hunting pipeline](2026-11-26-hunting-pipeline.md) from five commands an agent
strings together by hand into a factory: a queue in, sendable reports out. The only human
step left is approving each send. The factory ships as a package any researcher runs against
their own private store. We publish the tooling and the disclosed results, never a service.

| Stage   | Today                                               | Factory                                                                                                                                                                                  |
| ------- | --------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Intake  | an agent picks five packages each week by judgment  | `sr targets`: npm downloads above a floor, a public repo with a reporting channel (PVR enabled or SECURITY.md), a category not yet covered, not already in `hunts/`. A ranked queue file |
| Hunt    | `sr hunt <pkg>`, one package at a time              | `sr hunt --queue`: works through the queue, resumes after a crash, and skips packages it has already hunted                                                                              |
| Dedupe  | none                                                | each hit is checked against the package's existing GHSA/OSV advisories before triage, so we never re-report a known issue                                                                |
| Triage  | an agent reads every hit                            | hits are ranked by rule severity and whether untrusted input reaches them. An agent confirms the top ones; each verdict is recorded as a precision sample for that rule                  |
| Draft   | report text written by hand in `drafts/`            | `sr draft <id>`: channel detected (PVR, else the SECURITY.md address); the report body is rendered from `finding.json` with the CVE ask and a fix offer included                         |
| Approve | in chat                                             | one queue file the owner approves in one pass; `sr send` sends only the approved items, after checking the item wasn't already sent (PVR list, Gmail SENT)                               |
| Track   | `sr disclosure`, reconciliation is prose in a skill | `sr reconcile`: GHSA state, CVE and credits refreshed from GitHub; follow-up drafts at day 30, 60 and 85                                                                                 |
| Publish | `sr publish`                                        | unchanged, plus a rule issue filed in the eslint repo (roadmap §4)                                                                                                                       |
| Show    | CREDITS.md                                          | a public track-record page with aggregate counts only (hunted, reported, fixed, median days to fix) and named rows for disclosed findings only                                           |

## Why

- **Throughput is the bottleneck, not tooling.** The roadmap target is two triaged reports a
  month. Today every stage except Hunt costs agent judgment per package, and the drafts and
  send checks are hand work that already went wrong once (a report marked "unsent" had been
  filed six days earlier).
- **Credits are the proposition.** Each disclosed CVE is public evidence that the plugins find
  real bugs, which is what makes our reports and the plugins credible. More flow, more proof.
- **Every hunt grades the product.** Recorded triage verdicts give each rule a real-world
  precision number, and every miss becomes a rule (the sync loop).

## Constraints

- **Open findings never leave the private store.** That covers target names, file paths,
  payloads and drafts. The public side gets only aggregates and disclosed findings. The
  open-finding guard runs on every public write the factory makes, the track-record page
  included, and a test proves it blocks a planted term.
- **Nothing goes out without the owner's approval.** Sending stays one-door (AUTONOMY.md):
  `sr send` refuses an item that isn't marked approved in the queue file.
- **Hunting reads source and never runs it.** No live systems, no paid testing
  ([ROADMAP](../ROADMAP.md) Deferred).
- **Zero runtime dependencies**; `gh`, `npm` and `git` as today.
- **Packaging the factory for others to run means publishing it on npm under the owner's
  name,** so that step waits for its own approval after Build.

## Measures

- Reports sent per month (target ≥ 2) and median days from report to fix.
- Owner minutes per report: approving one queue file, against today's chat rounds.
- Triage precision per rule.
- Leaks: open-finding terms found in public output. Must stay at 0, enforced by the guard.

## Open for the owner

1. Approve this direction (`spec-accepted`), or narrow it to fewer stages.
2. Bug-bounty platforms (huntr, then HackerOne and Bugcrowd) are deferred until the flow is
   steady. Should the factory add a huntr channel now?
