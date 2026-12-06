---
slug: scout-and-review
opened: 2026-12-06
repo: ofri-peretz/security-research
---

**Status:** accepted by the owner 2026-12-06 ("Accept, build it"), with the defaults below: scout and `sr review` for repos
first, the scout as a local scheduled task, and an authorization template drafted for lawyer review. The owner asked on 2026-12-06 for three things: a security scout
that keeps finding vulnerabilities the way we already do, a product that makes a security review of a repo, a system or a SaaS easy
and ends in a SOC 2 or pen-test style report built on Anthropic's features, and the security work kept in sync with the adoption agent.
Part 3a shipped with this intent; the scout, `sr review` and the authorization template followed.

## Where we stand

| Piece              | Today                                                                                                                                      | Gap                                                                                                                                                |
| ------------------ | ------------------------------------------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| Scout              | two loops: the weekly hunt (Mondays, drives the [factory](2026-11-30-hunt-factory.md)) and the adoption loop, which scans repos it pitches | nothing reacts between Mondays: a new advisory in our CWE classes, a new release of a hunted package, or a new rule that would catch something old |
| Review product     | `sr scan` → SARIF; `sr engagement build/summary/sign` → SOC 2 control matrix and signed report; the code-scanning Action                   | four commands and hand triage. No step for logic bugs that lint can't see. No path for a live system or SaaS                                       |
| Sync with adoption | two stores: the factory's private store and the adoption ledger. The ledger holds far more scans and reports than the factory              | neither one checked the other, so both could hunt the same repo or report the same bug twice                                                       |

## What

1. **Scout.** It runs every day, not only on Mondays, and has three triggers. Each one writes to the private queue only.
   - A new GHSA in a CWE class we have rules for. The scout hunts variants of it in similar packages, and a miss becomes a rule issue.
   - A new release of a package we have hunted. The scout re-scans it with the latest plugins.
   - A new plugin release. The scout re-runs it over the corpus we have already hunted and diffs the results against earlier runs.
2. **`sr review <target>`**, one command from target to report:
   - A repo (path or GitHub URL): detect the stack and pick a preset, run `sr scan`, then a Claude review pass for what lint misses (authz, business logic, secrets in history). Subagents triage in parallel, then `engagement build` writes the SOC 2 control matrix and the pen-test style report. The report is delivered as a private artifact the owner shares.
   - A system or SaaS: read only the configuration we are given access to (cloud IaC, headers, auth settings) plus passive checks. Active testing needs a signed scope (the constraints below).
3. **One ledger for both agents.**
   - a. _Done in this PR:_
     - `sr targets` skips any repo the adoption loop has already scanned or reported.
     - `sr draft` refuses when the adoption loop has already reported to that repo.
     - Every report we file is appended to the adoption ledger.
   - b. The adoption loop's reports roll into our track record and CREDITS. They are counted in aggregate while open and named once they are published.
   - c. Published credits feed adoption pitches as evidence, for example "found and fixed in your ecosystem". Adoption targets with a high signal feed hunt targets.

## Anthropic features, used where they fit

| Feature                                                         | Used for                                                                          |
| --------------------------------------------------------------- | --------------------------------------------------------------------------------- |
| Claude Code `security-review`, `/code-review`                   | the logic-bug pass in `sr review`, after lint has run                             |
| Subagents and workflows                                         | triage fan-out, one hit per agent, each verdict recorded as a precision sample    |
| Scheduled agents (routines)                                     | the daily scout                                                                   |
| Claude GitHub Action (already here as `claude-code-review.yml`) | `sr review` as a client's PR check                                                |
| Artifacts                                                       | report delivery: private by default, the owner shares                             |
| Claude Approvals                                                | the gate in a client repo: findings above a severity block a merge until reviewed |

## Constraints

- Open findings stay in the private store, as for the factory. The guard runs on every public write.
- **No active testing of systems we don't own without a written scope** ([ROADMAP](../ROADMAP.md) Deferred, no paid testing).
- Zero runtime dependencies. Claude passes go through Claude Code itself, not an SDK inside the package.
- Sending stays one-door. The scout and `sr review` only draft.

## Measures

- Time from a new GHSA in our classes to a variant hunt: under 24 hours.
- `sr review` on a mid-size repo: one command, a report in under 30 minutes, and owner minutes spent counted.
- Duplicate reports between the two agents: 0. This PR's test enforces it for every new draft.
- Reports per month across both agents, counted once.

## Open for the owner

1. Accept this direction (`spec-accepted`), or narrow it. My default: scout and `sr review` for repos first, systems and SaaS after.
2. Whether the scout runs as a cloud routine. That needs read access to the private store from the cloud, which means a token. My default: run it as a local scheduled task until you say otherwise.
3. Systems and SaaS reviews need a written-authorization template, which is a legal document. My default: draft it and leave it for lawyer review.
