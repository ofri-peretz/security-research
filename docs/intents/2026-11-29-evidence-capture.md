---
slug: evidence-capture
opened: 2026-11-29
repo: ofri-peretz/security-research
---

**Status:** opened 2026-11-29, second after
[auditor-ready-outputs](2026-11-29-auditor-ready-outputs.md).

## What

Testing records its own evidence. Today a tester writes `manual.json` by hand after the fact.
Instead, every request made during testing goes through one recorder:

`npm run engagement -- capture <slug> <M-id> -- <request>` sends one HTTP request and writes the
request and response to `evidence/<M-id>/<n>.json` with a SHA-256 hash, a UTC timestamp, and the
hash of the previous entry, so the evidence log is a hash chain. `manual.json` entries then cite
evidence by hash, and `build` refuses an entry whose evidence is missing or whose chain is
broken.

An agent (Claude Code, driven by the coverage items D-01 to D-14) uses the same recorder. That's
what makes the testing AI-driven and still auditable: the agent proposes and records, a person
confirms each finding before it enters `findings.json`.

## Why

- **Evidence that can't be quietly edited.** A broken chain fails the build, so a report can't
  cite a response that was changed after capture.
- **Cheaper engagements.** Capture removes the hand-written step, which is most of a tester's
  reporting time.
- **Scope is checked on every request**, not trusted. That protects the client and us.

## Constraints

- **Only in scope.** The recorder refuses any host not listed in a new `scope.hosts` array
  in `engagement.json` (today's `boundary` is prose, so it can't be checked), and refuses to run before `authorization.md` is marked signed.
- **Secrets stay out of evidence.** `Authorization`, `Cookie` and `Set-Cookie` values are
  replaced with their hash before writing.
- **A person confirms findings.** The agent can write `manual.json` results; only a person
  moves a result into `findings.json`. `build` shows who confirmed each finding.
- **Zero new runtime dependencies.** Node's `fetch` and `crypto`.

## Measures

Share of `manual.json` entries backed by captured evidence (target: all); requests refused as out
of scope; build refusals for broken chains (target: zero in real engagements, proven non-zero
in a test).
