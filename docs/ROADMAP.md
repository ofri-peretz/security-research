# Roadmap

The goal is a security-testing service: we test a client's application and hand over a report
that their SOC 2 auditor and their prospects accept. The research track (finding and
disclosing real bugs) feeds it, because a public credit record is what makes a new vendor
credible. Each item links the intent or spec that holds its detail. An item is done when the
command in its last column passes.

## 1. Reports an auditor accepts

| Item                                                                                       | Source                                                                                                   | Done when                                                  |
| ------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------- |
| Auditor-ready outputs: control mapping, retest status and a prospect-facing letter         | [intent](intents/2026-11-29-auditor-ready-outputs.md), [spec](specs/2026-11-29-auditor-ready-outputs.md) | Spec accepted, build merged, `npm test` green              |
| Evidence capture: testing records its own evidence instead of a hand-written `manual.json` | [intent](intents/2026-11-29-evidence-capture.md), [spec](specs/2026-11-29-evidence-capture.md)           | Spec accepted, build merged, `npm test` green              |
| A redacted sample report from a pilot engagement                                           | [report v2 spec](specs/2026-11-26-report-v2-saas.md)                                                     | `report/samples/` holds it and the report tests pass on it |

## 2. Able to take an engagement

| Item                                                                        | Source                                                               | Done when                                         |
| --------------------------------------------------------------------------- | -------------------------------------------------------------------- | ------------------------------------------------- |
| The authorization and rules-of-engagement form is reviewed by a lawyer      | [engagement workflow](decisions/2026-11-26-engagement-workflow.md)   | That decision records the review date             |
| Professional and cyber liability insurance                                  | owner                                                                | The policy number is recorded in the private repo |
| A trust page: where client data lives, the authorization statement, credits | [AUTHORIZATION.md](../AUTHORIZATION.md), [CREDITS.md](../CREDITS.md) | Live and linked from the README                   |
| A tester credential buyers ask for (OSCP)                                   | owner                                                                | Certificate held                                  |

## 3. A public track record

| Item                                                                 | Source                                                     | Done when                                                                  |
| -------------------------------------------------------------------- | ---------------------------------------------------------- | -------------------------------------------------------------------------- |
| Every report carries a 90-day disclosure date and gets one follow-up | private store                                              | Every finding record has `disclosure_due`                                  |
| Accepted advisories carry a CVE ID, not only a GHSA                  | [CREDITS.md](../CREDITS.md)                                | `gh api /advisories/<ghsa> -q .cve_id` prints a CVE for each disclosed row |
| A weekly hunt with a target of two triaged reports a month           | [hunting pipeline](intents/2026-11-26-hunting-pipeline.md) | The public credits count rises month over month                            |
| Gaps our own plugins missed are fixed upstream                       | [plugin backlog](plugin-backlog.md)                        | `scripts/lab-lint.mjs` passes with fewer expectations                      |

## Deferred

- **A SOC 2 report for us as a vendor.** Client data never leaves the tester's machine
  (workspaces are 0700/0600, outside git), so a trust page and questionnaire answers cover
  early buyers. Revisit when a buyer requires it.
- **HackerOne and Bugcrowd programs.** Hold until the weekly hunt produces a steady flow;
  huntr fits the open-source npm targets we already scan.
