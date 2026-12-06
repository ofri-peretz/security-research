# Roadmap

The goal is to conduct security assessments and produce reports that a SOC 2 auditor accepts,
with every check shipped as a package anyone can run. There is no paid testing service.
Research earns the public credits that make our reports credible. The sync loop turns every
finding into a lint rule. Dogfooding proves our own packages on this repo. Productizing ships
the checks so a team runs them in its own CI. Each item links the file that holds its detail. An item is
done when the check in its last column passes.

## 1. Reports an auditor accepts

| Item                                                                                                        | Source                                               | Done when                                                                                                  |
| ----------------------------------------------------------------------------------------------------------- | ---------------------------------------------------- | ---------------------------------------------------------------------------------------------------------- |
| Auditor-ready outputs: SOC 2 control mapping, retest status, signed letter                                  | [spec](specs/2026-11-29-auditor-ready-outputs.md)    | Built ([#11](https://github.com/ofri-peretz/security-research/pull/11)); owner review recorded in the spec |
| Evidence capture: scope-checked, hash-chained, recorded while testing                                       | [spec](specs/2026-11-29-evidence-capture.md)         | Built ([#10](https://github.com/ofri-peretz/security-research/pull/10)); owner review recorded in the spec |
| A redacted sample report from an authorized assessment (our own apps or an open-source project that agrees) | [report v2 spec](specs/2026-11-26-report-v2-saas.md) | Done: `report/samples/serverless-plugins/` (our serverless plugins), checked by `npm run verify`           |

## 2. Able to conduct an assessment

| Item                                                                            | Source                                                               | Done when                             |
| ------------------------------------------------------------------------------- | -------------------------------------------------------------------- | ------------------------------------- |
| The authorization and rules-of-engagement form is reviewed by a lawyer          | [engagement workflow](decisions/2026-11-26-engagement-workflow.md)   | That decision records the review date |
| A trust page: where assessment data lives, the authorization statement, credits | [AUTHORIZATION.md](../AUTHORIZATION.md), [CREDITS.md](../CREDITS.md) | Live and linked from the README       |

## 3. Credits and a public track record

| Item                                                                                                                     | Source                                                     | Done when                                                                                                                                                        |
| ------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Every report carries a 90-day disclosure date and gets one follow-up                                                     | private store                                              | Every report in the private credits ledger has a finding record, so `npm run disclosure` lists its deadline (two of twelve today; the emailed reports have none) |
| Disclosed advisories carry a CVE ID, not only a GHSA                                                                     | [CREDITS.md](../CREDITS.md)                                | `gh api repos/<owner>/<repo>/security-advisories/<ghsa> -q .cve_id` prints a CVE for each row. Only the maintainer can request one, so we ask in the report      |
| A weekly scheduled `sr targets` then `sr hunt --queue`, target two triaged reports a month                               | [hunt factory](intents/2026-11-30-hunt-factory.md)         | Scheduled for Mondays from 2026-11-30 (five new packages a run, triage only, nothing is sent). Done when rows in the public credits ledger rise month over month |
| A daily `sr scout`: new GHSAs in our CWE classes, new releases of hunted packages, plugin updates re-run over the corpus | [scout and review](intents/2026-12-06-scout-and-review.md) | Scheduled daily as a local task from 2026-12-06 (queues only, nothing is sent). Done when a new GHSA in our classes gets a variant hunt within 24 hours          |
| A huntr profile for the open-source npm targets we already scan                                                          | owner                                                      | Profile linked from CREDITS.md                                                                                                                                   |

## 4. Sync loop: every finding becomes a rule

A bug we find by hand and no rule catches is a gap in the product. The loop closes it.

| Item                                                                                   | Source                                                             | Done when                                                                              |
| -------------------------------------------------------------------------------------- | ------------------------------------------------------------------ | -------------------------------------------------------------------------------------- |
| Each lab root cause with no rule gets one (`ws-1`, `ws-2` done in node-security 6.4.0) | [plugin backlog](plugin-backlog.md)                                | `npm run lab-lint` passes with that entry removed from `scripts/lab-expectations.json` |
| Each known CVE our plugins miss on a published package gets a rule                     | [plugin backlog](plugin-backlog.md)                                | `npm run hunt` on that version reports it                                              |
| A disclosed finding opens a rule issue in the eslint repo automatically                | `npm run publish-advisory`                                         | Publishing an advisory files the issue, and a test proves it                           |
| Rule CWE, CVSS and CVE claims stay checked against MITRE and NVD                       | [standards reconciler](intents/2026-11-29-standards-reconciler.md) | The weekly `standards-reconcile` workflow is green                                     |

## 5. Dogfooding our own packages here

All 24 of our security plugins already lint this repo (`npm run lint:eslint`, strict). Next,
the packages from the other repos:

| Package                        | Where it fits                                                                                    | Done when                                                                    |
| ------------------------------ | ------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------- |
| burgee (CLI framework)         | `scripts/sr.mjs`, `scripts/engagement.mjs` and `report/cli.mjs` are hand-rolled argument parsers | All three run on burgee and `npm run test:scripts` passes                    |
| oxmutate (mutation testing)    | The CVSS scorer, the mapping and the evidence hash chain, where a wrong number ships silently    | A mutation score is recorded for `report/` and gated in CI                   |
| `@interlace/ui`                | The HTML report and the trust page                                                               | Both render with it, checked at 390px                                        |
| Any gap found while dogfooding | —                                                                                                | Filed in the owning repo and linked from [plugin backlog](plugin-backlog.md) |

## 6. Productizing the checks

The same checks we run in an assessment, shipped so any team runs them in its own CI.

| Item                                                                                                                                             | Done when                                                        | Status                                                                                                                                                                                                     |
| ------------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Stack presets: one config per stack (Next.js + Prisma, NestJS + TypeORM, an MCP server) composing the right plugins                              | Each preset lints its lab with zero false positives              | MCP server done ([`presets/mcp-server.mjs`](../presets/mcp-server.mjs), tested on the ai-1 lab). Next.js + Prisma and NestJS + TypeORM to do                                                               |
| `npx` scan: lint a repo with the matching preset and write SARIF plus the findings report                                                        | Runs on a lab and the output passes `report/validate.mjs`        | Done: `sr scan` ([`scripts/scan.test.mjs`](../scripts/scan.test.mjs))                                                                                                                                      |
| A GitHub Action that uploads that SARIF to code scanning                                                                                         | A lab repo shows alerts in its Security tab                      | Done: `.github/workflows/code-scanning.yml`, checked with `gh api repos/ofri-peretz/security-research/code-scanning/alerts --jq length`                                                                    |
| The findings report generator usable on its own, from that scan's SARIF                                                                          | `npx` on a lab writes a report that passes `report/validate.mjs` | Done: `sr scan --report <dir>`, checked with `node report/validate.mjs <dir>/report.json` ([`scripts/scan.test.mjs`](../scripts/scan.test.mjs))                                                            |
| `sr review <dir\|github-url>`: stack-detected plugins (TS included), SARIF and the scan report, then a read-only Claude Code pass for logic bugs | One command from a repo to a draft report in under 30 minutes    | Done for repos ([`scripts/scout.test.mjs`](../scripts/scout.test.mjs)). Systems and SaaS: the [authorization form](../report/templates/authorization.md) sections 7 to 10 wait for the lawyer review in §2 |

## Deferred

- **A paid testing service, and with it insurance, a SOC 2 report for us and a buyer-facing
  credential.** Decided 2026-11-29: we don't sell testing. Packages, never services.
- **HackerOne and Bugcrowd programs.** Hold until the weekly hunt produces a steady flow.
