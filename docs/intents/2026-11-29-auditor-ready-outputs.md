---
slug: auditor-ready-outputs
opened: 2026-11-29
repo: ofri-peretz/security-research
---

**Status:** opened 2026-11-29. Order chosen by the owner's delegate ("You choose the order"):
this one first, because it makes data we already collect usable by the two people who pay
for a pen test: the client's auditor and the client's prospects.

## What

Three outputs from an engagement that already passes `npm run engagement -- build`:

| Output             | Command                                  | Reader                                      |
| ------------------ | ---------------------------------------- | ------------------------------------------- |
| Control matrix     | in `report.html` and `out/controls.json` | the client's auditor (SOC 2, ISO, PCI)      |
| Assessment summary | `npm run engagement -- summary <slug>`   | the client's prospects, in security reviews |
| Signed report      | `npm run engagement -- sign <slug>`      | anyone checking the report wasn't edited    |

- **Control matrix.** Each coverage item (D-01 to D-14) and each finding maps to the controls it
  gives evidence for: SOC 2 TSC 2017 (CC4.1, CC6.x, CC7.1, CC8.1), ISO/IEC 27001:2022 Annex A
  (8.8, 8.25–8.29), PCI DSS v4.0.1 11.4, and HIPAA §164.308(a)(8). The mapping is data
  (`report/data/controls.json`), reviewed once, not written per engagement.
- **Assessment summary.** One page: client, target and version, test window, methodology,
  tester and independence statement, and counts by severity and status. No finding details,
  locations or exploit steps. It says it is not a SOC 2 report.
- **Signature.** `ssh-keygen -Y sign` over `report.json`, `report.html`, the summary, the control matrix and the retest letter, with the
  tester's key. `ssh-keygen -Y verify` checks it. No new dependency.

PDF: the report and letter get a print stylesheet; the browser's "Save as PDF" makes the file.

## Why

- Auditors check the pen-test requirement control by control. Without the mapping, the client
  rebuilds it by hand, or the auditor asks for it.
- The assessment summary is the document clients send most often, and today they'd have to
  redact the full report themselves, which risks leaking finding details.
- A signature turns "here is our report" into evidence an auditor can verify.

## Constraints

- **We don't issue SOC 2 reports.** Every output says the report is evidence for a CPA firm's
  audit, never an attestation of compliance.
- **The letter never contains what the report keeps confidential.** A test proves it: build a
  report with findings, then assert no finding title, location, CWE detail or exploit text
  appears in the letter.
- **Zero new runtime dependencies.** Node stdlib and `ssh-keygen`, which ships with macOS and
  every Linux distribution.

## Measures

Control-matrix rows with evidence per engagement; letters issued; signature verification
passes on every issued report (a test signs and verifies a fixture).
