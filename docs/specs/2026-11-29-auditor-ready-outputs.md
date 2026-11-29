---
slug: auditor-ready-outputs
intent: docs/intents/2026-11-29-auditor-ready-outputs.md
opened: 2026-11-29
---

**Status:** built 2026-11-29 under the owner's standing autonomy instruction. Review the merged
result; it hasn't been through the usual Design→Build acceptance.

# Auditor-ready outputs: spec

A control matrix, an attestation letter, and signed reports, all derived from an engagement that
already passes `engagement build`. Nothing here is an attestation of compliance: every output says
it is evidence for the client's auditor.

## Decisions

1. **The mapping is data.** `report/data/controls.json` holds control titles, a baseline per
   coverage item and per finding, and a per-domain mapping for D-01 to D-14. Reviewed once, not
   written per engagement.
2. **Only coverage with a result of `pass` or `fail` is evidence.** `n/a` and `out-of-scope`
   items never appear in the matrix.
3. **A finding gets** the finding baseline, the mapping of the coverage item that produced it, and
   any SOC 2 criteria the tester tagged on it.
4. **The matrix is built by `report/controls.mjs`** (`controlMatrix`) and used by two outputs:
   a "Control matrix" section in `report.html` and `out/controls.json`. `controls.json` carries
   finding IDs, severity and status only, no titles.
5. **The attestation letter** (`attestationLetter` in `report/render.mjs`) is built from
   `out/report.json`, so its counts match the signed report. It holds client, target and version,
   test window, methodology, tester and independence, counts by severity and by status, and the
   not-a-SOC-2-report statement. It never holds a finding ID, title, location, CWE or exploit text.
6. **Signing** uses `ssh-keygen -Y sign -n security-report` over `report.json`, `report.html` and
   `attestation-letter.html`, writing `<file>.sig`. `sign` refuses if any of the three is missing,
   and prints the `ssh-keygen -Y verify` commands. No new dependency.
7. **Print.** The report keeps its `@media print` block (rows no longer split across pages); the
   letter gets its own, with an A4 `@page`.

## Files

- `report/data/controls.json`, `report/controls.mjs` (new)
- `report/render.mjs`: control matrix section, `attestationLetter`, print rules
- `scripts/engagement.mjs`: `attest`, `sign`, and `controls.json` written by `build`
- `report/dogfood/out/report.html`: regenerated golden
- Tests: `report/report.test.mjs`, `scripts/auditor-outputs.test.mjs`

## Mapping

Every coverage item with evidence gets: SOC 2 CC4.1 and CC7.1, ISO 27001 8.29, PCI DSS 11.4.1,
HIPAA 164.308(a)(8). Every finding gets: SOC 2 CC7.1, ISO 27001 8.8, PCI DSS 11.4.4, HIPAA
164.308(a)(1)(ii)(B). Per domain, in addition:

| Item | SOC 2 (TSC 2017) | ISO/IEC 27001:2022 Annex A | PCI DSS v4.0.1 |
| ---- | ---------------- | -------------------------- | -------------- |
| D-01 | CC6.6            | 8.9                        | 11.4.3         |
| D-02 | CC6.1            | 8.5                        |                |
| D-03 | CC6.1            | 8.5                        |                |
| D-04 | CC6.1, CC6.3     | 5.15, 8.3                  |                |
| D-05 | CC6.1, CC6.6     | 8.26                       |                |
| D-06 | CC6.6            | 8.26, 8.28                 |                |
| D-07 |                  | 8.26                       |                |
| D-08 | CC6.1            | 8.24                       |                |
| D-09 | CC6.1, CC6.6     | 5.23, 8.9                  |                |
| D-10 | CC8.1            | 8.25, 8.32                 |                |
| D-11 | CC7.2, CC7.3     | 8.15, 8.16                 |                |
| D-12 | CC6.1, CC6.7     | 8.24                       |                |
| D-13 | CC9.2            | 5.19, 8.26                 |                |
| D-14 | CC6.1            | 8.26                       |                |

Sources: AICPA Trust Services Criteria 2017 (CC4.1, CC6.x, CC7.x, CC8.1, CC9.2); ISO/IEC
27001:2022 Annex A clauses 5.x and 8.x; PCI DSS v4.0.1 requirement 11.4 (11.4.1 methodology,
11.4.3 external test, 11.4.4 correction and retest); HIPAA Security Rule 45 CFR 164.308(a)(1)(ii)(B)
and (a)(8). PCI 11.4.2 (internal) is left out because the template does not say which network the
test was run from. Mappings the author was unsure of were left out, not guessed.

## Tests

- Control matrix rows for a fixture: standards present, D-04 reaches CC6.3, `n/a` items are not
  evidence, every finding reaches PCI 11.4.4.
- The report renders the matrix section and a print block.
- Confidentiality: from the dogfood findings, the letter contains no title, CWE ID or name,
  exploit scenario, description, finding ID or location.
- End to end: `build` writes `controls.json`; `attest` refuses before a build; `sign` refuses
  without outputs; a throwaway ed25519 key signs all three files, `ssh-keygen -Y verify` passes,
  and an edit to `report.html` fails verification (skipped only if `ssh-keygen` is missing).
