# Research Authorization & Scope

This statement records the authorization and the self-imposed boundaries under which
security research in this workspace is conducted. It is public on purpose: maintainers who
receive a report, and anyone auditing this work, should be able to see the rules it binds
itself to before reading a single finding.

## Authorization basis

- The research targets **publicly distributed open-source software** (npm packages and the
  like), analysed on **locally installed copies** and in this repository's own
  intentionally-vulnerable labs. It accesses no system that is not already public, and runs
  against no third party's hosted or production environment.
- As authorized security research — vulnerability research, reproduction, patch development
  and coordinated disclosure — the work is **permitted under Anthropic's Usage Policy**,
  which explicitly allows authorized security testing, penetration testing, and CTF work.
  AI assistance used here is bounded to the in-scope activities below.

## In scope

- Downloading and inspecting publicly available packages and their source.
- Static and dynamic analysis of those packages on a local machine.
- Writing a **minimal reproduction** of a suspected vulnerability in a local sandbox or lab.
- Drafting a **proposed patch** for the maintainer.
- **Coordinated, private disclosure** to the maintainer.

## Out of scope — boundaries this work binds itself to

- No testing against live, hosted, or third-party-operated systems.
- No mass, automated, or indiscriminate exploitation of deployed software.
- No tooling whose purpose is to evade detection or defensive controls.
- No public naming of an unfixed finding — in any file, issue, PR, or commit message —
  before a fix ships or the disclosure window closes.
- No withholding of a confirmed finding beyond the disclosure window, and no sale, trade, or
  transfer of a finding to any party other than the maintainer.

The distinction that governs all of the above: being authorized makes the research
**permitted**; it does not widen what is **done**. A legitimate finding reaches the
maintainer as a reproduction and a proposed fix, never as a weapon.

## Disclosure

Findings are reported privately to the maintainer — via GitHub private vulnerability
reporting or the contact in the package's `SECURITY.md` — and held under a 90-day window.
A public writeup appears only after a fix ships or that window closes. See the
[Disclosure policy](README.md#disclosure-policy) for the repository-level statement.

## Ratification

This statement takes effect from the commit that introduces it. The authoring commit, made
under the maintainer's GitHub identity, is its signature.

- Maintainer: Ofri Peretz
- Workspace: [ofri-peretz/security-research](https://github.com/ofri-peretz/security-research)
