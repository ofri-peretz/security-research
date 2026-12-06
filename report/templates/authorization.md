# Authorization to test and rules of engagement

This document authorizes **{{tester}}** ("the tester") to perform the security assessment
described below against systems owned or operated by **{{client}}** ("the client"). No testing
starts until it is signed by someone at the client with authority over every system in scope.

> Template, not legal advice. Have it reviewed before first use. Sections 7 to 10 (systems,
> SaaS, AI-assisted analysis) were added 2026-12-06 and need the same review.

## Engagement

- Engagement ID: {{engagementId}}
- Systems in scope: listed in the attached scoping questionnaire, section 2
- Environment: {{environment}}
- Test window: {{start}} to {{end}}, {{hours}}
- Tester source IP addresses: {{sourceIps}}

## Rules of engagement

1. The tester tests only the systems listed in scope. Anything discovered outside scope is
   reported to the client and not tested further.
2. No denial-of-service or load testing, and no social engineering, unless listed here:
   {{exceptions}}.
3. The tester stops and contacts the emergency contact immediately on any sign of instability,
   of a third party's data, or of an existing compromise.
4. Data the tester sees is used only for this assessment. Evidence that contains client data is
   stored encrypted, access is limited to the testers named here, and it is destroyed
   {{retention}} after the final report.
5. The tester's own findings stay confidential to the client. They aren't published unless the
   client agrees in writing. Vulnerabilities in third-party software found during the test are
   reported to that vendor under coordinated disclosure, after telling the client and without
   identifying the client.
6. The client confirms it may authorize testing of each system in scope, including systems
   hosted by cloud providers, under those providers' testing policies.

## Systems and SaaS

7. Assessment type, one of: {{assessmentType}}
   - **Code review**: source the client provides or names. Read, never run against production.
   - **Configuration review**: read-only access the client grants (a read-only cloud role, an
     admin export, screenshots). The tester never asks for or keeps write credentials.
   - **Passive checks**: what any visitor sees (TLS, headers, DNS, public endpoints), at normal
     browsing rates.
   - **Active testing**: requests crafted to find vulnerabilities. Only against the systems and
     hostnames listed in scope, inside the test window, from the source IPs above.
8. A SaaS product the client uses but doesn't operate (for example its CRM or identity provider)
   is in scope only for the client's own configuration of it. Active testing of the vendor's
   platform needs the vendor's written permission or a published testing policy that covers it.
9. Credentials the client grants are scoped to this engagement, held in a password manager, and
   revoked by the client at the end of the test window. The tester confirms when it no longer
   holds any.

## Automated and AI-assisted analysis

10. The tester uses automated tools, including static analysis and an AI model (Claude, by
    Anthropic) run under the tester's account, to read the code and configuration in scope. The
    model has read-only access and runs nothing against client systems. Client data is
    processed under these provider terms: {{aiDataTerms}} (the tester confirms before signing
    that they don't allow training on client data). The client may opt out here: {{aiOptOut}}.

## Contacts

- Client primary contact: {{clientContact}}
- Client emergency contact: {{clientEmergency}}
- Tester contact: {{testerContact}}

## Signatures

|        | Name | Title | Signature | Date |
| ------ | ---- | ----- | --------- | ---- |
| Client |      |       |           |      |
| Tester |      |       |           |      |
