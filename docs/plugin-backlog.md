# What dogfooding found in our ESLint plugins

Each item was found by running our own plugins on this repo. It's either on the labs (where
the right answer is known) or on our tooling (where a hit had to be triaged by hand). Fix them
in the eslint monorepo. When a fix ships, `scripts/lab-lint.mjs` fails until the matching
entry in `scripts/lab-expectations.json` is removed, and the inline suppressions named below
can go.

Versions: `node-security@6.3.10`, `secure-coding@6.5.9`, `mcp-sdk-security@2.1.6`, `grpc-security@1.0.0` (strict).
`mcp-sdk-security/no-unchecked-authorization-url` ships in the next `mcp-sdk-security` minor.

## Recall gaps: lab root causes with no rule

grpc-1 and grpc-2 are caught by `grpc-security/no-identity-from-metadata` and
`grpc-security/no-unguarded-reflection` (1.0.0).

| Lab  | Root cause                                                        | CWE      |
| ---- | ----------------------------------------------------------------- | -------- |
| ws-1 | No per-message membership check in a `ws` message handler         | CWE-639  |
| ws-2 | Origin header used as authentication; allowlist regex without `$` | CWE-1385 |

## Real-world recall: known CVEs our plugins miss

Found by `npm run hunt` on published packages with a public, fixed advisory. These are
the most valuable gaps, because each is a real bug that shipped.

| Package                         | Advisory                       | Root cause                                                                                                                                                               | What fires at the sink                                                                                                             |
| ------------------------------- | ------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------- |
| `mcp-remote@0.1.14` and earlier | CVE-2025-6514                  | The OAuth `authorization_endpoint` from a remote MCP server reaches the `open` package as `open(authorizationUrl.toString())`, which launches it through the OS (CWE-78) | `mcp-sdk-security/no-unchecked-authorization-url` (ofri-peretz/eslint, next minor)                                                 |
| `mcp-remote@0.1.15`             | CVE-2025-6514 (incomplete fix) | `open(sanitizeUrl(authorizationUrl))`: the sanitizer leaves the userinfo unencoded                                                                                       | Nothing. The rule abstains on an opaque sanitizer, since how complete it is can't be judged structurally. Fixed upstream in 0.1.16 |

`no-unchecked-authorization-url` follows the URL `redirectToAuthorization` receives into
`open` / `child_process` / `shell.openExternal` and reports it unless a scheme allowlist
(`url.protocol` compared, `ALLOWED.has(url.protocol)`, `startsWith('https://')`, or a regex
test) appears in the method.

## Rules worth adding (from the AI/MCP assessment research)

Each catches something static analysis can see. See [standards/ai-mcp-assessment.md](standards/ai-mcp-assessment.md).

| Candidate rule                                                          | CWE                    | Why                                  |
| ----------------------------------------------------------------------- | ---------------------- | ------------------------------------ |
| Outbound fetch of a metadata- or tool-supplied URL without an allowlist | CWE-918                | SSRF through MCP discovery and tools |
| Model output reaching `eval` / `innerHTML` / raw SQL                    | CWE-94, CWE-79, CWE-89 | LLM05                                |
| Tool description built from untrusted data                              | CWE-1427               | Tool poisoning at the source         |
| Webhook signature compared with `===`                                   | CWE-208                | Timing-unsafe verification           |
| Request body spread into a model create/update                          | CWE-915                | Mass assignment (API3)               |
| Wildcard OAuth scopes in MCP config                                     | CWE-250                | MCP02                                |

## Precision in the default config

> **Fixed in `eslint-plugin-secure-coding@6.5.5`** (ofri-peretz/eslint#1828). Re-hunting
> `mcp-remote@0.1.15` under recommended now gives 4 hits instead of 34; the 30
> `no-graphql-injection` false positives on ajv's code generator are gone.

The 2026-11-26 hunt of `mcp-remote@0.1.15`:

- **`strict`:** 371 hits. 146 `no-improper-type-validation`, 85 `no-insecure-comparison`
  (`==`), 77 `detect-object-injection`. Almost all of these are in bundled dependencies.
  `recommended` gives 34, so hunting defaults to `recommended`.
- **`secure-coding/no-graphql-injection`, in recommended: 30 false positives.** It fires on
  ajv's code generator, which builds JavaScript by string concatenation (for example
  `out += " { keyword: '" + ...` at `dist/chunk-*.js:1733`). The file has no GraphQL at all
  (the word "graphql" appears 0 times). This is the highest-priority precision bug found so far,
  because it's in the config users get by default. Fix: require a GraphQL client, a `gql`
  tag, or a query-shaped string (`query`/`mutation` + a selection set) before reporting.

## False positives

| Rule                                        | Where                                                   | What the rule misses                                                                                                                           | Status                                                  |
| ------------------------------------------- | ------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------- |
| `secure-coding/detect-object-injection`     | `protocol-ctf/solutions/ws-3/fixed-server.mjs:17`       | `Set.has(key)` denylist of prototype keys + `continue`                                                                                         | Fix in progress (session started 2026-11-26)            |
| `secure-coding/no-improper-sanitization`    | `protocol-ctf/challenges/websockets/ws-2/server.mjs:36` | `ws.send(JSON.stringify(...))` isn't an HTML sink                                                                                              | Fix in progress (same session)                          |
| `secure-coding/detect-object-injection` ×3  | `protocol-ctf/ctf.mjs` (`p.solves[id]` etc.)            | Key validated by a lookup that throws, in another function                                                                                     | Open; probably accept as a cross-function limit         |
| `secure-coding/detect-object-injection`     | `report/cvss.mjs` (`selected[k]`)                       | `keys.indexOf(k) < 0` early return is an allowlist guard                                                                                       | Open                                                    |
| `secure-coding/detect-object-injection`     | `report/build-cwe.mjs` (`entries[id]`)                  | Key is a `\d+` regex capture, so a numeric string                                                                                              | Open                                                    |
| `secure-coding/no-unchecked-loop-condition` | `protocol-ctf/lib/http.mjs:4`                           | `for await` body throws past a size limit, so it's bounded                                                                                     | Open                                                    |
| `secure-coding/detect-object-injection`     | `scripts/engagement.mjs` (`commands[cmd]()`)            | `if (!Object.hasOwn(o, k)) fail(...)` where `fail` always exits isn't seen as a guard. The rule's own message lists `Object.hasOwn` as a guard | Open; worked around by putting the call inside the `if` |
| `node-security/no-arbitrary-file-access`    | `report/build-cwe.mjs`                                  | Path is a CLI argument in a dev script                                                                                                         | Open; arguably by design                                |

## Wrong or contradictory messages

| Rule                                        | Problem                                                                                                                                                                      |
| ------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `node-security/detect-eval-with-expression` | On `new Function(...)` built from client input, the message says "Use template literals instead of eval() for string interpolation". That's the wrong fix for code injection |
| `secure-coding/no-insecure-comparison`      | Tags a timing-unsafe password comparison (CWE-208) as `OWASP:A02-Security` (Misconfiguration). A07 Authentication Failures fits better                                       |

## True positives our plugins found in our own code (fixed)

- `node-security/require-emitter-error-handler`: `protocol-ctf/lib/runner.mjs` and `ctf.mjs`
  spawned children with no `'error'` listener.
- `node-security/no-toctou-vulnerability`: `protocol-ctf/lib/flags.mjs` checked for the secret
  file and then wrote it, so concurrent servers could derive different flags.
- `secure-coding/no-format-string-injection`: `report/cli.mjs` logged a path the user controls
  inside the format string.
