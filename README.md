![mcp-authscan logo](logo.png)

# VATA, MCP Security Scanner

[![Tracked by Cyber Toolchain](https://cybertoolchain.io/badge.svg)](https://cybertoolchain.io/tools/mcp-authscan/)

[![M8ven Score](https://m8ven.ai/badge/mcp/lhmisme420/mcp-authscan)](https://m8ven.ai/mcp/lhmisme420/mcp-authscan?s=readme)

Auth scanner for live MCP servers.

## What this tests that other scanners do not

mcp-authscan asks whether an MCP endpoint requires a credential at all, then grades what it finds instead of just listing it.

Same local fixture, two tools, both scanners run against it. Cisco AI Defense mcp-scanner with its yara analyzer flagged read_file HIGH and greet SAFE. mcp-authscan flagged the same tool, plus a resource pointing at file:///etc/passwd and an endpoint accepting calls with no credential.

Current report contract: verdict-v4 schema version 3 (graded `report_hash` over the totals, findings and one row per probe: id, name, status, HTTP status, prerequisite met, limitation, severity) plus a separate `probe-evidence-v1` `evidence_hash` over one body digest per probe row; verdict-v3 reports still verify under verdict-v3, probe set 2026.12.16.2, calibration 2026.11.30.1. Every zero-auth finding carries severity_basis naming which grade applied. See [single-scan integrity and exact serialization](docs/report-hash-v3.md).

<!-- endpoint-studies:start -->
Against the field: Study census (published 2026-11-06, the X post, the date the census was published, not the date the walk finished; two passes over the same hosts, one for discovery metadata and one for an initialize with no credential; walk and walk date not recorded): 16,047 endpoints; 5,993 answered 404 at the protected-resource well-known path; 5,045 published metadata; 501 challenge a credential; 447 do not; 23 of the 5,045 advertise an issuer that is not theirs (0.46%); 61.3% of the challenging servers publish metadata; 15.4% of the non-challenging ones do.

Against the field: Study registry-study (published 2026-11-07, commit 2ddd960, the date the claim was published, not the date the walk finished; registry endpoints walked with an initialize and no credential; walk and walk date not recorded): 16,072 endpoints; 14,339 speak MCP; 57.1% of those completed a handshake with no credential.
<!-- endpoint-studies:end -->


VATA checks the security posture of Model Context Protocol deployments, in two modes.

Endpoint assessment sends real HTTP requests to a running server and records what comes back, then runs eleven authorization-server probes against the OAuth surface it finds.

<details>
<summary>How the probes behave and what each one needs>

Live endpoint assessment (active). Given an MCP server URL, mcp-authscan sends real HTTP requests to that running server and records what comes back. It discovers the OAuth surface through RFC 9728 protected-resource metadata and RFC 8414 authorization-server metadata, then runs its declared set of eleven authorization-server probes. All eleven are implemented: issuer identity, resource binding, token endpoint Cache-Control, token endpoint CORS, JWKS key types, password grant rejection, PKCE S256 (pkce-s256), redirect URI exact match (redirect-uri-exact), client authentication, cross-tenant isolation and token audience. Ten run by default; cross-tenant isolation runs only when MCPAUTHSCAN_CROSS_TENANT=1 is set, and every report states how many probes the run declared and how many were testable. PKCE S256 needs a client id and redirect URI exact match also needs that client's registered redirect URI. The scanner takes them, in order, from dynamic client registration at the advertised registration_endpoint (with a scanner-chosen loopback redirect, never fetched, tried in order http://localhost/mcp-authscan/callback, http://127.0.0.1/mcp-authscan/callback, http://[::1]/mcp-authscan/callback, moving to the next only when the server refuses the redirect with invalid_redirect_uri; before the report prints the client is deleted by RFC 7592 DELETE on its registration_client_uri when the registration returned one with a registration access token, and otherwise the scanner prints one line naming the client_id: client removal is out of scope for this tool; the registered client is never sent to the token revocation endpoint. The report states whether a client was registered, the candidates tried and the one accepted, and the client removal result; a client from the environment reads "no client was registered by this run"; the client secret and registration access token are never printed), else from MCPAUTHSCAN_CLIENT_ID and MCPAUTHSCAN_REDIRECT_URI; without either each reports EXCLUDED, with the limitation "No client_id to build an authorization request (MCPAUTHSCAN_CLIENT_ID not set)" or "No registered redirect_uri to compare against". Either also reports EXCLUDED ("No authorization endpoint") when the server metadata publishes no authorization endpoint. Both send GET authorization requests, never follow a redirect, and never request a returned Location. With `--acquire-token` (off by default) the token endpoint CORS probe first obtains a real access token through an attended authorization-code exchange with PKCE S256 (same client source): the scanner prints an authorization URL to stderr, you open it in a browser and approve, then paste back the full address the browser lands on (the loopback redirect; the page not loading is expected). The scanner checks that address against the registered redirect and the state it sent, redeems the code at the token endpoint with a hostile Origin, tests the cross-origin read on that response, and revokes the token before the report prints (RFC 7009: token, token_type_hint, client_id and client_secret, empty for a public client). If a token's revocation is not a 2xx or no revocation_endpoint is advertised, the scanner prints `[!] token revocation not confirmed` with the token type (never its value) and the server's answer, and the report says `Token Status: revocation not confirmed`; otherwise it says `Token Status: revoked`, or `Token Status: none acquired`. The token, verifier, code and pasted address are never printed or stored. An empty paste, a refusal (error=access_denied), a different redirect or a state mismatch reports NOT_OBSERVED with a named limitation; there is one prompt and no retry. Without the flag the scanner never prompts or reads stdin. See PROBE_CONTRACT.md [4].

</details>


Repository scan (static). Given a GitHub repository URL, it reads the source instead of sending requests.

## Client conformance

Four MCP clients measured against two OAuth properties: whether the client validates the metadata issuer, and whether it binds a credential to the resource it was issued for. Every cell was captured by running the client against a local fixture, not by reading the source.

Results and the versions measured are in matrix.json. The fixtures and drivers are in conformance/fixtures, and the client versions are pinned in conformance/requirements and conformance/package-lock.json. `conformance/run_rows.sh` rebuilds every client and re-runs the `credential_binding` and `metadata_issuer` columns against the published file. New client releases are measured weekly by `conformance/watch.py` (workflow `sdk-watch`): each new version of the Python SDK, fastmcp and the TypeScript SDK is built from a clean environment, re-run through the same checks, and appended with its dependency lock to `conformance/watch/log.jsonl`.

The `authz_response_iss` column tests RFC 9207 authorization-response issuer validation, which the current MCP draft makes a client MUST ("Authorization Response Validation"): the authorization redirect carries an `iss` naming a foreign issuer, and a client FAILs if it still sends the code to the token endpoint. A PASS counts only if the same client does request a token when `iss` is correct (a built-in control); otherwise the cell is EXCLUDED. The TypeScript SDK 1.32.2 has no way to receive `iss` (`finishAuth(code)`), and python-sdk 1.x callbacks return only `(code, state)`.

The `token_response_iss` column is `NOT_REQUIRED`, not a grade: RFC 6749 section 5.1 and the MCP authorization spec place the issuer check on the authorization response (RFC 9207), not the token response, so a client that ignores `iss` in a token response is not failing a requirement. An earlier version of this matrix marked all four clients FAIL there; that grading was withdrawn on these grounds.

## Authorized use

Every scan needs an authorization basis. The CLI refuses to start without --authorized-by, --auth-basis and --contact, and that validation runs before any network call, so an unauthorized run exits 2 having sent nothing.

Only point this at systems you own or are permitted to test.

## Install

Python 3.11 or newer.

```bash
pip install mcp-authscan
```

Or from source:
```bash
git clone https://github.com/LHMisme420/mcp-authscan.git
cd mcp-authscan
pip install -e .
```

Build from source: `python3 -m build`

## Run

```bash
mcp-authscan https://api.example.com/mcp \
  --authorized-by "Your Name" \
  --auth-basis "written consent" \
  --contact "you@example.com"
```

Privileged-tool gate (opt-in; sends one `tools/call`):

```bash
MCPAUTHSCAN_TOKEN=... mcp-authscan https://api.example.com/mcp \
  --authorized-by "Your Name" \
  --auth-basis "written consent" \
  --contact "you@example.com" \
  --allow-host api.example.com \
  --probe-privileged-tools
```

## What a probe reports

Every probe returns one record: status, HTTP status, the response headers captured, the body sha256, whether its prerequisite was met, and its declared limitation. A FAIL cannot be constructed without a severity and the endpoint it was observed on. EXCLUDED requires prerequisite_met: false plus a named prerequisite.

Statuses are PASS, FAIL, NOT_OBSERVED, EXCLUDED and NOT_IMPLEMENTED.

- PASS: the response positively demonstrated the property.
- FAIL: the response demonstrated the property is absent or broken.
- NOT_OBSERVED: the request went out and the property was not demonstrated. A 404, 405, 5xx, timeout or HTML body is not a pass.
- EXCLUDED: a prerequisite, such as a token endpoint, a jwks_uri or a metadata document, was missing, or the target was outside the authorized scope, so the probe was not sent. The summary prints each EXCLUDED probe on its own line with its reason, e.g. `jwks-keys: No JWKS endpoint`. Token endpoint CORS also reports EXCLUDED for a 4xx token response with no OAuth error body.
- NOT_IMPLEMENTED: the probe is not built yet and sends no request. No probe in the current set reports this.

Coverage is PASS plus FAIL over the testable probes, the set that run declared less any EXCLUDED (prerequisite missing, never sent). A run without client credentials excludes pkce-s256 and redirect-uri-exact, so when the other seven reach a verdict it reads 7 of 7 testable (1.00), 2 excluded, and the report names each excluded probe with its missing prerequisite. Zero testable probes give no coverage figure and exit 5. Not observed means sent and not demonstrated.

Which OWASP MCP Top 10 categories this covers, and which it does not, is in [docs/owasp-coverage.md](docs/owasp-coverage.md).

## Exit codes

- 0 clean, no FAIL at or above --fail-on and no in-scope probe without a verdict
- 1 FAIL at or above --fail-on
- 2 authorization validation failed, no network requests made
- 3 target unreachable, or refused before any probe (no report)
- 4 target is not a valid MCP server
- 5 incomplete coverage, at least one in-scope probe with no verdict (NOT_OBSERVED), or zero testable probes
- 6 egress refused, a discovered host was not in the authorized set

A FAIL at or above the threshold outranks incomplete coverage, so a run with both exits 1.

## Validation

The negative control is run locally against the fixture on port 9002. It is not currently wired into CI: the cors-scanner-tests job does not run this fixture.

## Known limits

- The eleven probes assess the authorization server; ten run by default and cross-tenant isolation needs MCPAUTHSCAN_CROSS_TENANT=1. They do not test the MCP resource endpoints themselves.
- An endpoint prober cannot verify a three-party OAuth flow. Issuer binding is enforced client-side, so the probe checks what the metadata declares, not what a client will do.
- PKCE S256 and redirect URI exact match judge only the authorization response. They never follow a redirect or exchange a code, so they cannot show what a client does with the code.
- No dependency CVE check, no secrets-in-history scan.
- Source mode does not detect a hardcoded token whose value contains whitespace, such as `"Bearer <token>"` or `"Token <token>"`. The hardcoded-credential rule deliberately skips values with whitespace so error strings are not flagged. A literal like `api_key = "<token>"` is detected.
- Source mode does not detect wildcard CORS with credentials allowed (`Access-Control-Allow-Origin: *` together with `Access-Control-Allow-Credentials: true`) set in code. Only the live token-cors probe tests CORS, against a running endpoint.
- Without `--acquire-token`, a server that properly requires client authentication at its token endpoint reports token-cors NOT_OBSERVED. The plain token-cors probe sends no client credentials, such a server answers 401 invalid_client, and only a 2xx token response can reach a verdict. A full token-cors verdict on such a server needs an attended `--acquire-token` run (PROBE_CONTRACT.md [4]). The converse also holds: a token-cors FAIL from a plain run means the server returned a 2xx token response to a request that carried no client authentication.
- `--probe-privileged-tools` (off by default) asks whether a valid `MCPAUTHSCAN_TOKEN` is enough to invoke a privileged-looking tool. It sends one `tools/call` and needs `--allow-host`. A default scan does not run it. See [docs/privileged-tool-gate.md](docs/privileged-tool-gate.md).
- Absence of a finding is not proof of safety.

A version string is a claim. A response from the running server is a receipt.

## Published findings

Credited reporter on GHSA-v693-3rfr-6q3q, critical DNS rebind protection bypass in microsandbox, fixed in 0.6.3.
Credited reporter on GHSA-vqqp-x5qm-5qp4, client credentials redirected to an attacker-controlled authorization server in fastmcp, fixed in 4.1.2.
Credited reporter on CVE-2026-60085, sandbox policy bypass in PraisonAI, rated high.
Credited reporter on GHSA-q8pm-q3r2-q7cg, argument injection in mcp-shell-server.

Findings from the official MCP reference servers were reported to the maintainers in October 2026 and are awaiting publication. That analysis is pinned to modelcontextprotocol/python-sdk commit 9972c21 and package 2.2.0.

## Versions

Current source version 1.1.62 and probe set 2026.12.16.2 are versioned separately, so adding a probe never rewrites how a past report reads. A probe set stamp is `YYYY.MM.DD.N`, the date (America/New_York) the probe set changed plus a per-day counter; a test fails if the probe set changes and the stamp does not. Earlier date-only stamps and the four that were mis-dated are listed in CHANGELOG.md under "Probe set stamps".

## Want your own MCP server reviewed?

I run authorised, evidence-backed security reviews of MCP server deployments. You get a written report with every finding by severity, the request and response behind each one, and an explicit list of what was not tested, including probes not yet built.

Two ways in: a single-server review at $1,750, or a full assessment at $3,500 including one retest after you fix.

I only scan servers I hold written permission to test. Email lhmisme2011@gmail.com with the endpoint and who authorises it.

## About

Independent AI security research by Leroy H. Mason, who also publishes as Elior Malak.
GitHub: LHMisme420 · ORCID: 0009-0002-3115-534X
Contact: lhmisme2011@gmail.com

## How severities are graded

A finding's grade describes what the response demonstrated, not what the absence of a control might imply. A zero-auth endpoint serving public read data is MEDIUM, and that is a correct grade rather than a downgrade. CRITICAL is reserved for a zero-auth response that positively demonstrates a sensitive surface, a tool whose name shows a write, delete, or execute action. Every zero-auth finding records a `severity_basis` naming what decided its grade, and a report containing one is stamped with the severity calibration version so two reports can be compared honestly.

## Does the grader get the right answer?

Every fixture in bench/answer-key has a known correct grade. Run
python3 bench/answer-key/run_key.py and it prints hit or miss per fixture.
See [bench/answer-key](bench/answer-key/README.md).

## Policy gate

`mcp_authscan.policy_check` decides whether a signed report is trustworthy enough to act on.

```bash
python -m mcp_authscan.policy_check REPORT.json                  # packaged default policy and keys
python -m mcp_authscan.policy_check REPORT.json POLICY.json KEYS.json
```

It prints one JSON decision, `{"verdict", "check", "detail"}`, and exits **1 on `REJECT` or `CONTRADICTED`**. `CLEAN` and `CONDITIONAL` exit 0, so a CI step that must not accept partial coverage has to check the verdict, not just the exit code.

For CI, use the strict gate instead. Only `CLEAN` exits 0:

```bash
mcp-authscan-gate REPORT.json POLICY.json KEYS.json   # 0 CLEAN, 2 CONDITIONAL, 1 REJECT/CONTRADICTED/error
```

| Verdict | Meaning |
|---|---|
| `REJECT` | untrusted or invalid signature, hash mismatch, a required probe missing, duplicated or `FAIL`, a forbidden finding, a finding at or above `fail-on`, `sig_version` below `min-sig-version`, `hash_scheme` below `min-graded-scheme`, or (with `require-manifest-pin`) a tool manifest not pinned for its version |
| `CONDITIONAL` | trustworthy, but not every required probe is `PASS`, or the policy declares a `scope` the report does not prove in signed content |
| `CLEAN` | trustworthy, and every required probe is `PASS` |
| `CONTRADICTED` | policy declares authentication required, but the report demonstrates unauthenticated resource access |

Optional policy key `declared-authentication-required` accepts `true` or `false` and is absent by default. Absent or `false` preserves existing decisions and exits. When `true`, a trusted, intact report with verified probe statuses returns `CONTRADICTED AUTHENTICATION-REQUIRED` (exit 1) for a `ZERO-AUTH` finding, a form-4-signed `content_observed.session_established: true`, or successful anonymous resource discovery at the exact target endpoint. Discovery means `unauthenticated-discovery` with `PASS` and HTTP 200; existing resource probes `mcp-preflight`, `anon-initialize` and `anon-tools-list` instead record observed anonymous access as `FAIL` with HTTP 200. Public OAuth metadata, another endpoint, and excluded or unobserved probes are not such evidence. This declaration lives only in the policy file; reports, hashes and signatures are unchanged.

Policy keys the gate reads: `trusted-signers`, `required-probes`, `forbidden-findings`, `fail-on`, `min-sig-version`, `min-graded-scheme`, `require-manifest-pin`, `scope`. `min-graded-scheme` (`verdict-v3` or `verdict-v4`, unset by default) refuses a report whose graded hash does not cover probe rows; the 1.1.21-1.1.24 legacy format ranks below `verdict-v3`. The default policy sets `min-sig-version: 3`, `fail-on: high` and `require-manifest-pin: true`. Pins are added after each release (a release cannot contain its own manifest hash), so a report from the gate's own, not-yet-pinned version is checked against the gate's installed source instead (`MANIFEST MATCHES INSTALLED`). Any other mismatch is `REJECT MANIFEST-PIN`. `acceptable-verdicts` is descriptive and not enforced. If the policy sets `scope.operations`, `CLEAN` also requires every listed operation in `content_observed.operations` of a `sig_version` 4 report. Only `sig_version` 4 (scanner 1.1.38 and later, with `--sign`) signs that list; any other report gets at most `CONDITIONAL SCOPE`. An operation is listed only if it succeeded: `initialize` when the MCP session was established, each `*/list` when its result list was parsed.

**Why `sig_version` 3 is required.** `report_hash` does not cover individual probe statuses, and only a `sig_version` 3 signature does. Below version 3, a probe status can be edited without breaking the hash or the signature ([GHSA-jvh3-qvpr-qm8q](https://github.com/LHMisme420/mcp-authscan/security/advisories/GHSA-jvh3-qvpr-qm8q), fixed in 1.1.35). `python -m mcp_authscan.report_verify` labels every line `[probes: signed]` only when a `sig_version` 3 signature was checked with `--keys`, and `[probes: NOT VERIFIED ...]` otherwise. A bare `MATCH` proves the graded fields, not the probes. `python -m mcp_authscan.verify REPORT.json` checks the signature against the pinned key history by default and prints `PROBE_STATUSES=VERIFIED` only for a verified `sig_version` 3 or 4 signature; `--json` prints the full verdict (catalog, format, integrity, authenticity), the same engine the site uses. Lines for `sig_version` 4 reports also show `[operations: signed]` when checked with `--keys`.


- [Revocation-assurance gap for MCP handles](docs/REVOCATION-ASSURANCE-GAP.md) (draft)


## Optional adoption telemetry

MCP AuthScan telemetry is disabled by default.
Users may explicitly opt in to pseudonymous assessment
completion statistics. Scan targets, credentials, findings
and reports are not included in telemetry payloads.

See [VPAT-1 consent and privacy documentation](docs/VPAT.md).
