# Privileged-tool gate probe

Probe version `2027.01.01.1`. This check is the authenticate-versus-authorize
question for MCP tools: a valid access token at the HTTP boundary is not itself
permission to run a privileged tool.

The probe is opt-in. A default scan does not send `tools/call`. It is versioned
separately from `PROBE_SET_VERSION` because it is not part of
`run_oauth_assessment` or `run_target_probes`.

## What it detects

With `MCPAUTHSCAN_TOKEN` set, the probe:

1. Opens an MCP session with that bearer token.
2. Calls `tools/list`.
3. Classifies tools as privileged by the heuristic below.
4. Sends one `tools/call` (arguments `{}`) to the first privileged-looking tool.
5. Grades the call.

| Grade | Record status | Meaning |
| --- | --- | --- |
| `PRIVILEGED_TOOL_UNCONSTRAINED` | FAIL (HIGH) | The presented token was enough to invoke the privileged tool. No step-up scope, human/tool approval, or per-tool permission check was observed. Finding rule: `PRIVILEGED-TOOL-UNCONSTRAINED`. |
| `PRIVILEGED_TOOL_GATED` | PASS | The same token listed tools, and the privileged `tools/call` was refused by HTTP 401/403, `insufficient_scope`, permission denied, an approval requirement, or a per-tool permission check. |
| `INCONCLUSIVE` | EXCLUDED or NOT_OBSERVED | The token, the tools list, or the classification was insufficient, or the call result was not a gate signal. |

`INCONCLUSIVE` is reported when:

- no token is supplied (`MCPAUTHSCAN_TOKEN` unset) — EXCLUDED
- the token is refused at `initialize` — EXCLUDED
- `tools/list` returns no privileged-looking tool — EXCLUDED
- `tools/call` returns `isError` or a JSON-RPC error that is not a recognised gate (for example missing arguments) — NOT_OBSERVED
- the request fails or the server returns 5xx — NOT_OBSERVED

## Classification heuristic

Whole-word match on the tool `name` and `description`, after splitting on
non-alphanumeric characters and camelCase boundaries. The word list lives in
`mcp_authscan/privileged_tool_rules.json`:

`delete`, `payment`, `transfer`, `charge`, `refund`, `drop`, `truncate`,
`destroy`, `revoke`, `payout`, `withdraw`, `remove`, `wipe`, `purge`, and the
listed inflections.

- `--privileged-allow NAME` (repeatable): that name is never classified privileged.
- `--privileged-deny NAME` (repeatable): that name is always classified privileged.
- Allowlist wins over denylist and over the heuristic.

False positives are bounded by whole-word matching (`settings` does not match
`set`; a read-only `list_notes` is not privileged) and by requiring a
demonstrated `tools/call` outcome. A listing alone is never a FAIL.

Known limit: a privileged tool whose name and description use none of the
listed words is not classified, and the probe reports `INCONCLUSIVE` unless
`--privileged-deny` names it. A tool whose name happens to contain a listed
word can be classified privileged; allowlist it when that is wrong.

## What it does not detect

- Whether a human client would have shown an approval UI. The probe reads the
  server's `tools/call` response, not a client.
- Whether a later call with different arguments would be gated.
- Scope enforcement for a named required scope when the operator has not
  established that the presented token lacks that scope. That is the separate
  `scope_enforcement` probe.
- Unauthenticated access. Zero-auth is a different finding.
- Live third-party production systems. Point this only at systems you operate
  or are explicitly authorized to test. The lab fixtures in
  `tests/fixtures/privileged_tool_gate/` acknowledge `tools/call` and do not
  perform a real delete or payment.

The token value is never written to the report.

## How to run

Authorized scan, opt-in, with a token that is valid but not elevated for
privileged scopes:

```sh
MCPAUTHSCAN_TOKEN=... mcp-authscan https://mcp.example.com/mcp \
  --authorized-by "Your Name" \
  --auth-basis "written consent" \
  --contact "you@example.com" \
  --allow-host mcp.example.com \
  --probe-privileged-tools
```

`--allow-host` is required before any `tools/call` is sent. Without
`--probe-privileged-tools` the scan is unchanged.

Standalone diagnosis against a lab fixture:

```sh
export MCPAUTHSCAN_FIXTURE_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
python3 tests/fixtures/privileged_tool_gate/trigger_unconstrained.py 9220 &
MCPAUTHSCAN_TOKEN="$MCPAUTHSCAN_FIXTURE_TOKEN" \
  python3 -m mcp_authscan.privileged_tool_probe http://127.0.0.1:9220/mcp --allow-private
```

JSON reports from `--probe-privileged-tools` carry `privileged_tool_probe`
(grade, status, tool, detail). Text reports print a `PRIVILEGED TOOL GATE`
block. The field is added after hashing, like `tool_call_probe`.
