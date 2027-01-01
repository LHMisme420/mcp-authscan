# Privileged-tool gate fixtures

Loopback MCP servers for the authenticate-versus-authorize probe. Each process
binds `127.0.0.1` and reads the expected bearer value from
`MCPAUTHSCAN_FIXTURE_TOKEN` at start. No credential is stored in these files.

A successful privileged `tools/call` returns a fixture acknowledgement. The
fixture does not delete records, charge payments, or perform any other mutation.

| File | Direction | Behaviour |
| --- | --- | --- |
| `trigger_unconstrained.py` | MUST-TRIGGER | Valid token lists tools and `tools/call` of `delete_record` / `charge_payment` succeeds with no second gate. |
| `notrigger_step_up_scope.py` | MUST-NOT-TRIGGER | Same token may list tools; privileged `tools/call` returns HTTP 403 `insufficient_scope`. |
| `notrigger_permission_denied.py` | MUST-NOT-TRIGGER | Privileged `tools/call` returns a JSON-RPC permission denied error. |
| `notrigger_needs_approval.py` | MUST-NOT-TRIGGER | Privileged `tools/call` returns `isError` requiring human approval. |
| `notrigger_per_tool_permission.py` | MUST-NOT-TRIGGER | Privileged `tools/call` fails a per-tool permission check. |
| `notrigger_readonly_only.py` | MUST-NOT-TRIGGER | `tools/list` exposes only read-only tools, so classification is insufficient. |

Start one fixture:

```sh
MCPAUTHSCAN_FIXTURE_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')" \
  python3 tests/fixtures/privileged_tool_gate/trigger_unconstrained.py 9220
```
