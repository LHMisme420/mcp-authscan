# Revocation-Assurance Gap for MCP Handles

## Claim
A credential revocation that returns HTTP 200 does not guarantee that derived handles (UUIDs bound to job/task tables) lose authority.

## Method
Differential sequence on authorized fixtures and multi-hop proxies:
1. Valid credential → handle issued
2. Revoke → 200
3. Same credential → 401
4. Handle alone → 200
5. Second tool with handle only → 200

## Evidence
- Raw request/response bodies
- SHA-256 manifests
- Ed25519 signatures (verify with `python -m mcp_authscan.verify`)

## Scope
Applies to servers that return durable application-level handles. Public documentation-style servers that do not emit handles are unaffected.

## Relation to MCP Tasks
Maps to the `io.modelcontextprotocol/tasks` extension and long-running work where task IDs act as capabilities.


## Verification Summary

See [latest-evidence-summary.txt](latest-evidence-summary.txt) for the output of `python -m mcp_authscan.verify` against the current evidence files.

## Evidence Location
Signed raw files, SHA-256 manifests, and Ed25519 signatures for the differential sequence are available at the verification endpoint referenced in the original posts and Episode 02 briefing.
