"""verdict-v5: tool_version and discovery_status join the graded preimage; verdict-v4 is unchanged."""
import copy

from mcp_authscan import report_verify as rv

FINDINGS = [{"server_name": "t", "rule": "OAuth-1", "vector_type": "oauth", "severity": "MEDIUM",
             "severity_basis": "b", "endpoint": "https://mcp.example.com", "description": "d",
             "remediation": "r"}]
PROBES = [
    {"probe_id": 1, "name": "issuer-identity", "status": "FAIL", "http_status": 200,
     "prerequisite_met": True, "limitation": None, "severity": "MEDIUM"},
    {"probe_id": 3, "name": "token-cache-control", "status": "PASS", "http_status": 200,
     "prerequisite_met": True, "limitation": None, "severity": None},
]
# report_hash of REPORT under verdict-v4, computed by the 1.1.55 report_verify.py before v5 existed.
V4_PINNED = "9a81385baab40e18c2a29187b0fe49185e7186790ea36e4e763019e7277fd10f"


def report(scheme, **over):
    p = {"target": "https://mcp.example.com/mcp", "status": "FAIL", "total_checks": 2,
         "findings_count": 1, "probe_set_version": "2026.11.30.2", "coverage": "COMPLETE",
         "severity_counts": rv.severity_counts(FINDINGS), "hash_scheme": scheme, "schema_version": 3,
         "probes": copy.deepcopy(PROBES), "tool_version": "1.1.55", "discovery_status": "OAUTH_DISCOVERED",
         "probes_declared": 2, "probes_reached": 2}
    p.update(over)
    return p


def test_v5_runs_differing_only_in_tool_version_hash_differently():
    a, _ = rv.compute(report("verdict-v5"), FINDINGS)
    b, _ = rv.compute(report("verdict-v5", tool_version="1.1.56"), FINDINGS)
    assert a != b


def test_v4_report_still_verifies_unchanged():
    payload = report("verdict-v4")
    digest, keys = rv.compute(payload, FINDINGS)
    assert digest == V4_PINNED
    assert "tool_version" not in keys and "discovery_status" not in keys
    # v4 ignores both keys, so changing them cannot change a v4 hash
    assert rv.compute(report("verdict-v4", tool_version="9.9.9", discovery_status="X"), FINDINGS)[0] == V4_PINNED
