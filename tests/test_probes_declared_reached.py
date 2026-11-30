"""probes_declared / probes_reached: from count_probes, outside coverage(), graded in verdict-v5 only."""
import copy

import pytest

from mcp_authscan import report_verify as rv
from mcp_authscan._common import record
from mcp_authscan.counts import count_probes, coverage
from mcp_authscan.report_copy import render_summary


def _fourteen_of_fifteen_excluded():
    recs = [record(probe_id=1, name="p1", status="PASS", http_status=200, body=b"{}", probe_class="authserver")]
    recs += [record(probe_id=i, name="p%d" % i, status="EXCLUDED", probe_class="authserver",
                    prerequisites=("x",), prerequisite_met=False, limitation="not testable here")
             for i in range(2, 16)]
    return recs


def test_fourteen_of_fifteen_excluded_coverage_one_pair_one_of_fifteen():
    recs = _fourteen_of_fifteen_excluded()
    c = count_probes(recs)
    assert coverage(c) == 1.0
    assert (c["probes_reached"], c["probes_declared"]) == (1, 15)
    assert any(l.startswith("Coverage: 1 of 1 testable") and l.endswith(", 14 excluded; reached 1 of 15 declared")
               for l in render_summary(recs))


FINDINGS = []
PROBES = [{"probe_id": 1, "name": "p1", "status": "PASS", "http_status": 200, "prerequisite_met": True,
           "limitation": None, "severity": None}] + [
          {"probe_id": i, "name": "p%d" % i, "status": "EXCLUDED", "http_status": None,
           "prerequisite_met": False, "limitation": "not testable here", "severity": None} for i in range(2, 16)]


def _report(scheme, **over):
    p = {"target": "https://mcp.example.com/mcp", "status": "PASS", "total_checks": 15, "findings_count": 0,
         "probe_set_version": "2026.11.30.2", "coverage": 1.0, "severity_counts": rv.severity_counts([]),
         "hash_scheme": scheme, "schema_version": 3, "probes": copy.deepcopy(PROBES), "tool_version": "1.1.55",
         "discovery_status": "OAUTH_DISCOVERED", "probes_declared": 15, "probes_reached": 1}
    p.update(over)
    return p


def test_v5_hashes_the_pair_and_a_reviewer_recomputes_it():
    keys = rv.compute(_report("verdict-v5"), FINDINGS)[1]
    assert {"probes_declared", "probes_reached"} <= set(keys)
    with pytest.raises(ValueError):          # a stated pair that the probe rows do not support
        rv.compute(_report("verdict-v5", probes_reached=15), FINDINGS)


def test_v4_projection_ignores_the_pair():
    a = rv.compute(_report("verdict-v4"), FINDINGS)
    b = rv.compute(_report("verdict-v4", probes_declared=99, probes_reached=99), FINDINGS)
    assert a == b and "probes_reached" not in a[1]
