"""Non-vacuous accounting and installed CLI renderer regressions."""
import json
import re
from types import SimpleNamespace

import pytest

from mcp_authscan.counts import count_probes
from mcp_authscan.report_copy import render_summary
from tests.test_exit_after_final_findings import _scan


def assert_partition(counts):
    assert counts["attempted"] > 0
    assert counts["attempted"] == sum(
        counts[k] for k in ("PASS", "FAIL", "NOT_OBSERVED")
    )
    assert counts["in_scope"] == sum(
        counts[k] for k in (
            "attempted", "EXCLUDED", "NOT_IMPLEMENTED"
        )
    )


@pytest.mark.parametrize("fixture", [
    "open_with_discovery",
    "closed_oauth",
])
def test_probe_partition_fixture(fixture, tmp_path):
    result = _scan(fixture, "--json", tmp_path=tmp_path)
    report = json.loads(result.stdout)
    assert report["exit_code"] == result.returncode
    assert_partition(report["counts"])


def test_renderer_text_matches_data():
    statuses = [
        "PASS", "PASS", "FAIL", "NOT_OBSERVED",
        "EXCLUDED", "NOT_IMPLEMENTED"
    ]

    records = [
        SimpleNamespace(
            name=f"fixture-{i}",
            probe_id=f"fixture-{i}",
            status=status,
            detail="synthetic qualification",
            limitation="fixture limitation",
            headers_observed={},
        )
        for i, status in enumerate(statuses)
    ]

    counts = count_probes(records)
    assert_partition(counts)
    text = "\n".join(render_summary(records))

    labels = {
        "PASS": "PASSED",
        "FAIL": "FAILED PROBES",
        "NOT_OBSERVED": "NOT OBSERVED",
        "EXCLUDED": "EXCLUDED",
        "NOT_IMPLEMENTED": "NOT IMPLEMENTED",
    }

    for status, label in labels.items():
        match = re.search(
            re.escape(label) + r" \((\d+)", text
        )
        assert match, text
        assert int(match.group(1)) == counts[status]


def test_renderer_json_matches_data(tmp_path):
    result = _scan(
        "open_with_discovery", "--json", tmp_path=tmp_path
    )
    report = json.loads(result.stdout)
    counts = report["counts"]

    assert_partition(counts)
    assert report["total_checks"] == counts["in_scope"]
    assert report["probes_declared"] == counts["in_scope"]
    assert report["probes_reached"] == (
        counts["PASS"] + counts["FAIL"]
    )
    assert report["exit_code"] == result.returncode
