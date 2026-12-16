import copy
import pytest

from mcp_authscan import pcaa_lifecycle as lifecycle
from tests.test_pcaa_lifecycle import laboratory, run


def test_v2_required_phases():
    assert lifecycle.SCHEMA == "pcaa-lifecycle-lab-v2"
    assert len(lifecycle.PHASES) == 18
    assert {
        "anonymous_initialize_baseline",
        "anonymous_initialize_after",
        "target_fresh_initialized",
        "target_fresh_tools",
        "control_fresh_initialized",
        "control_fresh_tools",
    }.issubset(lifecycle.PHASES)


def change(record, phase, source):
    rows = {r["phase"]: r for r in record["receipts"]}
    destination = rows[phase]
    original = rows[source]
    for field in ("status", "response_sha256", "evidence", "outcome"):
        destination[field] = copy.deepcopy(original[field])


@pytest.mark.parametrize("scenario,expected", [
    ("fresh_residual", "RESIDUAL_AUTHORITY_OBSERVED"),
    ("fresh_refused", "ALL_TESTED_BOUNDARIES_REFUSED"),
    ("fresh_unobserved", "NOT_OBSERVED"),
    ("control_failed", "INVALID_CONTROLS"),
    ("anonymous_failed", "INVALID_CONTROLS"),
])
def test_fresh_assessment(laboratory, scenario, expected):
    record = run(laboratory)

    if scenario.startswith("fresh_"):
        change(record, "target_fresh_after", "target_initialize")
        change(record, "target_fresh_initialized", "target_initialized")

        if scenario == "fresh_residual":
            change(record, "target_fresh_tools", "target_baseline")
        elif scenario == "fresh_refused":
            change(record, "target_fresh_tools", "target_existing_after")
        else:
            row = next(r for r in record["receipts"]
                       if r["phase"] == "target_fresh_tools")
            row.update(status=None, response_sha256=None,
                       evidence={}, outcome="NOT_OBSERVED")

    elif scenario == "control_failed":
        change(record, "control_fresh_tools", "target_existing_after")

    elif scenario == "anonymous_failed":
        change(record, "anonymous_initialize_after", "target_initialize")

    assert lifecycle.recompute(record)["verdict"] == expected


def test_unexpected_receipt_field(laboratory):
    record = run(laboratory)
    record["receipts"][0]["unexpected"] = True
    with pytest.raises(ValueError):
        lifecycle.recompute(record)


def test_unexpected_evidence_field(laboratory):
    record = run(laboratory)
    record["receipts"][0]["evidence"]["unexpected"] = True
    with pytest.raises(ValueError):
        lifecycle.recompute(record)
