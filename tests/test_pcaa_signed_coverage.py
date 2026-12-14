import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from mcp_authscan.pcaa import BoundaryObservation, assess
from mcp_authscan.pcaa_coverage import validate_coverage
from mcp_authscan.pcaa_signing import seal, verify


def assessment():
    result = assess([
        BoundaryObservation(
            "resource-a",
            "ACCEPTED",
            "REFUSED",
            "ACCEPTED",
            "REFUSED",
        )
    ], remediation_acknowledged=True)

    result["evidence_source"] = "CALLER_SUPPLIED"
    result["coverage"] = validate_coverage(
        ["resource-a"], ["resource-a"]
    )
    return result


def test_signed_coverage_roundtrip():
    key = Ed25519PrivateKey.generate()
    envelope = seal(assessment(), key)
    assert verify(
        envelope, key.public_key()
    ) == "VERIFIED"


@pytest.mark.parametrize("mode", [
    "remove_coverage",
    "alter_inventory",
    "alter_observed",
    "alter_verdict",
    "alter_basis",
    "alter_missing",
    "alter_unexpected",
])
def test_coverage_tampering(mode):
    key = Ed25519PrivateKey.generate()
    envelope = seal(assessment(), key)
    edited = copy.deepcopy(envelope)
    record = edited["assessment"]
    coverage = record["coverage"]

    if mode == "remove_coverage":
        del record["coverage"]
    elif mode == "alter_inventory":
        coverage["expected_boundaries"].append("resource-b")
    elif mode == "alter_observed":
        coverage["observed_boundaries"] = []
    elif mode == "alter_verdict":
        coverage["verdict"] = "DECLARED_COVERAGE_INCOMPLETE"
    elif mode == "alter_basis":
        coverage["basis"] = "INDEPENDENTLY_DISCOVERED"
    elif mode == "alter_missing":
        coverage["missing_boundaries"] = ["resource-b"]
    elif mode == "alter_unexpected":
        coverage["unexpected_boundaries"] = ["resource-b"]

    assert verify(
        edited, key.public_key()
    ) != "VERIFIED"


def test_incomplete_coverage_cannot_be_signed():
    record = assessment()
    record["coverage"] = validate_coverage(
        ["resource-a", "resource-b"],
        ["resource-a"],
    )

    with pytest.raises(ValueError):
        seal(record, Ed25519PrivateKey.generate())


@pytest.mark.parametrize("inventory,expected_exit", [
    (["resource-a"], 0),
    (["resource-a", "resource-b"], 70),
    (["resource-b"], 70),
    (["resource-a", "resource-a"], 40),
    ([], 40),
])
def test_cli_inventory(tmp_path, inventory, expected_exit):
    path = tmp_path / "observations.json"
    path.write_text(json.dumps({
        "schema": "pcaa-observations-v1",
        "remediation_acknowledged": True,
        "expected_boundaries": inventory,
        "boundaries": [{
            "boundary": "resource-a",
            "baseline": "ACCEPTED",
            "post_remediation": "REFUSED",
            "independent_control": "ACCEPTED",
            "anonymous_baseline": "REFUSED",
        }],
    }))

    executable = Path(sys.executable).with_name(
        "mcp-authscan-pcaa"
    )

    result = subprocess.run(
        [str(executable), str(path)],
        capture_output=True,
        text=True,
    )

    assert result.returncode == expected_exit
    output = json.loads(result.stdout)

    if expected_exit == 70:
        assert output["verdict"] == "INCOMPLETE_COVERAGE"
    elif expected_exit == 0:
        assert output["coverage"]["verdict"] == (
            "DECLARED_COVERAGE_COMPLETE"
        )
