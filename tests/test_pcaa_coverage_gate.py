import json
import subprocess
import sys
from pathlib import Path

import pytest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from mcp_authscan.pcaa import BoundaryObservation, assess
from mcp_authscan.pcaa_signing import seal
from mcp_authscan.pcaa_coverage import validate_coverage


def run(*args):
    executable = Path(sys.executable).with_name(
        "mcp-authscan-pcaa"
    )
    return subprocess.run(
        [str(executable), *map(str, args)],
        capture_output=True,
        text=True,
    )


@pytest.mark.parametrize("include_coverage,expected", [
    (True, 0),
    (False, 70),
])
def test_required_signed_coverage(
    tmp_path, include_coverage, expected
):
    key = Ed25519PrivateKey.generate()

    record = assess([
        BoundaryObservation(
            "resource-a", "ACCEPTED", "REFUSED",
            "ACCEPTED", "REFUSED",
        )
    ], remediation_acknowledged=True)

    record["evidence_source"] = "CALLER_SUPPLIED"

    if include_coverage:
        record["coverage"] = validate_coverage(
            ["resource-a"], ["resource-a"]
        )

    envelope = tmp_path / "signed.json"
    envelope.write_text(json.dumps(seal(record, key)))

    public = tmp_path / "public.pem"
    public.write_bytes(key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ))

    assert run(
        envelope, "--verify", public
    ).returncode == 0

    result = run(
        envelope, "--verify", public,
        "--require-coverage",
    )

    assert result.returncode == expected

    if expected == 70:
        output = json.loads(result.stdout)
        assert output["signature_verification"] == "VERIFIED"
        assert output["coverage_verification"] == (
            "REQUIRED_COVERAGE_MISSING"
        )


@pytest.mark.parametrize("inventory,expected", [
    (None, 70),
    (["resource-a"], 0),
    (["resource-a", "resource-b"], 70),
])
def test_required_input_coverage(tmp_path, inventory, expected):
    data = {
        "schema": "pcaa-observations-v1",
        "remediation_acknowledged": True,
        "boundaries": [{
            "boundary": "resource-a",
            "baseline": "ACCEPTED",
            "post_remediation": "REFUSED",
            "independent_control": "ACCEPTED",
            "anonymous_baseline": "REFUSED",
        }],
    }

    if inventory is not None:
        data["expected_boundaries"] = inventory

    path = tmp_path / "observations.json"
    path.write_text(json.dumps(data))

    assert run(
        path, "--require-coverage"
    ).returncode == expected
