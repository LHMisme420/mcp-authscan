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
from mcp_authscan.pcaa_coverage import validate_coverage
from mcp_authscan.pcaa_signing import seal


@pytest.mark.parametrize("post,control,coverage,expected", [
    ("REFUSED", "ACCEPTED", True, 0),
    ("ACCEPTED", "ACCEPTED", True, 10),
    ("NOT_OBSERVED", "ACCEPTED", True, 20),
    ("REFUSED", "REFUSED", True, 30),
    ("REFUSED", "ACCEPTED", False, 70),
])
def test_enforcement_gate(
    tmp_path, post, control, coverage, expected
):
    key = Ed25519PrivateKey.generate()

    record = assess([
        BoundaryObservation(
            "resource-a", "ACCEPTED",
            post, control, "REFUSED",
        )
    ], remediation_acknowledged=True)

    record["evidence_source"] = "CALLER_SUPPLIED"

    if coverage:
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

    executable = Path(sys.executable).with_name(
        "mcp-authscan-pcaa"
    )

    result = subprocess.run(
        [
            str(executable), str(envelope),
            "--verify", str(public),
            "--require-enforcement",
        ],
        capture_output=True,
        text=True,
    )

    assert result.returncode == expected
    output = json.loads(result.stdout)
    assert output["observation_authenticity"] == "NOT_ASSESSED"

    print(f"{post}/{control}: EXIT={result.returncode}")


def test_enforcement_requires_verification(tmp_path):
    executable = Path(sys.executable).with_name(
        "mcp-authscan-pcaa"
    )
    result = subprocess.run(
        [
            str(executable),
            str(tmp_path / "unsigned.json"),
            "--require-enforcement",
        ],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 2
