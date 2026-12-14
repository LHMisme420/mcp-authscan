import json
import os
import subprocess
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)


def run(*args, env=None):
    executable = Path(sys.executable).with_name(
        "mcp-authscan-pcaa"
    )
    return subprocess.run(
        [str(executable), *map(str, args)],
        capture_output=True,
        text=True,
        env=env,
    )


def test_signed_cli_roundtrip(tmp_path):
    key = Ed25519PrivateKey.generate()
    private = tmp_path / "private.pem"
    public = tmp_path / "public.pem"
    observations = tmp_path / "observations.json"
    envelope = tmp_path / "signed.json"

    private.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    private.chmod(0o600)

    public.write_bytes(key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ))

    observations.write_text(json.dumps({
        "schema": "pcaa-observations-v1",
        "remediation_acknowledged": True,
        "boundaries": [{
            "boundary": "synthetic-resource",
            "baseline": "ACCEPTED",
            "post_remediation": "REFUSED",
            "independent_control": "ACCEPTED",
            "anonymous_baseline": "REFUSED",
        }],
    }))

    env = dict(os.environ)
    env["MCP_AUTHSCAN_SIGNING_KEY"] = str(private)

    signed = run(observations, "--sign", env=env)
    assert signed.returncode == 0, signed.stderr

    record = json.loads(signed.stdout)
    assert record["schema"] == "pcaa-signed-assessment-v1"
    envelope.write_text(signed.stdout)

    verified = run(envelope, "--verify", public)
    assert verified.returncode == 0
    assert json.loads(verified.stdout) == {
        "signature_verification": "VERIFIED",
        "observation_authenticity": "NOT_ASSESSED",
    }

    record["assessment"]["boundaries"][0][
        "boundary"
    ] = "altered-resource"
    envelope.write_text(json.dumps(record))

    altered = run(envelope, "--verify", public)
    assert altered.returncode == 50
    assert json.loads(altered.stdout)[
        "signature_verification"
    ] == "SIGNATURE_INVALID"

    env["MCP_AUTHSCAN_SIGNING_KEY"] = str(
        tmp_path / "missing.pem"
    )
    failed = run(observations, "--sign", env=env)
    assert failed.returncode == 60
    assert json.loads(failed.stdout) == {
        "verdict": "SIGNING_ERROR"
    }

    print("CLI SIGNING: PASS")
    print("CLI VERIFICATION: PASS")
    print("CLI TAMPER REJECTION: PASS")
    print("CLI SIGNING FAILURE: PASS")


def test_duplicate_json_rejected(tmp_path):
    path = tmp_path / "duplicate.json"
    path.write_text('{"schema":"a","schema":"b"}')
    result = run(path)
    assert result.returncode == 40


def test_nonstandard_json_rejected(tmp_path):
    path = tmp_path / "invalid.json"
    path.write_text('{"value":NaN}')
    result = run(path)
    assert result.returncode == 40


def test_oversized_input_rejected(tmp_path):
    path = tmp_path / "large.json"
    path.write_bytes(b" " * (8 * 1024 * 1024 + 1))
    result = run(path)
    assert result.returncode == 40
