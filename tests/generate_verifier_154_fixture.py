"""Offline, controlled EQE-1 serializer fixtures; NEVER client assessments.

Run outside the checkout with PYTHONPATH set to the SHA256-verified 1.1.54
wheel. Uses its real qualification, canonicalization and signing functions.
No target is contacted. The throwaway private key exists only in memory.
"""
import base64
import copy
import hashlib
import json
import sys
from pathlib import Path
from datetime import datetime, timezone
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from mcp_authscan import __version__, deployment_ack, description_probe, evidence_qualification as eq
from mcp_authscan import report_verify as rv
from mcp_authscan.report_signing import sign_statement


def generate(directory):
    assert __version__ == "1.1.54"
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    raw = rv.serialize({"jsonrpc": "2.0", "id": 1, "result": {
        "protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
        "serverInfo": {"name": "CONTROLLED OFFLINE FIXTURE", "version": "0"},
    }})
    qualified = eq.qualify_initialize_response(
        200, {"Content-Type": "application/json"}, raw, request_id=1)
    assert qualified.qualification == "VALID_OPERATION_RESULT"
    assert qualified.operation_succeeded
    mismatch = eq.qualify_initialize_response(
        200, {"Content-Type": "application/json"}, raw, request_id=2)
    assert mismatch.qualification == "RESPONSE_ID_MISMATCH"
    target = "https://synthetic.example.invalid/mcp"
    rows = description_probe.grade(
        [{"name": "fixture", "description": "Return a synthetic greeting."}], target)
    report = {
        "schema_version": 3, "hash_scheme": "verdict-v4",
        "tool_version": __version__, "probe_set_version": "2026.11.30.1",
        "severity_calibration_version": "2026.11.30.1",
        "target": target, "status": "completed", "total_checks": 0,
        "coverage": 0.0, "findings_count": 0, "severity_counts": rv.severity_counts([]),
        "findings": [], "probes": rows, "run_started_at": "2026-11-30T00:00:00+00:00",
        "scope": "CONTROLLED OFFLINE SERIALIZER FIXTURE. NOT A SCAN OR ASSESSMENT.",
        "evidence_hash_scheme": rv.EVIDENCE_HASH_SCHEME,
        "evidence": {"scheme": "evidence-binding-v1", "states": [
            {"access_class": "anonymous", "state_id": "a" * 64}]},
        "provenance": {"tool_version": __version__, "tool_manifest": "b" * 64},
        "content_observed": {
            "operations": ["initialize"], "session_established": True,
            "credential_context": "anonymous",
            "evidence_qualification": {
                "version": eq.QUALIFICATION_VERSION,
                "observations": [{
                    "phase": "discovery", "operation": "initialize",
                    "credential_context": "anonymous",
                    "classification": qualified.qualification,
                    "http_status": qualified.http_status,
                    "body_sha256": qualified.body_sha256,
                    "initialization_observed": qualified.operation_succeeded,
                }],
                "response_consistency": "CONTROLLED_OFFLINE_OBSERVATION",
            },
        },
        "sig_version": 4,
    }
    report["report_hash"] = rv.compute(report, [])[0]
    report["evidence_hash"] = rv.evidence_hash(rows)
    key = Ed25519PrivateKey.generate()

    def write(name, value):
        (directory / (name + ".json")).write_text(json.dumps(value, indent=2) + "\n")

    def sign(value):
        content = rv.signed_content(value, value["findings"])
        signature = sign_statement(key, content)
        value.update(signature=signature, key_id=signature["key_id"])
        return hashlib.sha256(content).hexdigest()

    digest = sign(report)
    write("signed", report)
    (directory / "signed-bytes.sha256").write_text(digest + "\n")
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    write("keys", {"keys": [{"key_id": report["key_id"], "alg": "ed25519",
                            "public_key": base64.urlsafe_b64encode(public).decode().rstrip("=")}]})
    altered = copy.deepcopy(report)
    altered["content_observed"]["evidence_qualification"]["observations"][0]["credential_context"] = "credentialed"
    write("altered-qualification", altered)
    downgraded = copy.deepcopy(report)
    downgraded["sig_version"] = 3
    write("downgraded", downgraded)
    # A genuine form-3 signature, then qualification injected outside its envelope.
    injected = copy.deepcopy(report)
    del injected["content_observed"]
    injected["sig_version"] = 3
    sign(injected)
    injected["content_observed"] = copy.deepcopy(report["content_observed"])
    write("legacy-injection", injected)
    form5 = copy.deepcopy(report)
    form5["sig_version"] = 5
    now = datetime(2026, 11, 30, tzinfo=timezone.utc)
    challenge = deployment_ack.create_challenge(target, now=now)
    def no_network(url, **kwargs):
        observation = deployment_ack._empty_observation(url, "2026-11-30T00:00:00Z", False, 10)
        observation["error"] = "Controlled offline fixture: network disabled"
        return observation
    with patch.object(deployment_ack, "fetch_publication", side_effect=no_network):
        form5["deployment_acknowledgment"] = deployment_ack.observe(
            challenge, requested_target=target, allow_private=False, now=now)
    digest5 = sign(form5)
    write("signed-form5", form5)
    (directory / "signed-form5-bytes.sha256").write_text(digest5 + "\n")
    print("Controlled EQE-1 fixtures generated by official 1.1.54 wheel; no network; ephemeral key discarded.")


if __name__ == "__main__":
    generate(sys.argv[1])
