"""v1.1.52 wheel-produced fixtures; no network, production keys or customer data."""
import copy
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from mcp_authscan import report_verify as rv, verification as V
from mcp_authscan.report_signing import sign_statement

FIXTURES = Path(__file__).parent / "fixtures" / "verifier-1.1.52"
ROOT = Path(__file__).resolve().parents[1]


def load(name="signed"):
    return json.loads((FIXTURES / (name + ".json")).read_text())


def verify(report, keys=None):
    return V.verify(json.dumps(report), anchor=V.anchor_from_keys(keys or load("keys")))


def test_catalog_matches_published_wheel_and_declares_current_releases():
    from mcp_authscan.releases import releases_for
    assert hashlib.sha256(V.catalog_path().read_bytes()).hexdigest() == V.CATALOG_SHA256
    assert V.CATALOG_SHA256 == "3b9342375f1c02db7349f64f44598131482e53294de6fb6b623a219fb3cace26"
    assert releases_for("2026.11.28.3") == ["1.1.51", "1.1.52", "1.1.53"]


@pytest.mark.parametrize("name,integrity,auth", [
    ("unsigned", "INTACT", "NOT SIGNED"),
    ("signed", "INTACT", "SIGNED BY"),
    ("altered", "ALTERED", "SIGNATURE INVALID"),
    ("rehashed", "INTACT", "SIGNATURE INVALID"),
    ("unknown", "NOT CHECKED", "NOT CHECKED"),
])
def test_wheel_reports_and_cli_agree(name, integrity, auth):
    report = load(name)
    result = verify(report)
    assert result["integrity"]["verdict"] == integrity
    assert result["authenticity"]["verdict"] == auth
    if name == "unknown":
        assert result["failed_stage"] == "format"
        assert result["catalog"]["attestation"] == "UNKNOWN"
    process = subprocess.run([
        sys.executable, "-m", "mcp_authscan.verify", "--json",
        "--keys", str(FIXTURES / "keys.json"), str(FIXTURES / (name + ".json")),
    ], capture_output=True, text=True, cwd=ROOT)
    cli = json.loads(process.stdout)
    assert cli["integrity"]["verdict"] == integrity
    assert cli["authenticity"]["verdict"] == auth
    assert process.returncode == (0 if name == "signed" else 2 if name == "unknown" else 1)


def test_form5_bytes_and_coverage_match_reference_wheel():
    report = load()
    assert hashlib.sha256(rv.signed_content(report, report["findings"])).hexdigest() == (
        FIXTURES / "signed-bytes.sha256").read_text().strip()
    result = verify(report)
    assert result["authenticity"]["key_id"] == report["signature"]["key_id"]
    for component in ("probe_statuses", "operations", "evidence", "provenance", "deployment_acknowledgment"):
        assert result[component]["verdict"] == "VERIFIED"
    # Signature commits the complete list, including every repeated rule instance.
    report["probes"][1]["name"] += "-changed"
    report["report_hash"] = rv.compute(report, report["findings"])[0]
    assert verify(report)["authenticity"]["verdict"] == "SIGNATURE INVALID"


def test_ephemeral_key_form5_with_no_operations_does_not_claim_operation_coverage():
    from cryptography.hazmat.primitives import serialization
    import base64
    key = Ed25519PrivateKey.generate()
    report = load()
    del report["content_observed"]
    signature = sign_statement(key, rv.signed_content(report, report["findings"]))
    report.update(signature=signature, key_id=signature["key_id"])
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    keys = {"keys": [{"key_id": signature["key_id"], "alg": "ed25519",
                      "public_key": base64.urlsafe_b64encode(public).decode().rstrip("=")}]}
    result = verify(report, keys)
    assert result["authenticity"]["verdict"] == "SIGNED BY"
    assert result["operations"]["verdict"] == "NOT VERIFIED"
    assert result["deployment_acknowledgment"]["verdict"] == "VERIFIED"
    report["content_observed"] = {"authentication_assurance": {}}
    assert verify(report, keys)["authenticity"]["verdict"] == "DIVERGENCE"


def test_description_rule_ids_are_preserved_and_every_row_is_hashed():
    report = load()
    assert sum(p["probe_id"] == "DESC-0" for p in report["probes"]) == 3
    rows = rv.probe_rows(report["probes"])
    assert len(rows) == len(report["probes"])
    reversed_report = copy.deepcopy(report)
    reversed_report["probes"].reverse()
    assert rv.compute(report, report["findings"]) == rv.compute(reversed_report, report["findings"])
    report["probes"].append(copy.deepcopy(report["probes"][0]))
    assert len(rv.probe_rows(report["probes"])) == len(rows) + 1
    assert rv.compute(report, report["findings"]) != rv.compute(reversed_report, report["findings"])


def test_displayed_flagged_substring_cannot_disagree_with_graded_name():
    report = load()
    row = next(p for p in report["probes"] if p["status"] == "FLAGGED")
    row["substring"] = "fabricated display"
    assert verify(report)["failed_stage"] == "format"


@pytest.mark.parametrize("stamp", ["2026.11.28.1", "2026.11.28.2"])
def test_pre_substring_description_contract_remains_readable(stamp):
    report = load("unsigned")
    report["probe_set_version"] = stamp
    for row in report["probes"]:
        if row["status"] == "FLAGGED":
            row["name"] = row["name"].rsplit(":", 1)[0]
    report["report_hash"] = rv.compute(report, report["findings"])[0]
    report["evidence_hash"] = rv.evidence_hash(report["probes"])
    result = verify(report)
    assert result["integrity"]["verdict"] == "INTACT"


@pytest.mark.parametrize("version", [1, 2, 3, 4])
def test_old_signature_forms_cannot_smuggle_form5_record(version):
    report = load()
    report["sig_version"] = version
    with pytest.raises(ValueError, match="requires sig_version 5"):
        rv.signed_content(report, report["findings"])


@pytest.mark.parametrize("name", ["tollbooth-2026-11-25.json", "tollbooth-authority-2026-11-21.json"])
def test_historical_published_reports_keep_their_signatures(name):
    result = V.verify((ROOT / "client" / "public" / name).read_bytes())
    assert result["integrity"]["verdict"] == "INTACT"
    assert result["authenticity"]["verdict"] == "SIGNED BY"
