"""COUNTERPROOF website compatibility; offline fixtures, never assessments."""
import hashlib
import json
from pathlib import Path

import pytest

from mcp_authscan import report_verify as rv, verification as V
from mcp_authscan.releases import releases_for

FIXTURES = Path(__file__).parent / "fixtures" / "verifier-1.1.54"


def load(name="signed"):
    return json.loads((FIXTURES / (name + ".json")).read_text())


def verify(report):
    return V.verify(json.dumps(report), anchor=V.anchor_from_keys(load("keys")))


def test_official_catalog_and_release():
    assert V.CATALOG_SHA256 == "3b9342375f1c02db7349f64f44598131482e53294de6fb6b623a219fb3cace26"
    assert hashlib.sha256(V.catalog_path().read_bytes()).hexdigest() == V.CATALOG_SHA256
    assert releases_for("2026.11.30.1") == ["1.1.54"]
    catalog = json.loads(V.catalog_path().read_text())
    assert catalog["stamps"]["2026.11.30.1"]["components"]["evidence_qualification"] == (
        "dfe98164e11ffa6a3a86a5af741618a35b8ec1934cfea14fc2526bdedb4b13dc")


def test_official_receipt_pin_and_artifact_claims():
    raw = (FIXTURES / "verification-receipt.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == "d24e464480ac40ea320cfccc759825e02b1ee9720bd65eaedf94775feff611b9"
    receipt = json.loads(raw)
    assert receipt["qualification_version"] == "eqe-1"
    assert receipt["probe_set_version"] == receipt["severity_calibration_version"] == "2026.11.30.1"
    assert receipt["artifacts"]["mcp_authscan-1.1.54-py3-none-any.whl"] == (
        "6003586755a7baf695480f270a46b9b8a4a471c4f6962323a43782c575d70525")
    assert receipt["validation"]["live_website_validation"] == "PENDING"


@pytest.mark.parametrize("name", ["signed", "signed-form5"])
def test_exact_signed_bytes_from_official_wheel(name):
    report = load(name)
    assert hashlib.sha256(rv.signed_content(report, [])).hexdigest() == (
        FIXTURES / (name + "-bytes.sha256")).read_text().strip()


@pytest.mark.parametrize("name,auth", [
    ("signed", "SIGNED BY"),
    ("signed-form5", "SIGNED BY"),
    ("altered-qualification", "SIGNATURE INVALID"),
    ("downgraded", "DIVERGENCE"),
    ("legacy-injection", "DIVERGENCE"),
])
def test_website_engine_qualification_integrity_and_authenticity_are_independent(name, auth):
    result = verify(load(name))
    assert result["integrity"]["verdict"] == "INTACT"
    assert result["authenticity"]["verdict"] == auth
    assert result["failed_stage"] == (None if auth == "SIGNED BY" else "authenticity")
    assert result["operations"]["verdict"] == ("VERIFIED" if auth == "SIGNED BY" else "NOT VERIFIED")


@pytest.mark.parametrize("field,value", [
    ("classification", "NOT_OBSERVED"), ("credential_context", "credentialed"),
    ("http_status", 403), ("body_sha256", "c" * 64),
    ("initialization_observed", False), ("phase", "preflight"), ("operation", "tools/list"),
])
def test_every_qualification_observation_change_breaks_signature_not_hash(field, value):
    report = load()
    report["content_observed"]["evidence_qualification"]["observations"][0][field] = value
    result = verify(report)
    assert result["integrity"]["verdict"] == "INTACT"
    assert result["authenticity"]["verdict"] == "SIGNATURE INVALID"


@pytest.mark.parametrize("mutation", ["remove", "version", "consistency"])
def test_qualification_block_is_authenticated(mutation):
    report = load()
    co = report["content_observed"]
    if mutation == "remove":
        del co["evidence_qualification"]
    elif mutation == "version":
        co["evidence_qualification"]["version"] = "eqe-999"
    else:
        co["evidence_qualification"]["response_consistency"] = "NOT_OBSERVED"
    assert verify(report)["authenticity"]["verdict"] == "SIGNATURE INVALID"


@pytest.mark.parametrize("version", [1, 2, 3])
def test_legacy_signature_forms_cannot_carry_qualification(version):
    report = load()
    report["sig_version"] = version
    with pytest.raises(ValueError, match="requires signature version 4 or 5"):
        rv.signed_content(report, [])
    assert verify(report)["authenticity"]["verdict"] == "DIVERGENCE"


def test_qualification_requires_signed_operations():
    report = load()
    del report["content_observed"]["operations"]
    with pytest.raises(ValueError, match="requires signed content_observed.operations"):
        rv.signed_content(report, [])
    assert verify(report)["authenticity"]["verdict"] == "DIVERGENCE"


def test_unpublished_fixture_key_is_not_production_trust():
    result = V.verify(json.dumps(load()))
    assert result["integrity"]["verdict"] == "INTACT"
    assert result["authenticity"]["verdict"] == "UNKNOWN KEY"


def test_unknown_stamp_still_rejected():
    report = load()
    report["probe_set_version"] = "2099.01.01.1"
    assert verify(report)["failed_stage"] == "format"
