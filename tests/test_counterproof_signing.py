"""COUNTERPROOF qualification evidence signature assurance."""

import copy

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from mcp_authscan import report_verify as rv
from tests.test_operations_signing import (
    _report, _sign, _gate, ALL,
)


def qualification():
    return {
        "version": "eqe-1",
        "observations": [
            {
                "phase": "preflight",
                "operation": "initialize",
                "credential_context": "anonymous",
                "classification": "INITIALIZE_RESULT_OBSERVED",
                "body_sha256": "a" * 64,
                "initialization_observed": True,
            },
            {
                "phase": "discovery",
                "operation": "initialize",
                "credential_context": "anonymous",
                "classification": "VALID_OPERATION_RESULT",
                "http_status": 200,
                "body_sha256": "b" * 64,
                "initialization_observed": True,
            },
        ],
        "response_consistency": "INITIALIZATION_OBSERVED_TWICE",
    }


def report():
    r = _report(ALL)
    r["content_observed"]["evidence_qualification"] = qualification()
    return r


def graded_hash(r):
    return rv.compute(r, r.get("findings") or [])[0]


def test_original_qualification_signature(tmp_path):
    key = Ed25519PrivateKey.generate()
    r = _sign(report(), key, 4)
    out = _gate(tmp_path, r, key)
    assert (out["verdict"], out["check"]) == (
        "CONDITIONAL", "SEVERITY"
    ), out


@pytest.mark.parametrize("field,value", [
    ("classification", "NOT_OBSERVED"),
    ("credential_context", "credentialed"),
    ("body_sha256", "c" * 64),
    ("initialization_observed", False),
    ("phase", "discovery"),
    ("operation", "tools/list"),
])
def test_observation_tampering(tmp_path, field, value):
    key = Ed25519PrivateKey.generate()
    original = _sign(report(), key, 4)
    altered = copy.deepcopy(original)

    altered["content_observed"]["evidence_qualification"][
        "observations"
    ][0][field] = value

    assert graded_hash(original) == graded_hash(altered)

    out = _gate(tmp_path, altered, key)
    assert (out["verdict"], out["check"]) == (
        "REJECT", "SIGNATURE-INVALID"
    ), out


@pytest.mark.parametrize("mutation", [
    "remove_block",
    "remove_observation",
    "reverse_observations",
    "change_version",
    "change_consistency",
])
def test_qualification_tampering(tmp_path, mutation):
    key = Ed25519PrivateKey.generate()
    original = _sign(report(), key, 4)
    altered = copy.deepcopy(original)
    co = altered["content_observed"]
    q = co["evidence_qualification"]

    if mutation == "remove_block":
        del co["evidence_qualification"]
    elif mutation == "remove_observation":
        q["observations"].pop()
    elif mutation == "reverse_observations":
        q["observations"].reverse()
    elif mutation == "change_version":
        q["version"] = "eqe-999"
    elif mutation == "change_consistency":
        q["response_consistency"] = "NOT_OBSERVED"

    assert graded_hash(original) == graded_hash(altered)

    out = _gate(tmp_path, altered, key)
    assert (out["verdict"], out["check"]) == (
        "REJECT", "SIGNATURE-INVALID"
    ), out


@pytest.mark.parametrize("version", [1, 2, 3])
def test_qualification_cannot_use_legacy_forms(version):
    r = report()
    r["sig_version"] = version

    with pytest.raises(
        ValueError,
        match="evidence_qualification requires signature version",
    ):
        rv.signed_content(r, r.get("findings") or [])


def test_qualification_requires_operations_binding():
    r = report()
    r["sig_version"] = 4
    del r["content_observed"]["operations"]

    with pytest.raises(
        ValueError,
        match="evidence_qualification requires signed",
    ):
        rv.signed_content(r, r.get("findings") or [])


def test_unsigned_qualification_injection(tmp_path):
    key = Ed25519PrivateKey.generate()
    r = _sign(_report(None), key, 3)

    r["content_observed"] = {
        "evidence_qualification": qualification(),
    }

    out = _gate(tmp_path, r, key)
    assert (out["verdict"], out["check"]) == (
        "REJECT", "SIGNATURE-INVALID"
    ), out


def test_historical_form_four_unchanged(tmp_path):
    key = Ed25519PrivateKey.generate()
    r = _sign(_report(ALL), key, 4)

    out = _gate(tmp_path, r, key)
    assert (out["verdict"], out["check"]) == (
        "CONDITIONAL", "SEVERITY"
    ), out


def test_no_session_can_bind_qualification():
    r = _report([], session=False)
    r["content_observed"]["evidence_qualification"] = qualification()
    r["sig_version"] = 4

    assert rv.operations_binding(r) is not None
    assert rv.signed_content(r, r.get("findings") or [])
