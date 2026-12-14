import base64
import hashlib
import json
import copy

import pytest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from mcp_authscan import report_verify as rv
from mcp_authscan import verification
from mcp_authscan.report_signing import sign_report
from tests.test_pcaa_signature_binding import _bound


def signed_report():
    report = _bound()
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    key_id = hashlib.sha256(public).hexdigest()
    report["key_id"] = key_id
    report[rv.SIGNED_KEYS_KEY] = rv.record_keys(report)

    assert sign_report(
        report,
        rv.signed_content(report, report["findings"]),
        key=key,
    )

    anchor = verification.anchor_from_keys([{
        "key_id": key_id,
        "alg": "ed25519",
        "public_key": base64.urlsafe_b64encode(
            public
        ).rstrip(b"=").decode("ascii"),
    }])

    return report, anchor


def verify(report, anchor):
    return verification.verify(
        json.dumps(report), anchor=anchor
    )


def test_public_verifier_accepts_pcaa():
    report, anchor = signed_report()
    result = verify(report, anchor)
    assert result["authenticity"]["verdict"] == "SIGNED BY"
    assert result["scan_record"]["verdict"] == "VERIFIED"
    print("PUBLIC VERIFIER: SIGNED BY")
    print("SCAN RECORD: VERIFIED")


@pytest.mark.parametrize("mode", [
    "alter_verdict",
    "alter_observation",
    "remove_assessment",
    "remove_assessment_and_key",
    "downgrade",
    "alter_boundary_identity",
])
def test_public_verifier_rejects_tampering(mode):
    report, anchor = signed_report()
    edited = copy.deepcopy(report)

    if mode == "alter_verdict":
        edited[rv.PCAA_KEY]["verdict"] = "NOT_OBSERVED"
    elif mode == "alter_observation":
        edited[rv.PCAA_KEY]["boundaries"][0][
            "post_remediation"
        ] = "ACCEPTED"
    elif mode == "remove_assessment":
        del edited[rv.PCAA_KEY]
    elif mode == "remove_assessment_and_key":
        del edited[rv.PCAA_KEY]
        edited[rv.SIGNED_KEYS_KEY].remove(rv.PCAA_KEY)
    elif mode == "downgrade":
        edited["sig_version"] = 5
    elif mode == "alter_boundary_identity":
        edited[rv.PCAA_KEY]["boundaries"][0][
            "boundary"
        ] = "different-resource"

    result = verify(edited, anchor)
    verdict = result["authenticity"]["verdict"]
    print(f"{mode}: {verdict}")
    assert verdict != "SIGNED BY"


def test_public_verifier_rejects_unknown_signer():
    report, _ = signed_report()
    _, unrelated_anchor = signed_report()
    result = verify(report, unrelated_anchor)
    verdict = result["authenticity"]["verdict"]
    print(f"UNTRUSTED SIGNER: {verdict}")
    assert verdict != "SIGNED BY"
