import copy

from tests.test_evidence_signing import (
    signed_scan,
    _site_verdict,
)

def test_counterproof_site_rejects_unsigned_injection(signed_scan):
    report, public = signed_scan

    assert _site_verdict(report, public) == (
        "INTACT", "SIGNED BY"
    )

    altered = copy.deepcopy(report)

    content = altered["content_observed"]

    qualification = content.get("evidence_qualification")

    if qualification:
        observation = qualification["observations"][0]
        original = observation.get("body_sha256")
        observation["body_sha256"] = (
            "a" * 64 if original != "a" * 64 else "b" * 64
        )
        print("Challenge: existing qualification evidence altered")
    else:
        content["evidence_qualification"] = {
            "version": "eqe-1",
            "observations": [{
                "phase": "discovery",
                "operation": "initialize",
                "credential_context": "anonymous",
                "classification": "VALID_OPERATION_RESULT",
                "body_sha256": "a" * 64,
                "initialization_observed": True,
            }],
        }
        print("Challenge: unsigned qualification evidence injected")

    integrity, authenticity = _site_verdict(altered, public)

    print("Integrity:", integrity)
    print("Authenticity:", authenticity)

    assert integrity == "INTACT"
    assert authenticity == "SIGNATURE INVALID"

    print("COUNTERPROOF | SITE TAMPERING CHALLENGE: PASS")
