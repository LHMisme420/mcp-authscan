import copy
import json

import pytest

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from mcp_authscan.pcaa import BoundaryObservation, assess
from mcp_authscan.pcaa_signing import seal, verify


def assessment():
    result = assess([
        BoundaryObservation(
            "synthetic-resource",
            "ACCEPTED",
            "REFUSED",
            "ACCEPTED",
            "REFUSED",
        )
    ], remediation_acknowledged=True)

    result["evidence_source"] = "CALLER_SUPPLIED"
    return result


def test_signed_envelope_roundtrip():
    key = Ed25519PrivateKey.generate()
    envelope = seal(assessment(), key)
    envelope = json.loads(json.dumps(envelope))

    assert verify(
        envelope, key.public_key()
    ) == "VERIFIED"

    assert envelope["assessment"]["authenticity"] == (
        "NOT_ASSESSED"
    )


@pytest.mark.parametrize("mode,expected", [
    ("boundary", "SIGNATURE_INVALID"),
    ("verdict", "UNREADABLE"),
    ("observation", "UNREADABLE"),
    ("source", "UNREADABLE"),
    ("missing_signature", "UNREADABLE"),
    ("extra_field", "UNREADABLE"),
    ("schema", "UNREADABLE"),
    ("algorithm", "UNREADABLE"),
    ("wrong_key", "UNKNOWN_KEY"),
    ("signature", "SIGNATURE_INVALID"),
])
def test_envelope_counterproof(mode, expected):
    key = Ed25519PrivateKey.generate()
    envelope = seal(assessment(), key)
    edited = copy.deepcopy(envelope)
    public = key.public_key()

    if mode == "boundary":
        edited["assessment"]["boundaries"][0][
            "boundary"
        ] = "different-resource"
    elif mode == "verdict":
        edited["assessment"]["verdict"] = "NOT_OBSERVED"
    elif mode == "observation":
        edited["assessment"]["boundaries"][0][
            "post_remediation"
        ] = "ACCEPTED"
    elif mode == "source":
        edited["assessment"]["evidence_source"] = (
            "INDEPENDENTLY_VERIFIED"
        )
    elif mode == "missing_signature":
        del edited["signature"]
    elif mode == "extra_field":
        edited["unsigned_claim"] = True
    elif mode == "schema":
        edited["schema"] = "unknown-schema"
    elif mode == "algorithm":
        edited["signature"]["alg"] = "none"
    elif mode == "wrong_key":
        public = Ed25519PrivateKey.generate().public_key()
    elif mode == "signature":
        value = edited["signature"]["value"]
        edited["signature"]["value"] = (
            ("A" if value[0] != "A" else "B") + value[1:]
        )

    result = verify(edited, public)
    print(f"{mode}: {result}")
    assert result == expected


def test_missing_source_cannot_be_signed():
    record = assessment()
    del record["evidence_source"]

    with pytest.raises(ValueError):
        seal(record, Ed25519PrivateKey.generate())


def test_false_verdict_cannot_be_signed():
    record = assessment()
    record["verdict"] = "NOT_OBSERVED"

    with pytest.raises(ValueError):
        seal(record, Ed25519PrivateKey.generate())
