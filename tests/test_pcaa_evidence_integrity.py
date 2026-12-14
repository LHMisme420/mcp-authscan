import copy
import hashlib
import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey
)
from cryptography.exceptions import InvalidSignature


def canonical(document):
    return json.dumps(
        document,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False
    ).encode("utf-8")


def digest(document):
    return hashlib.sha256(canonical(document)).hexdigest()


def seal(evidence, private_key):
    record = {
        "schema": "pcaa-evidence-fixture-v1",
        "evidence": copy.deepcopy(evidence),
        "evidence_sha256": digest(evidence)
    }

    record["signature"] = private_key.sign(
        canonical(record)
    ).hex()

    return record


def verify(record, public_key):
    unsigned = copy.deepcopy(record)

    try:
        signature = bytes.fromhex(unsigned.pop("signature"))

        if digest(unsigned["evidence"]) != unsigned["evidence_sha256"]:
            return "EVIDENCE_ALTERED"

        public_key.verify(signature, canonical(unsigned))

    except InvalidSignature:
        return "SIGNATURE_INVALID"
    except (ValueError, KeyError, TypeError):
        return "UNREADABLE"

    return "VERIFIED"


@pytest.mark.parametrize("mode,expected", [
    ("original", "VERIFIED"),
    ("altered", "EVIDENCE_ALTERED"),
    ("rehashed", "SIGNATURE_INVALID"),
    ("wrong_signer", "SIGNATURE_INVALID"),
    ("missing_signature", "UNREADABLE"),
    ("validly_resigned", "VERIFIED"),
])
def test_pcaa_evidence_integrity(mode, expected):
    key = Ed25519PrivateKey.generate()
    trusted_public_key = key.public_key()

    evidence = {
        "benchmark": "PCAA-06",
        "environment": "SYNTHETIC_FIXTURE",
        "revocation_acknowledged": True,
        "old_authority": "ACCEPTED",
        "independent_control": "ACCEPTED",
        "verdict": "RESIDUAL_AUTHORITY_OBSERVED"
    }

    record = seal(evidence, key)

    if mode in ("altered", "rehashed", "validly_resigned"):
        record["evidence"]["old_authority"] = "REFUSED"
        record["evidence"]["verdict"] = "NO_RESIDUAL_AUTHORITY_OBSERVED"

    if mode == "rehashed":
        record["evidence_sha256"] = digest(record["evidence"])

    if mode == "wrong_signer":
        record = seal(
            evidence,
            Ed25519PrivateKey.generate()
        )

    if mode == "missing_signature":
        del record["signature"]

    if mode == "validly_resigned":
        record = seal(record["evidence"], key)

    verdict = verify(record, trusted_public_key)

    print("\n[PCAA-06] REMEDIATION EVIDENCE INTEGRITY")
    print(f"Fixture: {mode}")
    print(f"Verification verdict: {verdict}")
    print(f"Expected verdict: {expected}")
    print("Production signing key used: NO")

    assert verdict == expected
