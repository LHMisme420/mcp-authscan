import base64
import hashlib
import json

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from mcp_authscan import report_verify as rv
from mcp_authscan.report_signing import sign_report
from tests.test_pcaa_signature_binding import _bound


def test_production_signer_binds_pcaa():
    report = _bound()
    key = Ed25519PrivateKey.generate()

    public = key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    report["key_id"] = hashlib.sha256(public).hexdigest()
    report[rv.SIGNED_KEYS_KEY] = rv.record_keys(report)

    content = rv.signed_content(
        report, report["findings"]
    )
    assert sign_report(report, content, key=key)

    report = json.loads(json.dumps(report))
    signature = report["signature"]

    assert signature["alg"] == "ed25519"
    assert signature["key_id"] == report["key_id"]
    assert rv.PCAA_KEY in report[rv.SIGNED_KEYS_KEY]

    raw = base64.urlsafe_b64decode(
        signature["value"] + "=" * (
            -len(signature["value"]) % 4
        )
    )
    key.public_key().verify(
        raw,
        rv.signed_content(report, report["findings"]),
    )

    print("PRODUCTION SIGNER: PASS")
    print("SERIALIZED REPORT SIGNATURE: PASS")
    print("PCAA SIGNED FIELD: PASS")
    print("PRODUCTION PRIVATE KEY USED: NO")
