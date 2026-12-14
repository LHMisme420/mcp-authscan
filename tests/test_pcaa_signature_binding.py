import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from mcp_authscan import report_verify as rv
from mcp_authscan.pcaa import BoundaryObservation, assess
from tests.test_sig_v6_scan_record import _signed, _auth


def _assessment():
    return assess([
        BoundaryObservation(
            boundary="synthetic-resource",
            baseline="ACCEPTED",
            post_remediation="REFUSED",
            independent_control="ACCEPTED",
            anonymous_baseline="REFUSED",
        )
    ], remediation_acknowledged=True)


def _bound():
    report, _ = _signed()
    report.pop("signature", None)
    report[rv.PCAA_KEY] = _assessment()
    report[rv.SIGNED_KEYS_KEY] = rv.record_keys(report)
    return report


def test_pcaa_signature_roundtrip():
    report = _bound()
    key = Ed25519PrivateKey.generate()
    signature = key.sign(
        rv.signed_content(report, report["findings"])
    )
    key.public_key().verify(
        signature,
        rv.signed_content(report, report["findings"]),
    )


def test_pcaa_tampering_breaks_signature():
    report = _bound()
    key = Ed25519PrivateKey.generate()
    signature = key.sign(
        rv.signed_content(report, report["findings"])
    )
    report[rv.PCAA_KEY]["verdict"] = (
        "RESIDUAL_AUTHORITY_OBSERVED"
    )
    with pytest.raises((InvalidSignature, ValueError)):
        key.public_key().verify(
            signature,
            rv.signed_content(report, report["findings"]),
        )


def test_pcaa_removal_rejected():
    report = _bound()
    del report[rv.PCAA_KEY]
    with pytest.raises(ValueError):
        rv.signed_content(report, report["findings"])


def test_pcaa_unsigned_injection_rejected():
    report, anchor = _signed()
    report[rv.PCAA_KEY] = _assessment()
    with pytest.raises(ValueError, match="signed record"):
        rv.signed_content(report, report["findings"])
    assert _auth(report, anchor)[0] != "SIGNED BY"


@pytest.mark.parametrize("version", [1, 2, 3, 4, 5])
def test_pcaa_signature_downgrade_rejected(version):
    report = _bound()
    report["sig_version"] = version
    with pytest.raises(ValueError):
        rv.signed_content(report, report["findings"])


def test_historical_v6_unchanged():
    report, anchor = _signed()
    assert _auth(report, anchor) == ("SIGNED BY", "VERIFIED")


def test_pcaa_removal_with_key_list_edit_breaks_signature():
    report = _bound()
    key = Ed25519PrivateKey.generate()
    signature = key.sign(
        rv.signed_content(report, report["findings"])
    )
    del report[rv.PCAA_KEY]
    report[rv.SIGNED_KEYS_KEY].remove(rv.PCAA_KEY)
    with pytest.raises(InvalidSignature):
        key.public_key().verify(
            signature,
            rv.signed_content(report, report["findings"]),
        )
