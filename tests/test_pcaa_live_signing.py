import copy
import threading
from http.server import ThreadingHTTPServer

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from mcp_authscan.pcaa_live import collect_lab
from mcp_authscan.pcaa_live_signing import (
    seal, verify, canonical,
)
from mcp_authscan.report_signing import sign_statement
from tests.test_pcaa_live import LiveAuthorityHandler
from tests.test_pcaa_session_authority import TOKEN, CONTROL


@pytest.fixture
def record():
    server = ThreadingHTTPServer(
        ("127.0.0.1", 0), LiveAuthorityHandler
    )
    server.mode = "enforced"
    server.active = {TOKEN, CONTROL}
    server.sessions = {}
    server.requests = 0

    worker = threading.Thread(
        target=server.serve_forever, daemon=True
    )
    worker.start()

    def remediate():
        server.active.discard(TOKEN)
        return True

    try:
        yield collect_lab(
            f"http://127.0.0.1:{server.server_port}/mcp",
            TOKEN, CONTROL, remediate,
        )
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=5)


def test_signed_live_roundtrip(record):
    key = Ed25519PrivateKey.generate()
    envelope = seal(record, key)
    assert verify(envelope, key.public_key()) == "VERIFIED"


def test_wrong_key(record):
    key = Ed25519PrivateKey.generate()
    other = Ed25519PrivateKey.generate()
    assert verify(
        seal(record, key), other.public_key()
    ) == "UNKNOWN_KEY"


@pytest.mark.parametrize("mutation", [
    "digest", "verdict", "phase", "outcome",
])
def test_unsigned_mutation_rejected(record, mutation):
    key = Ed25519PrivateKey.generate()
    envelope = seal(record, key)
    changed = envelope["record"]

    if mutation == "digest":
        changed["receipts"][0]["response_sha256"] = "0" * 64
    elif mutation == "verdict":
        changed["assessment"]["verdict"] = "NOT_OBSERVED"
    elif mutation == "phase":
        changed["receipts"][0]["phase"] = "target_baseline"
    else:
        changed["receipts"][3]["outcome"] = "ACCEPTED"

    assert verify(
        envelope, key.public_key()
    ) == "SIGNATURE_INVALID"


def test_resigned_false_verdict_rejected(record):
    key = Ed25519PrivateKey.generate()
    envelope = seal(record, key)
    body = {
        "schema": envelope["schema"],
        "record": copy.deepcopy(envelope["record"]),
    }
    body["record"]["assessment"]["verdict"] = "NOT_OBSERVED"

    forged = {
        **body,
        "signature": sign_statement(key, canonical(body)),
    }

    assert verify(forged, key.public_key()) == "UNREADABLE"


def test_incomplete_receipts_rejected(record):
    key = Ed25519PrivateKey.generate()
    record["receipts"].pop()
    with pytest.raises(ValueError):
        seal(record, key)


def test_false_authenticity_claim_rejected(record):
    key = Ed25519PrivateKey.generate()
    record["observation_authenticity"] = "VERIFIED"
    with pytest.raises(ValueError):
        seal(record, key)
