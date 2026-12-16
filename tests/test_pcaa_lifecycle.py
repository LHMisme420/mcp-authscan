import copy
import json
import threading
from http.server import ThreadingHTTPServer

import pytest

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from mcp_authscan.pcaa_lifecycle import collect, recompute, PHASES
from mcp_authscan.pcaa_lifecycle_signing import (
    seal, verify, canonical,
)
from mcp_authscan.report_signing import sign_statement
from tests.test_pcaa_live import LiveAuthorityHandler
from tests.test_pcaa_session_authority import TOKEN, CONTROL


@pytest.fixture
def laboratory():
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

    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=5)


def run(server, mode="enforced", acknowledged=True):
    server.mode = mode

    def remediate():
        server.active.discard(TOKEN)
        return acknowledged

    return collect(
        f"http://127.0.0.1:{server.server_port}/mcp",
        TOKEN, CONTROL, remediate,
    )


@pytest.mark.parametrize("mode,expected", [
    ("enforced", "ALL_TESTED_BOUNDARIES_REFUSED"),
    ("vulnerable", "RESIDUAL_AUTHORITY_OBSERVED"),
    ("inconclusive", "NOT_OBSERVED"),
])
def test_lifecycle(laboratory, mode, expected):
    record = run(laboratory, mode)

    assert record["assessment"]["verdict"] == expected
    assert len(record["receipts"]) == len(PHASES)
    assert laboratory.requests == len(PHASES) - 2

    assert record["assessment"] == recompute(record)

    serialized = json.dumps(record)
    assert TOKEN not in serialized
    assert CONTROL not in serialized

    key = Ed25519PrivateKey.generate()
    assert verify(
        seal(record, key), key.public_key()
    ) == "VERIFIED"


def test_no_acknowledgment(laboratory):
    record = run(laboratory, acknowledged=False)
    assert record["assessment"]["verdict"] == "NOT_OBSERVED"


def test_wrong_key(laboratory):
    record = run(laboratory)
    key = Ed25519PrivateKey.generate()
    other = Ed25519PrivateKey.generate()

    assert verify(
        seal(record, key), other.public_key()
    ) == "UNKNOWN_KEY"


@pytest.mark.parametrize("mutation", [
    "digest", "outcome", "sequence", "verdict", "missing",
])
def test_tampering(laboratory, mutation):
    key = Ed25519PrivateKey.generate()
    envelope = seal(run(laboratory), key)
    record = envelope["record"]

    if mutation == "digest":
        record["receipts"][0]["response_sha256"] = "0" * 64
    elif mutation == "outcome":
        record["receipts"][7]["outcome"] = "ACCEPTED"
    elif mutation == "sequence":
        record["receipts"][0]["sequence"] = 999
    elif mutation == "verdict":
        record["assessment"]["verdict"] = "NOT_OBSERVED"
    else:
        record["receipts"].pop()

    assert verify(
        envelope, key.public_key()
    ) == "SIGNATURE_INVALID"


def test_resigned_false_classification(laboratory):
    key = Ed25519PrivateKey.generate()
    envelope = seal(run(laboratory), key)

    body = {
        "schema": envelope["schema"],
        "record": copy.deepcopy(envelope["record"]),
    }

    body["record"]["receipts"][7]["outcome"] = "ACCEPTED"

    forged = {
        **body,
        "signature": sign_statement(key, canonical(body)),
    }

    assert verify(forged, key.public_key()) == "UNREADABLE"


def test_resigned_false_verdict(laboratory):
    key = Ed25519PrivateKey.generate()
    envelope = seal(run(laboratory), key)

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


@pytest.mark.parametrize("endpoint", [
    "https://example.com/mcp",
    "http://localhost:8080/mcp",
    "http://127.0.0.1:8080/mcp?x=1",
    "http://127.0.0.1:8080/other",
])
def test_scope_restriction(endpoint):
    with pytest.raises(ValueError):
        collect(endpoint, TOKEN, CONTROL, lambda: True)
