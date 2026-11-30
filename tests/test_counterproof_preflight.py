"""COUNTERPROOF: preflight evidence classification."""

import json
import hashlib
import pytest

from mcp_authscan.evidence_qualification import qualify_preflight


def valid():
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "serverInfo": {
                "name": "counterproof",
                "version": "1.0",
            },
        },
    }


ERROR = {
    "jsonrpc": "2.0",
    "id": 1,
    "error": {
        "code": -32602,
        "message": "Invalid params",
    },
}

INIT = "INITIALIZE_RESULT_OBSERVED"
RPC = "RPC_ERROR_OBSERVED"
BEARER = "BEARER_CHALLENGE_OBSERVED"
NONE = "NOT_OBSERVED"


@pytest.mark.parametrize("status,headers,body,expected", [
    (200, {}, valid(), INIT),
    (200, {}, ERROR, RPC),
    (400, {}, ERROR, RPC),
    (406, {}, ERROR, RPC),
    (400, {}, {"error": "Bad request"}, NONE),
    (406, {}, {"message": "Not acceptable"}, NONE),
    (200, {}, dict(valid(), id=999), NONE),
    (200, {}, dict(valid(), id=True), NONE),
    (200, {}, dict(valid(), result={}), NONE),
    (200, {}, dict(valid(), jsonrpc="invalid"), NONE),
    (200, {}, b"<html>jsonrpc</html>", NONE),
    (401, {"WWW-Authenticate": 'Bearer realm="mcp"'}, b"", BEARER),
    (401, {"www-authenticate": "bearer"}, b"", BEARER),
    (401, {"WWW-Authenticate": "Basic realm=test"}, b"", NONE),
    (401, {}, b"", NONE),
    (401, {"WWW-Authenticate": "BearerFake"}, b"", NONE),
    (403, {}, valid(), NONE),
    (404, {}, valid(), NONE),
    (405, {}, valid(), NONE),
    (503, {}, valid(), NONE),
    (302, {}, valid(), NONE),
    (202, {}, valid(), NONE),
    (400, {}, valid(), NONE),
    (200, {}, b" " * 65537, NONE),
    (200, {}, b'{"jsonrpc":"2.0","id":1,"id":2}', NONE),
    (200, {}, dict(valid(), result={
        **valid()["result"],
        "protocolVersion": "2099-01-01",
    }), NONE),
])
def test_preflight(status, headers, body, expected):
    raw = body if isinstance(body, bytes) else json.dumps(body).encode()
    result = qualify_preflight(status, headers, raw)

    assert result.classification == expected
    assert result.assessment_eligible == (expected != NONE)
    assert result.initialization_observed == (expected == INIT)
    assert result.authentication_verified is False
    assert result.body_sha256 == hashlib.sha256(raw).hexdigest()


def test_preflight_sse():
    raw = b"data: " + json.dumps(valid()).encode() + b"\n\n"
    result = qualify_preflight(
        200, {"Content-Type": "text/event-stream"}, raw
    )
    assert result.classification == INIT
    assert result.initialization_observed is True
    assert result.authentication_verified is False


def test_preflight_duplicate_sse():
    event = b"data: " + json.dumps(valid()).encode() + b"\n\n"
    result = qualify_preflight(
        200, {"Content-Type": "text/event-stream"}, event + event
    )
    assert result.classification == NONE
    assert result.assessment_eligible is False


def test_preflight_determinism():
    raw = json.dumps(valid()).encode()
    assert qualify_preflight(200, {}, raw) == qualify_preflight(200, {}, raw)
