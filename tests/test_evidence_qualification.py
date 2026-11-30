import json
import hashlib
import pytest

from mcp_authscan.evidence_qualification import qualify_initialize


def valid():
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "serverInfo": {
                "name": "counterproof",
                "version": "1.0"
            }
        }
    }


def qualify(body, status=200):
    raw = body if isinstance(body, bytes) else json.dumps(body).encode()
    return qualify_initialize(status, raw)


@pytest.mark.parametrize("status,body,expected", [
    (200, valid(), "VALID_OPERATION_RESULT"),
    (200, {"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"Invalid"}}, "VALID_OPERATION_ERROR"),
    (200, {**valid(),"id":999}, "RESPONSE_ID_MISMATCH"),
    (200, {"jsonrpc":"invalid"}, "INVALID_PROTOCOL_ENVELOPE"),
    (200, {"jsonrpc":"2.0","id":1,"result":{}}, "INVALID_OPERATION_RESULT"),
    (200, b"<html>Welcome</html>", "UNREADABLE_RESPONSE"),
    (401, {}, "HTTP_REFUSAL_OBSERVED"),
    (403, {}, "HTTP_REFUSAL_OBSERVED"),
    (503, {}, "TRANSPORT_INCONCLUSIVE"),
    (200, {"status":"ok"}, "INVALID_PROTOCOL_ENVELOPE"),
    (200, {**valid(),"id":True}, "RESPONSE_ID_MISMATCH"),
    (200, {**valid(),"id":"1"}, "RESPONSE_ID_MISMATCH"),
    (200, {**valid(),"error":{"code":-32600,"message":"Invalid"}}, "INVALID_PROTOCOL_ENVELOPE"),
    (200, b'{"jsonrpc":"2.0","id":1,"id":999,"result":{}}', "UNREADABLE_RESPONSE"),
    (200, b'{"jsonrpc":"2.0","id":1,"result":NaN}', "UNREADABLE_RESPONSE"),
    (200, bytes([255,254]), "UNREADABLE_RESPONSE"),
    (200, {"jsonrpc":"2.0","result":{}}, "RESPONSE_ID_MISMATCH"),
    (302, valid(), "TRANSPORT_INCONCLUSIVE"),
    (404, valid(), "TRANSPORT_INCONCLUSIVE"),
    (204, b"", "TRANSPORT_INCONCLUSIVE"),
    (200, {"jsonrpc":"2.0","id":1,"error":{"code":True,"message":"Invalid"}}, "INVALID_PROTOCOL_ENVELOPE"),
    (200, {"jsonrpc":"2.0","id":1,"result":None}, "INVALID_OPERATION_RESULT"),
    (200, {"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"test"}}}, "INVALID_OPERATION_RESULT"),
    (200, {"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":[],"serverInfo":{"name":"test","version":"1"}}}, "INVALID_OPERATION_RESULT"),
], ids=[f"CP-{i:03d}" for i in range(1,25)])
def test_counterproof(status, body, expected):
    result = qualify(body, status)
    assert result.qualification == expected
    assert result.operation_succeeded == (
        expected == "VALID_OPERATION_RESULT"
    )


def test_unsupported_version():
    body = valid()
    body["result"]["protocolVersion"] = "2099-01-01"
    result = qualify(body)
    assert result.protocol_valid is True
    assert result.compatible is False


def test_supported_version():
    assert qualify(valid()).compatible is True


def test_error_not_success():
    result = qualify({
        "jsonrpc":"2.0",
        "id":1,
        "error":{"code":-32602,"message":"Invalid"}
    })
    assert result.protocol_valid is True
    assert result.operation_succeeded is False


def test_determinism():
    assert qualify(valid()) == qualify(valid())


def test_evidence_digest():
    raw = json.dumps(valid()).encode()
    assert qualify_initialize(200, raw).body_sha256 == hashlib.sha256(raw).hexdigest()


def test_refusal_not_success():
    result = qualify(valid(), 401)
    assert result.protocol_valid is False
    assert result.operation_succeeded is False
    assert result.compatible is None


from mcp_authscan.evidence_qualification import qualify_initialize_response


def sse_event(body):
    return b"data: " + json.dumps(body).encode() + bytes([10, 10])


def qualify_sse(raw):
    return qualify_initialize_response(
        200,
        {"Content-Type": "text/event-stream"},
        raw,
    )


def test_sse_valid_response():
    result = qualify_sse(sse_event(valid()))
    assert result.qualification == "VALID_OPERATION_RESULT"


def test_sse_notification_then_response():
    notification = {
        "jsonrpc": "2.0",
        "method": "notifications/message",
        "params": {},
    }
    raw = sse_event(notification) + sse_event(valid())
    assert qualify_sse(raw).operation_succeeded is True


def test_sse_duplicate_correlated_response():
    raw = sse_event(valid()) + sse_event(valid())
    assert qualify_sse(raw).qualification == "SSE_RESPONSE_AMBIGUOUS"


def test_sse_wrong_response_id():
    raw = sse_event({**valid(), "id": 999})
    assert qualify_sse(raw).operation_succeeded is False


def test_sse_original_body_digest():
    raw = sse_event(valid())
    assert qualify_sse(raw).body_sha256 == hashlib.sha256(raw).hexdigest()


def test_sse_incomplete_event():
    raw = sse_event(valid()).rstrip()
    assert qualify_sse(raw).operation_succeeded is False
