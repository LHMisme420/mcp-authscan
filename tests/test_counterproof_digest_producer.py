"""COUNTERPROOF: tools/list evidence producer regression tests."""

import json
from unittest.mock import patch

import pytest

from mcp_authscan import tools_digest_probe as producer

TARGET = "https://counterproof.invalid/mcp"


def valid():
    return {
        "jsonrpc": "2.0",
        "id": "digest",
        "result": {
            "tools": [
                {
                    "name": "get_status",
                    "description": "Read status",
                    "inputSchema": {
                        "type": "object",
                        "properties": {},
                    },
                }
            ]
        },
    }


def encode(value):
    return json.dumps(value).encode("utf-8")


def capture(body, status=200, content_type="application/json"):
    raw = body if isinstance(body, bytes) else encode(body)

    with patch.object(
        producer,
        "_egress_guard",
        return_value=(
            status,
            {"Content-Type": content_type},
            raw,
        ),
    ) as transport:
        result = producer._capture_tools_digest(
            TARGET,
            None,
            {},
            allow_private=False,
            allowed_hosts=["counterproof.invalid"],
        )

    transport.assert_called_once()
    return result


def test_valid_capture():
    result = capture(valid())
    assert result["digest"] is not None
    assert result["tool_count"] == 1
    assert result["http_status"] == 200


@pytest.mark.parametrize("body", [
    dict(valid(), id="unrelated"),
    dict(valid(), id=None),
    dict(valid(), id=True),
    dict(valid(), jsonrpc="1.0"),
    dict(valid(), jsonrpc=None),
    dict(valid(), error={"code": -32603, "message": "error"}),
    {"jsonrpc": "2.0", "result": valid()["result"]},
    {"jsonrpc": "2.0", "id": "digest", "result": None},
    {"jsonrpc": "2.0", "id": "digest", "result": []},
    dict(valid(), result={"tools": "invalid"}),
    dict(valid(), result={"tools": [None]}),
    dict(valid(), result={"tools": [{}]}),
    dict(valid(), result={"tools": [{"name": True}]}),
    dict(valid(), result={"tools": [{"name": ""}]}),
    dict(valid(), result={"tools": [{"name": " "}]}),
    dict(valid(), result={"tools": [
        {"name": "same"}, {"name": "same"}
    ]}),
    dict(valid(), result={
        "tools": valid()["result"]["tools"],
        "nextCursor": "next-page",
    }),
    b"<html>not MCP</html>",
    b"\xff\xfe",
    b'{"jsonrpc":"2.0","id":"digest","id":"other","result":{"tools":[]}}',
    b'{"jsonrpc":"2.0","id":"digest","result":{"tools":[],"x":NaN}}',
    b" " * 1048577,
])
def test_reject_invalid_capture(body):
    result = capture(body)
    assert result["digest"] is None
    assert result["http_status"] == 200
    assert result.get("reason")


@pytest.mark.parametrize("status", [
    201, 202, 204, 302, 400, 401, 403, 404, 429, 503,
])
def test_reject_non_200(status):
    result = capture(valid(), status=status)
    assert result["digest"] is None
    assert result["http_status"] == status


def event(body):
    return b"data: " + encode(body) + bytes([10, 10])


def test_valid_sse():
    result = capture(
        event(valid()),
        content_type="text/event-stream",
    )
    assert result["digest"] is not None
    assert result["http_status"] == 200


def test_sse_notification_then_response():
    notification = {
        "jsonrpc": "2.0",
        "method": "notifications/message",
        "params": {},
    }

    result = capture(
        event(notification) + event(valid()),
        content_type="text/event-stream",
    )

    assert result["digest"] is not None


def test_sse_duplicate_correlated_response():
    result = capture(
        event(valid()) + event(valid()),
        content_type="text/event-stream",
    )
    assert result["digest"] is None


def test_sse_wrong_response_id():
    result = capture(
        event(dict(valid(), id="wrong")),
        content_type="text/event-stream",
    )
    assert result["digest"] is None


def test_sse_incomplete_event():
    result = capture(
        b"data: " + encode(valid()),
        content_type="text/event-stream",
    )
    assert result["digest"] is None


def test_deterministic_digest():
    first = capture(valid())
    second = capture(valid())
    assert first["digest"] is not None
    assert first["digest"] == second["digest"]
