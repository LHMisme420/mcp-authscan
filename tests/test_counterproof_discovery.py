"""COUNTERPROOF: active discovery evidence qualification regressions."""

import io
import json
from unittest.mock import MagicMock, patch

import pytest

from mcp_authscan import monolith as m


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


@pytest.mark.parametrize("body,expected", [
    pytest.param(valid(), True, id="CP001-valid"),
    pytest.param({
        "jsonrpc": "2.0", "id": 1,
        "error": {"code": -32602, "message": "Invalid params"},
    }, False, id="CP002-operation-error"),
    pytest.param(dict(valid(), id=999), False, id="CP003-wrong-id"),
    pytest.param(dict(valid(), jsonrpc="invalid"), False, id="CP004-envelope"),
    pytest.param(dict(valid(), result={}), False, id="CP005-empty-result"),
    pytest.param(b"<html>jsonrpc</html>", False, id="CP006-html"),
    pytest.param(dict(valid(), id=True), False, id="CP007-boolean-id"),
    pytest.param({
        k: v for k, v in valid().items() if k != "id"
    }, False, id="CP008-missing-id"),
    pytest.param(
        b'{"jsonrpc":"2.0","id":1,"id":2,"result":{}}',
        False, id="CP009-duplicate-key"),
    pytest.param(b" " * 65537, False, id="CP010-oversized"),
    pytest.param({"status": "ok"}, False, id="CP011-unrelated"),
    pytest.param(
        b'{"jsonrpc":"2.0","x":"\xff"}',
        False, id="CP012-invalid-utf8"),
])
def test_active_discovery_qualification(body, expected):
    raw = body if isinstance(body, bytes) else json.dumps(body).encode()

    response = MagicMock()
    response.status = 200
    response.headers = {"Content-Type": "application/json"}
    response.read.side_effect = io.BytesIO(raw).read
    response.__enter__.return_value = response

    with patch.object(m, "pinned_open", return_value=response) as transport, \
         patch.object(m, "_derived_resource_metadata", return_value=(None, None)), \
         patch.object(m, "_direct_rfc8414_discovery", return_value=(None, None)):

        _, info = m.discover_oauth_endpoints(
            "https://counterproof.invalid/mcp"
        )

    observed = (info or {}).get("status") == "ZERO_AUTH_DETECTED"

    assert observed is expected
    transport.assert_called_once()

    request = transport.call_args.args[0]
    payload = json.loads(request.data)

    assert request.get_method() == "POST"
    assert payload["jsonrpc"] == "2.0"
    assert payload["method"] == "initialize"
    assert payload["id"] == 1
    assert not request.has_header("Authorization")
