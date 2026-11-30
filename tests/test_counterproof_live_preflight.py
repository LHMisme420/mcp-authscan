"""COUNTERPROOF: active scanner preflight regression tests."""

import io
import json
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError

import pytest

from mcp_authscan import monolith as m


VALID = {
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
    (200, {}, VALID, INIT),
    (200, {}, ERROR, RPC),
    (400, {}, ERROR, RPC),
    (406, {}, ERROR, RPC),
    (400, {}, {"error": "Bad request"}, NONE),
    (406, {}, {"message": "Not acceptable"}, NONE),
    (200, {}, dict(VALID, id=999), NONE),
    (200, {}, dict(VALID, id=True), NONE),
    (200, {}, dict(VALID, result={}), NONE),
    (200, {}, dict(VALID, jsonrpc="invalid"), NONE),
    (200, {}, b"<html>jsonrpc</html>", NONE),
    (401, {"WWW-Authenticate": "Bearer realm=mcp"}, b"", BEARER),
    (401, {"WWW-Authenticate": "Basic realm=mcp"}, b"", NONE),
    (401, {}, b"", NONE),
    (401, {"WWW-Authenticate": "BearerFake"}, b"", NONE),
    (403, {}, VALID, NONE),
    (404, {}, VALID, NONE),
    (405, {}, VALID, NONE),
    (503, {}, VALID, NONE),
    (202, {}, VALID, NONE),
    (200, {}, b" " * 65537, NONE),
])
def test_active_preflight(status, headers, body, expected):
    target = "https://counterproof.invalid/mcp"
    raw = body if isinstance(body, bytes) else json.dumps(body).encode()

    response = MagicMock()
    response.status = status
    response.headers = headers
    response.read.side_effect = io.BytesIO(raw).read
    response.__enter__.return_value = response

    transport = (
        {"side_effect": HTTPError(
            target, status, "Fixture response",
            headers, io.BytesIO(raw)
        )}
        if status >= 400
        else {"return_value": response}
    )

    with patch.object(m, "pinned_open", **transport) as opener, \
         patch.object(m, "discover_oauth_endpoints",
                      return_value=(None, None)) as discovery, \
         patch("mcp_authscan.target_probes.run_target_probes",
               return_value=([], [])) as probes:

        findings, reachable, counts, info, records = (
            m.scan_live_server(target)
        )

    eligible = expected != NONE

    assert reachable is eligible
    assert probes.called is eligible
    assert findings == []
    opener.assert_called_once()
    discovery.assert_called_once()

    if eligible:
        assert info["status"] == "DISCOVERY_INCOMPLETE"
        assert info["preflight_status"] == expected
    else:
        assert info["status"] == "PREFLIGHT_FAILED"
        assert info["preflight_classification"] == NONE
        assert info["preflight_verified"] is False
        assert info["assessment_eligible"] is False

    request = opener.call_args.args[0]
    payload = json.loads(request.data)

    assert request.get_method() == "POST"
    assert payload["method"] == "initialize"
    assert payload["id"] == 1
    assert not request.has_header("Authorization")
