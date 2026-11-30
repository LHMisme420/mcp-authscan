"""COUNTERPROOF: cross-response evidence reconciliation."""

import io
import json
from unittest.mock import MagicMock, patch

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


@pytest.mark.parametrize(
    "status,headers,body,classification,consistency", [
        (
            200, {}, VALID,
            "INITIALIZE_RESULT_OBSERVED",
            "INITIALIZATION_OBSERVED_TWICE",
        ),
        (
            401, {"WWW-Authenticate": "Bearer realm=mcp"}, b"",
            "BEARER_CHALLENGE_OBSERVED",
            "REFUSAL_AND_INITIALIZATION_OBSERVED",
        ),
        (
            200, {}, ERROR,
            "RPC_ERROR_OBSERVED",
            "LATER_INITIALIZATION_OBSERVED",
        ),
        (
            200, {}, b"<html>jsonrpc</html>",
            "NOT_OBSERVED",
            "LATER_INITIALIZATION_OBSERVED",
        ),
        (
            200, {}, dict(VALID, id=999),
            "NOT_OBSERVED",
            "LATER_INITIALIZATION_OBSERVED",
        ),
    ]
)
def test_later_qualified_evidence(
    status, headers, body, classification, consistency
):
    target = "https://counterproof.invalid/mcp"
    raw = body if isinstance(body, bytes) else json.dumps(body).encode()

    response = MagicMock()
    response.status = status
    response.headers = headers
    response.read.side_effect = io.BytesIO(raw).read
    response.__enter__.return_value = response

    discovery_response = MagicMock()
    discovery_response.status = 200
    discovery_response.headers = {
        "Content-Type": "application/json"
    }
    discovery_response.read.side_effect = io.BytesIO(
        json.dumps(VALID).encode()
    ).read
    discovery_response.__enter__.return_value = discovery_response

    with patch.object(
        m, "pinned_open",
        side_effect=[response, discovery_response]
    ) as transport, patch.object(
        m, "_derived_resource_metadata",
        return_value=(None, None)
    ), patch.object(
        m, "_direct_rfc8414_discovery",
        return_value=(None, None)
    ), patch(
        "mcp_authscan.target_probes.run_target_probes",
        return_value=([], [])
    ) as probes:

        findings, reachable, counts, info, records = (
            m.scan_live_server(target)
        )

    assert reachable is True
    assert transport.call_count == 2
    probes.assert_called_once()

    assert info["status"] == "ZERO_AUTH_DETECTED"
    assert info["preflight_classification"] == classification
    assert info["discovery_initialization_observed"] is True
    assert info["response_consistency"] == consistency

    probe_records, probe_results = records

    assert len(probe_records) == 12
    assert all(r.status == "EXCLUDED" for r in probe_records)
    assert counts["attempted"] == 0
    assert counts["attempted"] + counts["excluded"] == len(probe_records)
    assert counts["excluded"] == 12
    assert counts["passed"] == 0
    assert counts["failed"] == 0

    assert findings == []
    assert probe_results == []
