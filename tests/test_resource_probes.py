"""Test resource probes with four-branch verdict logic.

Tests verify:
- 5xx → NOT_OBSERVED
- Correct behavior → PASS
- Vulnerability → FAIL
- Non-assessable → NOT_OBSERVED
- No MODERATE or MEDIUM severity strings
"""

import pytest
from unittest.mock import patch
from mcp_authscan.resource_probes import (
    probe_mcp_preflight,
    probe_anon_initialize,
    probe_anon_tools_list,
    probe_endpoint_cors,
    probe_auth_challenge,
)


class TestMcpPreflight:
    """Test probe_mcp_preflight four-branch logic."""

    def test_5xx_returns_not_observed(self):
        """5xx error should return NOT_OBSERVED."""
        with patch("mcp_authscan.resource_probes._egress_guard_fetch") as mock_fetch:
            mock_fetch.return_value = (500, {}, b"")
            result = probe_mcp_preflight("http://example.com")
            assert result.status == "NOT_OBSERVED"
            assert result.http_status == 500

    def test_401_with_www_authenticate_returns_pass(self):
        """401 with WWW-Authenticate header is correct behavior, return PASS."""
        with patch("mcp_authscan.resource_probes._egress_guard_fetch") as mock_fetch:
            mock_fetch.return_value = (
                401,
                {"WWW-Authenticate": "Bearer realm=\"example\""},
                b"Unauthorized"
            )
            result = probe_mcp_preflight("http://example.com")
            assert result.status == "PASS"
            assert result.http_status == 401

    def test_401_without_www_authenticate_returns_not_observed(self):
        """401 without any challenge header: not a Bearer MCP endpoint, NOT_OBSERVED."""
        with patch("mcp_authscan.resource_probes._egress_guard_fetch") as mock_fetch:
            mock_fetch.return_value = (401, {}, b"Unauthorized")
            result = probe_mcp_preflight("http://example.com")
            assert result.status == "NOT_OBSERVED"

    def test_401_non_bearer_scheme_returns_not_observed(self):
        """401 with a non-Bearer scheme does not demonstrate an MCP OAuth endpoint."""
        with patch("mcp_authscan.resource_probes._egress_guard_fetch") as mock_fetch:
            mock_fetch.return_value = (401, {"WWW-Authenticate": "Basic realm=\"x\""}, b"")
            result = probe_mcp_preflight("http://example.com")
            assert result.status == "NOT_OBSERVED"
            assert "Basic" in result.detail

    def test_200_non_json_returns_not_observed(self):
        """200 but body is not JSON-RPC, return NOT_OBSERVED."""
        with patch("mcp_authscan.resource_probes._egress_guard_fetch") as mock_fetch:
            mock_fetch.return_value = (200, {}, b"<html>Not JSON-RPC</html>")
            result = probe_mcp_preflight("http://example.com")
            assert result.status == "NOT_OBSERVED"


class TestAnonInitialize:
    """Test probe_anon_initialize four-branch logic."""

    def test_5xx_returns_not_observed(self):
        """5xx error should return NOT_OBSERVED."""
        with patch("mcp_authscan.resource_probes._egress_guard_fetch") as mock_fetch:
            mock_fetch.return_value = (503, {}, b"Service Unavailable")
            result = probe_anon_initialize("http://example.com")
            assert result.status == "NOT_OBSERVED"

    def test_401_correct_behavior_returns_pass(self):
        """401 response without exposed serverInfo is correct, return PASS."""
        with patch("mcp_authscan.resource_probes._egress_guard_fetch") as mock_fetch:
            mock_fetch.return_value = (
                401,
                {},
                b'{"jsonrpc":"2.0","error":{"code":-32600,"message":"Authentication required"}}'
            )
            result = probe_anon_initialize("http://example.com")
            assert result.status == "PASS"

    def test_incomplete_metadata_does_not_establish_initialization(self):
        """Incomplete metadata does not establish initialization success."""
        with patch("mcp_authscan.resource_probes._egress_guard_fetch") as mock_fetch:
            mock_fetch.return_value = (
                200,
                {},
                b'{"jsonrpc":"2.0","result":{"capabilities":{"roots":{"listChanged":true}},"serverInfo":{"name":"example"}}}'
            )
            result = probe_anon_initialize("http://example.com")
            assert result.status == "NOT_OBSERVED"

    def test_non_json_response_returns_not_observed(self):
        """Non-JSON response, cannot assess, return NOT_OBSERVED."""
        with patch("mcp_authscan.resource_probes._egress_guard_fetch") as mock_fetch:
            mock_fetch.return_value = (200, {}, b"Plain text response")
            result = probe_anon_initialize("http://example.com")
            assert result.status == "NOT_OBSERVED"


class TestAnonToolsList:
    """Test probe_anon_tools_list four-branch logic."""

    def test_5xx_returns_not_observed(self):
        """5xx error should return NOT_OBSERVED."""
        with patch("mcp_authscan.resource_probes._egress_guard_fetch") as mock_fetch:
            mock_fetch.return_value = (502, {}, b"Bad Gateway")
            result = probe_anon_tools_list("http://example.com")
            assert result.status == "NOT_OBSERVED"

    def test_401_correct_behavior_returns_pass(self):
        """401 response is correct behavior, return PASS."""
        with patch("mcp_authscan.resource_probes._egress_guard_fetch") as mock_fetch:
            mock_fetch.return_value = (
                401,
                {},
                b'{"jsonrpc":"2.0","error":{"code":-32600,"message":"Unauthorized"}}'
            )
            result = probe_anon_tools_list("http://example.com")
            assert result.status == "PASS"

    def test_vulnerability_returns_tools_returns_fail(self):
        """Response with non-empty tools array is vulnerability, return FAIL."""
        with patch("mcp_authscan.resource_probes._egress_guard_fetch") as mock_fetch:
            mock_fetch.return_value = (
                200,
                {},
                b'{"jsonrpc":"2.0","result":{"tools":[{"name":"tool1"}]}}'
            )
            result = probe_anon_tools_list("http://example.com")
            assert result.status == "FAIL"

    def test_200_with_empty_tools_returns_not_observed(self):
        """200 with empty tools array is unusual, not standard MCP response, return NOT_OBSERVED."""
        with patch("mcp_authscan.resource_probes._egress_guard_fetch") as mock_fetch:
            mock_fetch.return_value = (
                200,
                {},
                b'{"jsonrpc":"2.0","result":{"tools":[]}}'
            )
            result = probe_anon_tools_list("http://example.com")
            assert result.status == "NOT_OBSERVED"

    def test_200_with_error_response_returns_not_observed(self):
        """200 with error response is correct behavior, return PASS."""
        with patch("mcp_authscan.resource_probes._egress_guard_fetch") as mock_fetch:
            mock_fetch.return_value = (
                200,
                {},
                b'{"jsonrpc":"2.0","error":{"code":-32600,"message":"Unauthorized"}}'
            )
            result = probe_anon_tools_list("http://example.com")
            assert result.status == "NOT_OBSERVED"


class TestEndpointCors:
    """Test probe_endpoint_cors four-branch logic."""

    def test_5xx_returns_not_observed(self):
        """5xx error should return NOT_OBSERVED."""
        with patch("mcp_authscan.resource_probes._egress_guard_fetch") as mock_fetch:
            mock_fetch.return_value = (500, {}, b"Server Error")
            result = probe_endpoint_cors("http://example.com")
            assert result.status == "NOT_OBSERVED"

    def test_absent_acao_returns_not_observed(self):
        """Absent Access-Control-Allow-Origin header, return NOT_OBSERVED."""
        with patch("mcp_authscan.resource_probes._egress_guard_fetch") as mock_fetch:
            mock_fetch.return_value = (200, {}, b'{"jsonrpc":"2.0","result":{}}')
            result = probe_endpoint_cors("http://example.com")
            assert result.status == "NOT_OBSERVED"
            assert "not configured for CORS" in result.detail

    def test_wildcard_acao_returns_fail(self):
        """Wildcard Access-Control-Allow-Origin is vulnerability, return FAIL."""
        with patch("mcp_authscan.resource_probes._egress_guard_fetch") as mock_fetch:
            mock_fetch.return_value = (
                200,
                {"Access-Control-Allow-Origin": "*"},
                b'{"jsonrpc":"2.0","result":{}}'
            )
            result = probe_endpoint_cors("http://example.com")
            assert result.status == "FAIL"
            assert "Allow-Origin=*" in result.detail

    def test_echo_origin_returns_fail(self):
        """Echo back request Origin is vulnerability, return FAIL."""
        with patch("mcp_authscan.resource_probes._egress_guard_fetch") as mock_fetch:
            mock_fetch.return_value = (
                200,
                {"Access-Control-Allow-Origin": "https://boardy.invalid"},
                b'{"jsonrpc":"2.0","result":{}}'
            )
            result = probe_endpoint_cors("http://example.com")
            assert result.status == "FAIL"
            assert "CORS misconfigured" in result.detail
            assert result.severity == "HIGH"  # No credentials, so HIGH

    def test_specific_origin_returns_pass(self):
        """Specific restricted origin is correct behavior, return PASS."""
        with patch("mcp_authscan.resource_probes._egress_guard_fetch") as mock_fetch:
            mock_fetch.return_value = (
                200,
                {"Access-Control-Allow-Origin": "https://trusted-origin.com"},
                b'{"jsonrpc":"2.0","result":{}}'
            )
            result = probe_endpoint_cors("http://example.com")
            assert result.status == "PASS"
            assert "properly restricted" in result.detail


class TestAuthChallenge:
    """Test probe_auth_challenge four-branch logic."""

    def test_5xx_returns_not_observed(self):
        """5xx error should return NOT_OBSERVED."""
        with patch("mcp_authscan.resource_probes._egress_guard_fetch") as mock_fetch:
            mock_fetch.return_value = (500, {}, b"Server Error")
            result = probe_auth_challenge("http://example.com")
            assert result.status == "NOT_OBSERVED"

    def test_401_bearer_returns_pass(self):
        """A Bearer challenge demonstrates protection (metadata not required): PASS."""
        with patch("mcp_authscan.resource_probes._egress_guard_fetch") as mock_fetch:
            mock_fetch.return_value = (
                401,
                {"WWW-Authenticate": "Bearer realm=\"example\""},
                b"Unauthorized"
            )
            result = probe_auth_challenge("http://example.com")
            assert result.status == "PASS"
            assert "WWW-Authenticate" in result.headers_observed

    def test_401_basic_scheme_returns_not_observed(self):
        """Non-Bearer scheme is never protected; the seen scheme is named in the reason."""
        with patch("mcp_authscan.resource_probes._egress_guard_fetch") as mock_fetch:
            mock_fetch.return_value = (401, {"WWW-Authenticate": "Basic realm=\"x\""}, b"")
            result = probe_auth_challenge("http://example.com")
            assert result.status == "NOT_OBSERVED"
            assert "Basic" in result.detail

    def test_401_without_www_authenticate_returns_not_observed(self):
        """401 without any challenge header is not demonstrated: NOT_OBSERVED."""
        with patch("mcp_authscan.resource_probes._egress_guard_fetch") as mock_fetch:
            mock_fetch.return_value = (401, {}, b"Unauthorized")
            result = probe_auth_challenge("http://example.com")
            assert result.status == "NOT_OBSERVED"
            assert "absent" in result.headers_observed.get("WWW-Authenticate", "").lower()

    def test_non_401_returns_not_observed(self):
        """Non-401 response, cannot assess auth challenge, return NOT_OBSERVED."""
        with patch("mcp_authscan.resource_probes._egress_guard_fetch") as mock_fetch:
            mock_fetch.return_value = (200, {}, b'{"jsonrpc":"2.0","result":{}}')
            result = probe_auth_challenge("http://example.com")
            assert result.status == "NOT_OBSERVED"
            assert "Expected 401 challenge" in result.detail


class TestNoSeverityStrings:
    """Verify MODERATE and MEDIUM severity strings are removed."""

    def test_no_moderate_severity_in_any_probe(self):
        """No resource probe should return MODERATE severity."""
        with patch("mcp_authscan.resource_probes._egress_guard_fetch") as mock_fetch:
            mock_fetch.return_value = (200, {}, b"test")

            probes = [
                probe_mcp_preflight,
                probe_anon_initialize,
                probe_anon_tools_list,
                probe_endpoint_cors,
                probe_auth_challenge,
            ]

            for probe in probes:
                result = probe("http://example.com")
                assert result.severity != "MODERATE", f"{probe.__name__} returned MODERATE"

    def test_no_medium_severity_in_any_probe(self):
        """No resource probe should return MEDIUM severity."""
        with patch("mcp_authscan.resource_probes._egress_guard_fetch") as mock_fetch:
            mock_fetch.return_value = (200, {}, b"test")

            probes = [
                probe_mcp_preflight,
                probe_anon_initialize,
                probe_anon_tools_list,
                probe_endpoint_cors,
                probe_auth_challenge,
            ]

            for probe in probes:
                result = probe("http://example.com")
                assert result.severity != "MEDIUM", f"{probe.__name__} returned MEDIUM"


# COUNTERPROOF: production initialization qualification contract.

import json
import hashlib


def _cp_valid():
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "serverInfo": {
                "name": "counterproof",
                "version": "1.0",
            },
        },
    }


@pytest.mark.parametrize("probe", [
    probe_mcp_preflight,
    probe_anon_initialize,
])
@pytest.mark.parametrize("case,status,headers,body,expected", [
    ("valid", 200, {}, _cp_valid(), "FAIL"),

    ("operation-error", 200, {}, {
        "jsonrpc": "2.0",
        "id": 1,
        "error": {
            "code": -32602,
            "message": "Invalid params",
        },
    }, "NOT_OBSERVED"),

    ("wrong-id", 200, {}, {
        **_cp_valid(), "id": 999,
    }, "NOT_OBSERVED"),

    ("invalid-envelope", 200, {}, {
        "jsonrpc": "invalid",
    }, "NOT_OBSERVED"),

    ("empty-result", 200, {}, {
        "jsonrpc": "2.0", "id": 1, "result": {},
    }, "NOT_OBSERVED"),

    ("boolean-id", 200, {}, {
        **_cp_valid(), "id": True,
    }, "NOT_OBSERVED"),

    ("duplicate-id", 200, {},
     b'{"jsonrpc":"2.0","id":1,"id":999,"result":{}}',
     "NOT_OBSERVED"),

    ("unsupported-version", 200, {}, {
        **_cp_valid(),
        "result": {
            **_cp_valid()["result"],
            "protocolVersion": "2099-01-01",
        },
    }, "NOT_OBSERVED"),

    ("valid-sse", 200,
     {"content-type": "text/event-stream"},
     b"data: " + json.dumps(_cp_valid()).encode() + bytes([10,10]),
     "FAIL"),

    ("duplicate-sse", 200,
     {"Content-Type": "text/event-stream"},
     (b"data: " + json.dumps(_cp_valid()).encode() + bytes([10,10])) * 2,
     "NOT_OBSERVED"),

    ("bearer-refusal", 401,
     {"www-authenticate": 'Bearer realm="counterproof"'},
     b"Unauthorized", "PASS"),

    ("server-error", 503, {}, _cp_valid(), "NOT_OBSERVED"),

    ("redirect", 302, {}, _cp_valid(), "NOT_OBSERVED"),

    ("not-found", 404, {}, _cp_valid(), "NOT_OBSERVED"),

    ("html", 200, {}, b"<html>OK</html>", "NOT_OBSERVED"),
])
def test_counterproof_production(
    probe, case, status, headers, body, expected
):
    raw = body if isinstance(body, bytes) else json.dumps(body).encode()

    with patch(
        "mcp_authscan.resource_probes._egress_guard_fetch"
    ) as mock_fetch:
        mock_fetch.return_value = (status, headers, raw)

        result = probe("https://counterproof.invalid/mcp")

        assert result.status == expected, (
            case, result.status, result.detail
        )

        assert result.http_status == status
        assert result.body_sha256 == hashlib.sha256(raw).hexdigest()

        mock_fetch.assert_called_once()

        args = mock_fetch.call_args.args
        kwargs = mock_fetch.call_args.kwargs

        request = args[1]

        assert request["jsonrpc"] == "2.0"
        assert request["method"] == "initialize"
        assert request["id"] == 1

        params = request["params"]

        assert params["protocolVersion"]
        assert isinstance(params["capabilities"], dict)
        assert params["clientInfo"]["name"]
        assert params["clientInfo"]["version"]

        assert kwargs["headers"]["Accept"] == (
            "application/json, text/event-stream"
        )

        assert not any(
            key.lower() == "authorization"
            for key in kwargs["headers"]
        )

        if expected == "FAIL":
            assert result.severity == "HIGH"
            assert "session establishment" in result.detail

        if expected == "PASS":
            assert "refused" in result.detail or "refusal" in result.detail
