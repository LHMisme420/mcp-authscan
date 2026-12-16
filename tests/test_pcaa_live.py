import json
import threading
from http.server import ThreadingHTTPServer

import pytest

from mcp_authscan.pcaa_live import collect_lab
from tests.test_pcaa_session_authority import (
    AuthorityHandler, TOKEN, CONTROL,
)


from mcp_authscan.mcp_session import PROTOCOL_VERSION


class LiveAuthorityHandler(AuthorityHandler):
    def reply(self, status, body=None, session=None):
        if isinstance(body, dict):
            result = body.get("result")
            if isinstance(result, dict) and "protocolVersion" in result:
                result["protocolVersion"] = PROTOCOL_VERSION
        return super().reply(status, body, session)


@pytest.mark.parametrize("mode,expected", [
    ("enforced", "ALL_TESTED_BOUNDARIES_REFUSED"),
    ("vulnerable", "RESIDUAL_AUTHORITY_OBSERVED"),
    ("inconclusive", "NOT_OBSERVED"),
])
def test_live_collection(mode, expected):
    server = ThreadingHTTPServer(
        ("127.0.0.1", 0), LiveAuthorityHandler
    )
    server.mode = mode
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
        record = collect_lab(
            f"http://127.0.0.1:{server.server_port}/mcp",
            TOKEN, CONTROL, remediate,
        )
        assert record["assessment"]["verdict"] == expected
        assert len(record["receipts"]) == 6
        assert server.requests == 10

        serialized = json.dumps(record)
        assert TOKEN not in serialized
        assert CONTROL not in serialized

        for receipt in record["receipts"]:
            assert len(receipt["response_sha256"]) == 64

        print(f"\nPCAA LIVE: {mode} -> {expected}")

    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=5)


@pytest.mark.parametrize("endpoint", [
    "https://example.com/mcp",
    "http://localhost:8080/mcp",
    "http://127.0.0.1:8080/mcp?redirect=1",
    "http://127.0.0.1:8080/other",
])
def test_nonlab_destination_refused(endpoint):
    with pytest.raises(ValueError):
        collect_lab(endpoint, TOKEN, CONTROL, lambda: True)
