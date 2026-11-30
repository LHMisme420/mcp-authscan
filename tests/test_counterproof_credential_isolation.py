"""COUNTERPROOF: credential-context isolation through the real CLI."""

import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

TOKEN = "counterproof-synthetic-fixture-token"

RUNNER = (
    "import sys; from mcp_authscan.monolith import main; "
    "sys.argv = ['mcp-authscan'] + sys.argv[1:]; main()"
)


@pytest.mark.parametrize(
    "credentialed, list_mode, expected_severity",
    [
        (True, "enumerate", "MEDIUM"),
        (True, "refuse", "MEDIUM"),
        (False, "enumerate", "HIGH"),
        (False, "empty", "MEDIUM"),
    ],
)
def test_credential_isolation(
    tmp_path, credentialed, list_mode, expected_severity
):
    observed = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def send_json(self, status, obj=None):
            body = b"" if obj is None else json.dumps(obj).encode()
            self.send_response(status)
            if status == 401:
                self.send_header("WWW-Authenticate", "Bearer")
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            self.send_json(404)

        def do_POST(self):
            raw = self.rfile.read(
                int(self.headers.get("Content-Length") or 0)
            )
            req = json.loads(raw or b"{}")
            method = req.get("method")
            rid = req.get("id")
            auth = self.headers.get("Authorization")

            observed.append((method, auth))

            if rid is None:
                return self.send_json(202)

            if method == "initialize":
                result = {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {"tools": {}},
                    "serverInfo": {
                        "name": "counterproof-isolation",
                        "version": "1.0",
                    },
                }

            elif method == "tools/list":
                if credentialed and auth != "Bearer " + TOKEN:
                    return self.send_json(401)

                if list_mode == "refuse":
                    return self.send_json(401)

                tools = []
                if list_mode == "enumerate":
                    tools = [{
                        "name": "get_status",
                        "description": "Synthetic read-only fixture",
                        "inputSchema": {"type": "object"},
                    }]
                result = {"tools": tools}

            elif method == "prompts/list":
                result = {"prompts": []}

            elif method == "resources/list":
                result = {"resources": []}

            else:
                return self.send_json(200, {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {
                        "code": -32601,
                        "message": "Method not found",
                    },
                })

            return self.send_json(200, {
                "jsonrpc": "2.0",
                "id": rid,
                "result": result,
            })

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(
        target=server.serve_forever, daemon=True
    )
    thread.start()

    url = "http://127.0.0.1:%d/mcp" % server.server_address[1]
    out = tmp_path / "report.json"

    env = {
        k: v for k, v in os.environ.items()
        if not k.startswith("MCPAUTHSCAN_")
    }

    if credentialed:
        env["MCPAUTHSCAN_TOKEN"] = TOKEN

    argv = [
        url,
        "--allow-private",
        "--allow-host", "127.0.0.1",
        "--json",
        "--output", str(out),
        "--contact", "test@example.com",
        "--authorized-by", "Test",
        "--auth-basis", "local fixture",
        "--scope", "credential isolation fixture",
    ]

    try:
        proc = subprocess.run(
            [sys.executable, "-c", RUNNER] + argv,
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    assert out.exists(), proc.stderr

    data = json.loads(out.read_text())

    assert ("initialize", None) in observed, observed

    expected_auth = "Bearer " + TOKEN if credentialed else None
    assert ("tools/list", expected_auth) in observed, observed

    assert not any(
        method == "tools/call" for method, auth in observed
    ), observed

    hits = [
        f for f in data["findings"]
        if f["rule"] == "ZERO-AUTH"
    ]

    assert len(hits) == 1, (hits, observed, proc.stderr)
    assert hits[0]["severity"] == expected_severity, (
        hits[0], observed
    )

    if credentialed:
        assert "tool(s) enumerated without a credential" not in (
            hits[0]["severity_basis"]
        )

    assert TOKEN not in out.read_text()
