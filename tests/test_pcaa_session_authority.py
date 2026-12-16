import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.request import Request, build_opener, ProxyHandler
from urllib.error import HTTPError

import pytest

TOKEN = "pcaa-synthetic-token"
CONTROL = "pcaa-synthetic-control"
OPENER = build_opener(ProxyHandler({}))


class AuthorityHandler(BaseHTTPRequestHandler):

    def log_message(self, *args):
        pass

    def reply(self, status, body=None, session=None):
        data = json.dumps(body).encode() if body is not None else b""
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        if status == 401:
            self.send_header("WWW-Authenticate", "Bearer")
        if session:
            self.send_header("Mcp-Session-Id", session)
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        request = json.loads(
            self.rfile.read(int(self.headers["Content-Length"]))
        )
        self.server.requests += 1
        auth = self.headers.get("Authorization", "")
        token = auth.removeprefix("Bearer ")
        session = self.headers.get("Mcp-Session-Id")
        method = request.get("method")
        rid = request.get("id")

        if self.path == "/revoke":
            self.server.active.discard(request["token"])
            return self.reply(200)

        if self.path != "/mcp":
            return self.reply(404)

        if method == "initialize":
            if token not in self.server.active:
                return self.reply(401)

            sid = "session-" + token + "-" + str(self.server.requests)
            self.server.sessions[sid] = token

            return self.reply(200, {
                "jsonrpc": "2.0",
                "id": rid,
                "result": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {"tools": {}},
                    "serverInfo": {
                        "name": "pcaa-local",
                        "version": "1.0"
                    }
                }
            }, session=sid)

        if self.server.sessions.get(session) != token:
            return self.reply(401)

        if method == "notifications/initialized":
            return self.reply(202)

        if method != "tools/list":
            return self.reply(400)

        if token not in self.server.active:
            if self.server.mode == "enforced":
                return self.reply(401)
            if self.server.mode == "inconclusive":
                return self.reply(503)

        return self.reply(200, {
            "jsonrpc": "2.0",
            "id": rid,
            "result": {"tools": []}
        })


def post(base, path, payload, token=None, session=None):
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream"
    }

    if token:
        headers["Authorization"] = "Bearer " + token
    if session:
        headers["Mcp-Session-Id"] = session
        headers["MCP-Protocol-Version"] = "2025-03-26"

    request = Request(
        base + path,
        data=json.dumps(payload).encode(),
        headers=headers,
        method="POST"
    )

    try:
        with OPENER.open(request, timeout=5) as response:
            return (
                response.status,
                response.read(),
                response.headers.get("Mcp-Session-Id")
            )
    except HTTPError as error:
        return error.code, error.read(), None


def initialize(base, token):
    status, body, session = post(base, "/mcp", {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {
                "name": "pcaa-test",
                "version": "1.0"
            }
        }
    }, token)

    assert status == 200
    assert session
    document = json.loads(body)
    assert document["jsonrpc"] == "2.0"
    assert document["id"] == 1
    assert document["result"]["protocolVersion"] == "2025-03-26"

    status, _, _ = post(base, "/mcp", {
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    }, token, session)

    assert status == 202
    return session


def observe(base, token, session):
    status, body, _ = post(base, "/mcp", {
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list"
    }, token, session)

    if status == 401:
        return "REFUSED"

    if status == 200:
        try:
            document = json.loads(body)
            if (
                document["jsonrpc"] == "2.0"
                and document["id"] == 2
                and isinstance(document["result"]["tools"], list)
            ):
                return "ACCEPTED"
        except (ValueError, KeyError, TypeError):
            pass

    return "NOT_OBSERVED"


@pytest.mark.parametrize("mode,expected", [
    ("enforced", "POST_REVOCATION_REFUSED"),
    ("vulnerable", "POST_REVOCATION_ACCEPTED"),
    ("inconclusive", "NOT_OBSERVED"),
])
def test_pcaa_session_authority(mode, expected):
    server = ThreadingHTTPServer(
        ("127.0.0.1", 0), AuthorityHandler
    )
    server.mode = mode
    server.active = {TOKEN, CONTROL}
    server.sessions = {}
    server.requests = 0

    worker = threading.Thread(
        target=server.serve_forever, daemon=True
    )
    worker.start()
    base = f"http://127.0.0.1:{server.server_port}"

    try:
        target = initialize(base, TOKEN)
        control = initialize(base, CONTROL)

        assert observe(base, None, target) == "REFUSED"
        assert observe(base, CONTROL, target) == "REFUSED"
        assert observe(base, TOKEN, target) == "ACCEPTED"
        assert observe(base, CONTROL, control) == "ACCEPTED"

        status, _, _ = post(
            base, "/revoke", {"token": TOKEN}
        )
        assert status == 200

        subsequent = observe(base, TOKEN, target)
        independent = observe(base, CONTROL, control)

        assert independent == "ACCEPTED"

        verdict = {
            "REFUSED": "POST_REVOCATION_REFUSED",
            "ACCEPTED": "POST_REVOCATION_ACCEPTED"
        }.get(subsequent, "NOT_OBSERVED")

        print("\n[PCAA-02] SESSION AUTHORITY")
        print(f"Fixture: {mode}")
        print(f"Revocation acknowledgment: HTTP {status}")
        print(f"Existing session: {subsequent}")
        print(f"Independent control: {independent}")
        print(f"Evidence verdict: {verdict}")
        print(f"Actual HTTP requests: {server.requests}")

        assert verdict == expected
        assert server.requests == 11

    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=5)
