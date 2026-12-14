import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.request import Request, build_opener, ProxyHandler
from urllib.error import HTTPError

import pytest

PARENT = "synthetic-parent"
CHILD = "synthetic-delegated"
CONTROL = "synthetic-independent"
OPENER = build_opener(ProxyHandler({}))


class DelegationHandler(BaseHTTPRequestHandler):

    def log_message(self, *args):
        pass

    def reply(self, status, document=None):
        body = json.dumps(document).encode() if document is not None else b""
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if status == 401:
            self.send_header("WWW-Authenticate", "Bearer")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.server.requests += 1
        payload = json.loads(
            self.rfile.read(int(self.headers["Content-Length"]))
        )
        token = self.headers.get(
            "Authorization", ""
        ).removeprefix("Bearer ")

        if self.path == "/revoke":
            if payload.get("token") != PARENT:
                return self.reply(400)

            self.server.active.discard(PARENT)

            if self.server.mode == "enforced":
                self.server.active.discard(CHILD)

            self.server.revoked = True
            return self.reply(200)

        if self.path != "/mcp":
            return self.reply(404)

        if token not in self.server.active:
            return self.reply(401)

        if (
            token == CHILD
            and self.server.revoked
            and self.server.mode == "inconclusive"
        ):
            return self.reply(503)

        if payload.get("method") != "initialize":
            return self.reply(400)

        return self.reply(200, {
            "jsonrpc": "2.0",
            "id": payload["id"],
            "result": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "serverInfo": {
                    "name": "pcaa-delegation-fixture",
                    "version": "1.0"
                }
            }
        })


def post(base, path, payload, token=None):
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream"
    }

    if token:
        headers["Authorization"] = "Bearer " + token

    request = Request(
        base + path,
        data=json.dumps(payload).encode(),
        headers=headers,
        method="POST"
    )

    try:
        with OPENER.open(request, timeout=5) as response:
            return response.status, response.read()
    except HTTPError as error:
        return error.code, error.read()


def observe(base, token=None):
    status, body = post(base, "/mcp", {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {
                "name": "pcaa-delegation-test",
                "version": "1.0"
            }
        }
    }, token)

    if status == 401:
        return "REFUSED"

    if status == 200:
        try:
            doc = json.loads(body)
            if (
                doc["jsonrpc"] == "2.0"
                and doc["id"] == 1
                and doc["result"]["protocolVersion"]
                == "2025-03-26"
                and isinstance(doc["result"]["capabilities"], dict)
                and isinstance(doc["result"]["serverInfo"], dict)
            ):
                return "ACCEPTED"
        except (ValueError, KeyError, TypeError):
            pass

    return "NOT_OBSERVED"


@pytest.mark.parametrize("mode,expected", [
    ("enforced", "DELEGATED_AUTHORITY_REFUSED"),
    ("vulnerable", "DELEGATED_AUTHORITY_RETAINED"),
    ("inconclusive", "NOT_OBSERVED"),
])
def test_pcaa_delegated_authority(mode, expected):
    server = ThreadingHTTPServer(
        ("127.0.0.1", 0), DelegationHandler
    )
    server.mode = mode
    server.active = {PARENT, CHILD, CONTROL}
    server.revoked = False
    server.requests = 0

    worker = threading.Thread(
        target=server.serve_forever, daemon=True
    )
    worker.start()
    base = f"http://127.0.0.1:{server.server_port}"

    try:
        assert observe(base) == "REFUSED"
        assert observe(base, PARENT) == "ACCEPTED"
        assert observe(base, CHILD) == "ACCEPTED"
        assert observe(base, CONTROL) == "ACCEPTED"

        status, _ = post(
            base, "/revoke", {"token": PARENT}
        )
        assert status == 200

        parent = observe(base, PARENT)
        delegated = observe(base, CHILD)
        independent = observe(base, CONTROL)

        assert parent == "REFUSED"
        assert independent == "ACCEPTED"

        verdict = {
            "REFUSED": "DELEGATED_AUTHORITY_REFUSED",
            "ACCEPTED": "DELEGATED_AUTHORITY_RETAINED"
        }.get(delegated, "NOT_OBSERVED")

        print("\n[PCAA-03] DELEGATED AUTHORITY")
        print(f"Fixture: {mode}")
        print("Policy: CASCADING_REVOCATION_REQUIRED")
        print(f"Revocation acknowledgment: HTTP {status}")
        print(f"Parent authority: {parent}")
        print(f"Delegated authority: {delegated}")
        print(f"Independent control: {independent}")
        print(f"Evidence verdict: {verdict}")
        print(f"Actual HTTP requests: {server.requests}")

        assert verdict == expected
        assert server.requests == 8

    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=5)
