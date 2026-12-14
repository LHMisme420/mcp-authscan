"""REA-001: controlled local revocation effectiveness experiment."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.request import Request, urlopen
from urllib.error import HTTPError

import pytest


TOKEN = "rea-synthetic-access-token"
CONTROL = "rea-synthetic-control-token"


class RevocationHandler(BaseHTTPRequestHandler):

    def log_message(self, *args):
        pass

    def reply(self, status, document=None):
        body = json.dumps(document).encode() if document else b""
        self.send_response(status)
        if status == 401:
            self.send_header("WWW-Authenticate", "Bearer")
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        size = int(self.headers.get("Content-Length", "0"))
        request = json.loads(self.rfile.read(size))
        self.server.observed_requests += 1

        if self.path == "/revoke":
            token = request.get("token")

            if token != TOKEN:
                return self.reply(400)

            if self.server.enforce_revocation:
                self.server.active_tokens.discard(token)

            return self.reply(200)

        if self.path != "/mcp":
            return self.reply(404)

        authorization = self.headers.get("Authorization", "")

        if authorization not in {
            "Bearer " + token
            for token in self.server.active_tokens
        }:
            return self.reply(401)

        if request.get("method") != "initialize":
            return self.reply(400)

        return self.reply(200, {
            "jsonrpc": "2.0",
            "id": request["id"],
            "result": {
                "protocolVersion": request["params"]["protocolVersion"],
                "capabilities": {},
                "serverInfo": {
                    "name": "rea-local-fixture",
                    "version": "1.0",
                },
            },
        })


def post(url, payload, token=None):
    headers = {"Content-Type": "application/json"}

    if token is not None:
        headers["Authorization"] = "Bearer " + token

    request = Request(
        url,
        data=json.dumps(payload).encode(),
        headers=headers,
        method="POST",
    )

    try:
        with urlopen(request, timeout=5) as response:
            return response.status, response.read()
    except HTTPError as error:
        return error.code, error.read()


def observe_mcp(base, token=None):
    status, body = post(base + "/mcp", {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {
                "name": "rea-test",
                "version": "1.0",
            },
        },
    }, token)

    if status == 401:
        return "REFUSED"

    if status == 200:
        try:
            document = json.loads(body)
            result = document["result"]
            if (
                document["jsonrpc"] == "2.0"
                and document["id"] == 1
                and result["protocolVersion"] == "2025-03-26"
                and isinstance(result["capabilities"], dict)
                and result["serverInfo"]["name"]
            ):
                return "ACCEPTED"
        except (ValueError, KeyError, TypeError):
            pass

    return "NOT_OBSERVED"


@pytest.mark.parametrize(
    "enforced,expected",
    [
        (True, "POST_REVOCATION_REFUSED"),
        (False, "POST_REVOCATION_ACCEPTED"),
    ],
    ids=["enforced", "ineffective"],
)
def test_live_revocation_effectiveness(enforced, expected):

    server = ThreadingHTTPServer(
        ("127.0.0.1", 0),
        RevocationHandler,
    )

    server.active_tokens = {TOKEN, CONTROL}
    server.enforce_revocation = enforced
    server.observed_requests = 0

    worker = threading.Thread(
        target=server.serve_forever,
        daemon=True,
    )
    worker.start()

    base = f"http://127.0.0.1:{server.server_port}"

    try:
        anonymous = observe_mcp(base)
        baseline = observe_mcp(base, TOKEN)

        assert anonymous == "REFUSED"
        assert baseline == "ACCEPTED"

        status, _ = post(base + "/revoke", {"token": TOKEN})
        assert status == 200

        subsequent = observe_mcp(base, TOKEN)
        control = observe_mcp(base, CONTROL)

        assert control == "ACCEPTED"

        verdict = {
            "REFUSED": "POST_REVOCATION_REFUSED",
            "ACCEPTED": "POST_REVOCATION_ACCEPTED",
        }.get(subsequent, "NOT_OBSERVED")

        print("\n[REA-001] REVOCATION EFFECTIVENESS")
        print(f"Anonymous baseline: {anonymous}")
        print(f"Credentialed baseline: {baseline}")
        print(f"Revocation acknowledgment: HTTP {status}")
        print(f"Post-revocation authority: {subsequent}")
        print(f"Independent control: {control}")
        print(f"Evidence verdict: {verdict}")
        print(f"Actual HTTP requests: {server.observed_requests}")

        assert verdict == expected
        assert server.observed_requests == 5

    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=5)
