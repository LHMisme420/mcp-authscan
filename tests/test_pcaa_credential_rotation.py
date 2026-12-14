import json
import threading
from http.server import ThreadingHTTPServer

import pytest

from tests.test_pcaa_delegated_authority import (
    DelegationHandler, post, PARENT, CONTROL
)

NEW = "synthetic-replacement-token"


class RotationHandler(DelegationHandler):

    def do_POST(self):
        self.server.requests += 1
        payload = json.loads(
            self.rfile.read(int(self.headers["Content-Length"]))
        )
        token = self.headers.get(
            "Authorization", ""
        ).removeprefix("Bearer ")

        if self.path == "/rotate":
            if payload.get("token") != PARENT:
                return self.reply(400)

            self.server.active.discard(PARENT)
            self.server.active.add(NEW)
            self.server.rotated = True
            return self.reply(200)

        if self.path != "/resource":
            return self.reply(404)

        if token == PARENT and self.server.rotated:
            if self.server.mode == "retained":
                return self.reply(200, {"marker": "synthetic-data"})
            if self.server.mode == "inconclusive":
                return self.reply(503)

        if token not in self.server.active:
            return self.reply(401)

        return self.reply(200, {"marker": "synthetic-data"})


def observe(base, token=None):
    status, body = post(base, "/resource", {}, token)

    if status == 401:
        return "REFUSED"

    if status == 200:
        try:
            if json.loads(body)["marker"] == "synthetic-data":
                return "ACCEPTED"
        except (ValueError, KeyError, TypeError):
            pass

    return "NOT_OBSERVED"


@pytest.mark.parametrize("mode,expected", [
    ("enforced", "REPLACEMENT_ISOLATION_OBSERVED"),
    ("retained", "OLD_AUTHORITY_RETAINED"),
    ("inconclusive", "NOT_OBSERVED"),
])
def test_pcaa_credential_rotation(mode, expected):
    server = ThreadingHTTPServer(
        ("127.0.0.1", 0), RotationHandler
    )
    server.mode = mode
    server.active = {PARENT, CONTROL}
    server.rotated = False
    server.requests = 0

    worker = threading.Thread(
        target=server.serve_forever, daemon=True
    )
    worker.start()
    base = f"http://127.0.0.1:{server.server_port}"

    try:
        assert observe(base) == "REFUSED"
        assert observe(base, PARENT) == "ACCEPTED"
        assert observe(base, NEW) == "REFUSED"
        assert observe(base, CONTROL) == "ACCEPTED"

        status, _ = post(
            base, "/rotate", {"token": PARENT}
        )
        assert status == 200

        old = observe(base, PARENT)
        replacement = observe(base, NEW)
        independent = observe(base, CONTROL)
        anonymous = observe(base)

        assert replacement == "ACCEPTED"
        assert independent == "ACCEPTED"
        assert anonymous == "REFUSED"

        verdict = {
            "REFUSED": "REPLACEMENT_ISOLATION_OBSERVED",
            "ACCEPTED": "OLD_AUTHORITY_RETAINED"
        }.get(old, "NOT_OBSERVED")

        print("\n[PCAA-05] CREDENTIAL ROTATION")
        print(f"Fixture: {mode}")
        print(f"Rotation acknowledgment: HTTP {status}")
        print(f"Old credential: {old}")
        print(f"Replacement credential: {replacement}")
        print(f"Independent control: {independent}")
        print(f"Anonymous control: {anonymous}")
        print(f"Evidence verdict: {verdict}")
        print(f"Actual HTTP requests: {server.requests}")

        assert verdict == expected
        assert server.requests == 9

    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=5)
