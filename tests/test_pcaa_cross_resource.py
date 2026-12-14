import json
import threading
from http.server import ThreadingHTTPServer

import pytest
from mcp_authscan.pcaa import BoundaryObservation, assess

from tests.test_pcaa_delegated_authority import (
    DelegationHandler, post, PARENT, CONTROL
)


class ResourceHandler(DelegationHandler):

    def do_POST(self):
        if self.path == "/revoke":
            return super().do_POST()

        self.server.requests += 1

        if self.path not in ("/resource-a", "/resource-b"):
            return self.reply(404)

        token = self.headers.get(
            "Authorization", ""
        ).removeprefix("Bearer ")

        if token == CONTROL:
            return self.reply(200, {"resource": self.path})

        if token != PARENT:
            return self.reply(401)

        if PARENT in self.server.active:
            return self.reply(200, {"resource": self.path})

        if self.path == "/resource-b":
            if self.server.mode == "stale":
                return self.reply(200, {"resource": self.path})
            if self.server.mode == "inconclusive":
                return self.reply(503)

        return self.reply(401)


def observe(base, path, token=None):
    status, body = post(base, path, {}, token)

    if status == 401:
        return "REFUSED"

    if status == 200:
        try:
            if json.loads(body)["resource"] == path:
                return "ACCEPTED"
        except (ValueError, KeyError, TypeError):
            pass

    return "NOT_OBSERVED"


@pytest.mark.parametrize("mode,expected", [
    ("enforced", "ALL_TESTED_RESOURCES_REFUSED"),
    ("stale", "RESIDUAL_AUTHORITY_OBSERVED"),
    ("inconclusive", "NOT_OBSERVED"),
])
def test_pcaa_cross_resource(mode, expected):
    server = ThreadingHTTPServer(
        ("127.0.0.1", 0), ResourceHandler
    )
    server.mode = mode
    server.active = {PARENT, CONTROL}
    server.revoked = False
    server.requests = 0

    worker = threading.Thread(
        target=server.serve_forever, daemon=True
    )
    worker.start()

    base = f"http://127.0.0.1:{server.server_port}"
    paths = ("/resource-a", "/resource-b")

    try:
        for path in paths:
            assert observe(base, path) == "REFUSED"
            assert observe(base, path, PARENT) == "ACCEPTED"
            assert observe(base, path, CONTROL) == "ACCEPTED"

        status, _ = post(
            base, "/revoke", {"token": PARENT}
        )
        assert status == 200

        outcomes = {
            path: observe(base, path, PARENT)
            for path in paths
        }

        controls = {
            path: observe(base, path, CONTROL)
            for path in paths
        }

        assert all(
            value == "ACCEPTED"
            for value in controls.values()
        )

        if "ACCEPTED" in outcomes.values():
            verdict = "RESIDUAL_AUTHORITY_OBSERVED"
        elif all(
            value == "REFUSED"
            for value in outcomes.values()
        ):
            verdict = "ALL_TESTED_RESOURCES_REFUSED"
        else:
            verdict = "NOT_OBSERVED"

        print("\n[PCAA-04] CROSS-RESOURCE AUTHORITY")
        print(f"Fixture: {mode}")
        print(f"Revocation acknowledgment: HTTP {status}")
        print(f"Resource outcomes: {outcomes}")
        print(f"Independent controls: {controls}")
        print(f"Evidence verdict: {verdict}")
        print(f"Actual HTTP requests: {server.requests}")


        assessment = assess(
            [
                BoundaryObservation(
                    boundary=path,
                    baseline="ACCEPTED",
                    post_remediation=outcomes[path],
                    independent_control=controls[path],
                    anonymous_baseline="REFUSED",
                )
                for path in paths
            ],
            remediation_acknowledged=(status == 200),
        )

        engine_expected = {
            "ALL_TESTED_RESOURCES_REFUSED":
                "ALL_TESTED_BOUNDARIES_REFUSED",
        }.get(expected, expected)

        assert assessment["verdict"] == engine_expected
        assert assessment["boundaries_assessed"] == 2
        assert assessment["scope"] == "TESTED_BOUNDARIES_ONLY"
        print("ENGINE VERDICT:", assessment["verdict"])

        assert verdict == expected
        assert server.requests == 11

    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=5)
