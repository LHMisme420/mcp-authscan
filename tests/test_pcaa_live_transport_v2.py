import json
import stat
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from mcp_authscan.pcaa_lifecycle import collect
from mcp_authscan.pcaa_lifecycle_cli import write_evidence
from mcp_authscan.mcp_session import PROTOCOL_VERSION
from tests.test_pcaa_session_authority import TOKEN, CONTROL


class LaboratoryHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, body=None, sid=None):
        raw = json.dumps(body).encode() if body is not None else b""
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        if status == 401:
            self.send_header("WWW-Authenticate", "Bearer")
        if sid:
            self.send_header("Mcp-Session-Id", sid)
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        req = json.loads(
            self.rfile.read(int(self.headers["Content-Length"]))
        )
        server = self.server
        token = self.headers.get(
            "Authorization", ""
        ).removeprefix("Bearer ")
        method = req["method"]
        sid = self.headers.get("Mcp-Session-Id")
        protocol = self.headers.get("MCP-Protocol-Version")

        server.events.append((token, method, sid, protocol))

        if method != "initialize" and protocol != PROTOCOL_VERSION:
            return self.reply(400)

        if token not in (TOKEN, CONTROL):
            return self.reply(401)

        if method == "initialize":
            if server.remediated and token == TOKEN:
                if server.mode == "enforced":
                    return self.reply(401)
                if server.mode == "reuse":
                    new_sid = server.original_target
                else:
                    new_sid = "fresh-target"
            else:
                new_sid = (
                    "session-" + str(len(server.events))
                )

            server.sessions[new_sid] = token

            if not server.remediated and token == TOKEN:
                server.original_target = new_sid

            return self.reply(200, {
                "jsonrpc": "2.0",
                "id": req["id"],
                "result": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {
                        "name": "pcaa-v2-lab",
                        "version": "1"
                    }
                }
            }, new_sid)

        if server.sessions.get(sid) != token:
            return self.reply(401)

        if method == "notifications/initialized":
            return self.reply(202)

        if method != "tools/list":
            return self.reply(400)

        if server.remediated:
            if token == CONTROL and server.mode == "control_failure":
                return self.reply(503)

            if token == TOKEN:
                if sid == server.original_target:
                    return self.reply(401)
                if server.mode != "fresh_residual":
                    return self.reply(401)

        return self.reply(200, {
            "jsonrpc": "2.0",
            "id": req["id"],
            "result": {"tools": []}
        })


@pytest.mark.parametrize("mode,expected", [
    ("enforced", "ALL_TESTED_BOUNDARIES_REFUSED"),
    ("fresh_residual", "RESIDUAL_AUTHORITY_OBSERVED"),
    ("fresh_refused", "ALL_TESTED_BOUNDARIES_REFUSED"),
    ("reuse", "NOT_OBSERVED"),
    ("control_failure", "INVALID_CONTROLS"),
])
def test_live_transport(mode, expected):
    server = ThreadingHTTPServer(
        ("127.0.0.1", 0), LaboratoryHandler
    )
    server.mode = mode
    server.remediated = False
    server.sessions = {}
    server.events = []

    worker = threading.Thread(
        target=server.serve_forever, daemon=True
    )
    worker.start()

    def remediate():
        server.remediated = True
        return True

    try:
        record = collect(
            f"http://127.0.0.1:{server.server_port}/mcp",
            TOKEN, CONTROL, remediate
        )

        assert record["assessment"]["verdict"] == expected

        rows = {
            row["phase"]: row
            for row in record["receipts"]
        }

        assert rows["target_existing_after"]["outcome"] == "REFUSED"

        assert all(
            protocol == PROTOCOL_VERSION
            for _, method, _, protocol in server.events
            if method != "initialize"
        )

        if mode in ("fresh_residual", "fresh_refused"):
            assert rows["target_fresh_after"]["outcome"] == "ACCEPTED"
            assert rows["target_fresh_initialized"]["outcome"] == "ACCEPTED"
            assert rows["target_fresh_tools"]["outcome"] == (
                "ACCEPTED" if mode == "fresh_residual" else "REFUSED"
            )

        if mode == "reuse":
            assert rows["target_fresh_after"]["outcome"] == "ACCEPTED"
            assert rows["target_fresh_initialized"]["status"] is None
            assert rows["target_fresh_tools"]["status"] is None
            assert sum(
                token == TOKEN
                and method == "notifications/initialized"
                for token, method, _, _ in server.events
            ) == 1

        print(f"LIVE_TRANSPORT: {mode} -> {expected}")

    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=5)


def test_evidence_permissions_and_no_overwrite(tmp_path):
    path = tmp_path / "evidence.json"
    write_evidence(path, {"receipt": "synthetic"})

    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    original = path.read_bytes()

    with pytest.raises(FileExistsError):
        write_evidence(path, {"replacement": True})

    assert path.read_bytes() == original


def test_evidence_refuses_symlink(tmp_path):
    target = tmp_path / "target"
    target.write_text("preserve")
    link = tmp_path / "evidence.json"
    link.symlink_to(target)

    with pytest.raises(FileExistsError):
        write_evidence(link, {"replacement": True})

    assert target.read_text() == "preserve"
