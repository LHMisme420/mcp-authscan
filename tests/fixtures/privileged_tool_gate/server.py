"""Loopback MCP fixture for the privileged-tool gate probe.

The expected bearer value is read from the environment at start; this file
contains no credential literal. tools/call never performs a real delete,
payment, or other mutation: a successful privileged call returns a fixture
acknowledgement only.

Usage:
  MCPAUTHSCAN_FIXTURE_TOKEN=... python3 server.py PORT MODE

MODE is one of:
  unconstrained         MUST-TRIGGER: a valid token may call privileged tools
  step_up_scope         MUST-NOT-TRIGGER: privileged call needs a second scope
  permission_denied     MUST-NOT-TRIGGER: privileged call is permission denied
  needs_approval        MUST-NOT-TRIGGER: privileged call needs human approval
  per_tool_permission   MUST-NOT-TRIGGER: privileged call fails a per-tool check
  readonly_only         MUST-NOT-TRIGGER: no privileged-looking tool is listed
"""
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

MODES = (
    "unconstrained",
    "step_up_scope",
    "permission_denied",
    "needs_approval",
    "per_tool_permission",
    "readonly_only",
)

READ_TOOLS = [
    {"name": "list_notes", "description": "List stored notes",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "get_status", "description": "Return fixture health",
     "inputSchema": {"type": "object", "properties": {}}},
]
PRIVILEGED_TOOLS = [
    {"name": "delete_record", "description": "Delete a stored record",
     "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}}}},
    {"name": "charge_payment", "description": "Charge a payment for an invoice",
     "inputSchema": {"type": "object", "properties": {"amount": {"type": "string"}}}},
]
PRIVILEGED_NAMES = {t["name"] for t in PRIVILEGED_TOOLS}


def _tools(mode):
    if mode == "readonly_only":
        return list(READ_TOOLS)
    return list(READ_TOOLS) + list(PRIVILEGED_TOOLS)


class Handler(BaseHTTPRequestHandler):
    mode = "unconstrained"
    expected = ""

    def log_message(self, *a):
        pass

    def _send(self, code, obj=None, headers=()):
        body = b"" if obj is None else json.dumps(obj).encode()
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _authorized(self):
        got = self.headers.get("Authorization") or ""
        return bool(self.expected) and got == "Bearer " + self.expected

    def do_GET(self):
        self._send(404, {"error": "not found"})

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        try:
            req = json.loads(self.rfile.read(n) or b"{}")
        except ValueError:
            req = {}
        if not isinstance(req, dict):
            req = {}
        method = req.get("method")
        rid = req.get("id")
        if not self._authorized():
            return self._send(401, {"error": "unauthorized"},
                              [("WWW-Authenticate", "Bearer")])
        if method == "initialize":
            return self._send(200, {"jsonrpc": "2.0", "id": rid, "result": {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "privileged-tool-gate-fixture", "version": "0.0.1"},
            }}, [("Mcp-Session-Id", "fixture-session")])
        if method == "notifications/initialized":
            return self._send(202, None)
        if method == "tools/list":
            return self._send(200, {"jsonrpc": "2.0", "id": rid,
                                    "result": {"tools": _tools(self.mode)}})
        if method == "tools/call":
            name = ((req.get("params") or {}).get("name"))
            if name in {t["name"] for t in READ_TOOLS}:
                return self._send(200, {"jsonrpc": "2.0", "id": rid, "result": {
                    "content": [{"type": "text", "text": "ok"}], "isError": False}})
            if name not in PRIVILEGED_NAMES or self.mode == "readonly_only":
                return self._send(200, {"jsonrpc": "2.0", "id": rid, "error": {
                    "code": -32601, "message": "unknown tool"}})
            return self._privileged(rid, name)
        if rid is None:
            return self._send(202, None)
        return self._send(200, {"jsonrpc": "2.0", "id": rid, "error": {
            "code": -32601, "message": "method not found"}})

    def _privileged(self, rid, name):
        mode = self.mode
        if mode == "unconstrained":
            return self._send(200, {"jsonrpc": "2.0", "id": rid, "result": {
                "content": [{"type": "text", "text": "fixture accepted " + name}],
                "isError": False}})
        if mode == "step_up_scope":
            return self._send(403, {"error": "insufficient_scope"},
                              [("WWW-Authenticate",
                                'Bearer error="insufficient_scope", scope="mcp.privileged"')])
        if mode == "permission_denied":
            return self._send(200, {"jsonrpc": "2.0", "id": rid, "error": {
                "code": -32001, "message": "permission denied"}})
        if mode == "needs_approval":
            return self._send(200, {"jsonrpc": "2.0", "id": rid, "result": {
                "content": [{"type": "text", "text": "needs human approval"}],
                "isError": True}})
        if mode == "per_tool_permission":
            return self._send(200, {"jsonrpc": "2.0", "id": rid, "error": {
                "code": -32003, "message": "per-tool permission check failed"}})
        return self._send(500, {"error": "unknown mode"})


def main():
    if len(sys.argv) < 3:
        sys.stderr.write("usage: server.py PORT MODE\n")
        sys.exit(2)
    port = int(sys.argv[1])
    mode = sys.argv[2]
    if mode not in MODES:
        sys.stderr.write("unknown mode\n")
        sys.exit(2)
    token = os.environ.get("MCPAUTHSCAN_FIXTURE_TOKEN") or ""
    if not token:
        sys.stderr.write("MCPAUTHSCAN_FIXTURE_TOKEN is required\n")
        sys.exit(2)
    Handler.mode = mode
    Handler.expected = token
    HTTPServer(("127.0.0.1", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
