"""Fixture: /mcp requires Authorization; management routes answer without it.
GET /restart and GET /stop return 405 (POST-only) to exercise the 405 branch."""
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

MGMT = {"/admin", "/health", "/config", "/debug", "/metrics", "/restart", "/connect", "/stop"}
POST_ONLY = {"/restart", "/stop"}


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _reply(self, code, body=b"", headers=()):
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _route(self):
        path = self.path.split("?", 1)[0]
        if path == "/mcp" and "Authorization" not in self.headers:
            return self._reply(401, b'{"error":"unauthorized"}',
                               [("WWW-Authenticate", "Bearer"), ("Content-Type", "application/json")])
        if path in MGMT:
            if self.command == "GET" and path in POST_ONLY:
                return self._reply(405, b"", [("Allow", "POST")])
            if self.command == "OPTIONS":
                return self._reply(204, b"", [("Allow", "GET, POST, OPTIONS")])
            return self._reply(200, b'{"status":"ok"}', [("Content-Type", "application/json")])
        return self._reply(404, b"not found")

    do_GET = do_OPTIONS = do_POST = _route


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
