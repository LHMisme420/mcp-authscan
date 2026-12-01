"""Fixture: /mcp and every management route require Authorization."""
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

GATED = {"/mcp", "/admin", "/health", "/config", "/debug", "/metrics", "/restart", "/connect", "/stop"}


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
        if path in GATED and "Authorization" not in self.headers:
            return self._reply(401, b'{"error":"unauthorized"}',
                               [("WWW-Authenticate", "Bearer"), ("Content-Type", "application/json")])
        if path in GATED:
            return self._reply(200, b'{"status":"ok"}', [("Content-Type", "application/json")])
        return self._reply(404, b"not found")

    do_GET = do_OPTIONS = do_POST = _route


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
