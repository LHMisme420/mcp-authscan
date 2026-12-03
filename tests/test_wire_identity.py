"""Every request a full scan sends names the installed version, the same way.

Regression: 1.1.56 sent User-Agent "mcp-authscan/2.0.0" (an internal probe constant)
on MCP-session requests, no User-Agent at all (Python-urllib) on the CORS,
management-route, resource and target probes, and clientInfo versions "2.0.0",
"1", "1.0", "eqe-1" or the assurance version.
"""
import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mcp_authscan import __version__
from mcp_authscan.identity import USER_AGENT


def _server():
    seen = []

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def handle_any(self):
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(n).decode("utf-8", "replace") if n else ""
            seen.append({"method": self.command, "path": self.path,
                         "ua": self.headers.get("User-Agent"), "body": body})
            base = "http://127.0.0.1:%d" % self.server.server_port
            p = self.path.split("?")[0]
            if p.startswith("/.well-known/oauth-authorization-server"):
                obj, code = {"issuer": base, "authorization_endpoint": base + "/authorize",
                             "token_endpoint": base + "/token", "registration_endpoint": base + "/register",
                             "jwks_uri": base + "/jwks", "response_types_supported": ["code"],
                             "code_challenge_methods_supported": ["S256"]}, 200
            elif p.startswith("/.well-known/oauth-protected-resource"):
                obj, code = {"resource": base + "/mcp", "authorization_servers": [base]}, 200
            elif p == "/register":
                obj, code = {"client_id": "c1", "redirect_uris": ["http://127.0.0.1/cb"]}, 201
            elif p == "/mcp":
                obj, code = {"error": "unauthorized"}, 401
            else:
                obj, code = {"error": "invalid_request"}, 400
            raw = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            if code == 401:
                self.send_header("WWW-Authenticate",
                                 'Bearer resource_metadata="%s/.well-known/oauth-protected-resource"' % base)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        do_GET = do_POST = do_OPTIONS = do_DELETE = handle_any

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, seen


def test_every_scan_request_names_the_installed_version():
    srv, seen = _server()
    try:
        target = "http://127.0.0.1:%d/mcp" % srv.server_port
        subprocess.run([sys.executable, "-m", "mcp_authscan.monolith", target, "--json", "--allow-private",
                        "--register-client", "--authorized-by", "t", "--auth-basis", "own fixture",
                        "--contact", "t@example.invalid", "--scope", "oauth"],
                       capture_output=True, text=True, timeout=300)
    finally:
        srv.shutdown()
        srv.server_close()
    assert len(seen) >= 20, "scan reached too few requests to test: %d" % len(seen)
    wrong = sorted({(r["method"], r["path"].split("?")[0], r["ua"]) for r in seen if r["ua"] != USER_AGENT})
    assert not wrong, wrong
    versions = set()
    for r in seen:
        try:
            msg = json.loads(r["body"])
        except ValueError:
            continue
        if isinstance(msg, dict) and msg.get("method") == "initialize":
            versions.add(json.dumps(msg["params"]["clientInfo"], sort_keys=True))
    assert versions == {json.dumps({"name": "mcp-authscan", "version": __version__}, sort_keys=True)}, versions
