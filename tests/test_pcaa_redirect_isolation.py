import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mcp_authscan.mcp_session import _post_jsonrpc


def test_pcaa_transport_never_follows_redirect():
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            requests.append(self.path)
            self.send_response(307)
            self.send_header("Location", "/unexpected")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    worker = threading.Thread(
        target=server.serve_forever, daemon=True
    )
    worker.start()

    try:
        status, _, _ = _post_jsonrpc(
            f"http://127.0.0.1:{server.server_port}/mcp",
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/list",
            },
            "synthetic-fixture",
            allow_private=True,
            allowed_hosts={"127.0.0.1"},
            follow_redirects=False,
        )

        assert status == 307
        assert requests == ["/mcp"]

    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=5)


def test_session_initialization_redirect_refused():
    from mcp_authscan.mcp_session import open_session

    requests = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            requests.append(self.path)
            self.send_response(307)
            self.send_header("Location", "/unexpected")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    worker = threading.Thread(
        target=server.serve_forever, daemon=True
    )
    worker.start()

    try:
        result = open_session(
            f"http://127.0.0.1:{server.server_port}/mcp",
            "synthetic-fixture",
            allow_private=True,
            allowed_hosts={"127.0.0.1"},
            follow_redirects=False,
        )
        assert result["established"] is False
        assert result["http_status"] == 307
        assert requests == ["/mcp"]
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=5)
