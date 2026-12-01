import socket
import subprocess
import sys
import time

from mcp_authscan.management_route_probe import grade, probe_management_routes

LOCAL = dict(allow_private=True, allowed_hosts=["127.0.0.1"])


def wait_port(port, timeout=10):
    start = time.time()
    while time.time() - start < timeout:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            return True
        except OSError:
            time.sleep(0.1)
    return False


def run_fixture(script, port):
    p = subprocess.Popen([sys.executable, script, str(port)],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if not wait_port(port):
        p.kill()
        raise RuntimeError("fixture did not start on %d" % port)
    return p


def stop(p):
    p.terminate()
    p.wait(timeout=5)


def o(path, method, status, error=None):
    return {"path": path, "method": method, "status": status, "error": error}


# ---- pure grading
def test_grade_mcp_not_gated_is_unverifiable():
    g, _ = grade([o("/mcp", "GET", 200), o("/mcp", "OPTIONS", 204)], [o("/admin", "GET", 200)])
    assert g == "UNVERIFIABLE"


def test_grade_405_counts_as_exposed():
    g, why = grade([o("/mcp", "GET", 401)], [o("/restart", "GET", 405), o("/admin", "GET", 401)])
    assert g == "INCONSISTENT" and "/restart=405" in why, why


def test_grade_no_response_is_not_a_refusal():
    g, why = grade([o("/mcp", "GET", 401)], [o("/admin", "GET", 401), o("/stop", "GET", None, "URLError")])
    assert g == "UNVERIFIABLE" and "no-response(URLError)" in why, why


def test_grade_all_refuse_is_consistent():
    g, _ = grade([o("/mcp", "GET", 403)], [o("/admin", "GET", 401), o("/debug", "OPTIONS", 404)])
    assert g == "CONSISTENT"


# ---- live fixtures
def test_mcp_only_gate_is_inconsistent():
    p = run_fixture("tests/mgmt_fixture_mcp_only.py", 9213)
    try:
        r = probe_management_routes("http://127.0.0.1:9213/mcp", **LOCAL)
        assert r.status == "FAIL", r.detail
        assert r.detail.startswith("INCONSISTENT:"), r.detail
        assert r.http_status == 401, r.http_status
        assert "GET /admin=200" in r.detail and "GET /restart=405" in r.detail, r.detail
    finally:
        stop(p)


def test_ungated_mcp_path_is_unverifiable():
    p = run_fixture("tests/mgmt_fixture_mcp_only.py", 9213)
    try:
        r = probe_management_routes("http://127.0.0.1:9213/not-mcp", **LOCAL)
        assert r.status == "NOT_OBSERVED", r.detail
        assert r.detail.startswith("UNVERIFIABLE:"), r.detail
    finally:
        stop(p)


def test_all_gated_is_consistent():
    # Also evidence of credential-less sends: a credentialed request would get 200 here, not CONSISTENT.
    p = run_fixture("tests/mgmt_fixture_all_gated.py", 9214)
    try:
        r = probe_management_routes("http://127.0.0.1:9214/mcp", **LOCAL)
        assert r.status == "PASS", r.detail
        assert r.detail.startswith("CONSISTENT:"), r.detail
        assert r.http_status == 401, r.http_status
    finally:
        stop(p)
