"""1.1.55: resource identity canonicalisation, second-host authorization server scope,
client registration off by default. Local fixture only (fixture_oauth.py AS_HOST)."""
import json
import socket
from urllib.request import urlopen

import pytest

import mcp_authscan.monolith as monolith
from mcp_authscan import oauth_probes_v2 as probes
from tests.test_probes_pkce_redirect import fixture

AS_HOST = "as.fixture.test"


@pytest.fixture(autouse=True)
def scope(monkeypatch):
    monkeypatch.setattr(monolith, "ALLOW_PRIVATE_TARGETS", True, raising=False)
    monkeypatch.setattr(probes, "ALLOW_PRIVATE_TARGETS", True, raising=False)
    monkeypatch.setattr(monolith, "ALLOWED_HOSTS", {"127.0.0.1"})
    for k in ("MCPAUTHSCAN_CLIENT_ID", "MCPAUTHSCAN_CLIENT_SECRET", "MCPAUTHSCAN_REDIRECT_URI"):
        monkeypatch.delenv(k, raising=False)
    real = socket.getaddrinfo

    def fake(host, *a, **k):  # the second host is loopback under another name
        return real("127.0.0.1" if host == AS_HOST else host, *a, **k)
    monkeypatch.setattr(socket, "getaddrinfo", fake)


def _clients(base):
    with urlopen(base + "/_clients", timeout=5) as r:
        return json.loads(r.read())


# 1. Resource identity
@pytest.mark.parametrize("resource,mcp_url", [
    ("https://mcp.example.com", "https://mcp.example.com/"),
    ("HTTPS://MCP.Example.COM:443", "https://mcp.example.com/"),
    ("http://mcp.example.com:80/", "http://mcp.example.com"),
])
def test_resource_identity_bare_host_equals_trailing_slash(resource, mcp_url):
    rec = probes.probe_resource_binding({"resource": resource}, mcp_url)
    assert rec.status == "PASS", rec.detail


def test_resource_identity_still_fails_on_a_different_path():
    rec = probes.probe_resource_binding({"resource": "https://mcp.example.com/a"}, "https://mcp.example.com/b")
    assert rec.status == "FAIL"


# 2. Authorization server on a second host
def test_second_host_authorization_server_in_scope_runs_probes(monkeypatch):
    # main() writes the authorised set once at startup (target + --allow-host); mirror that here
    monkeypatch.setattr(monolith, "ALLOWED_HOSTS", {"127.0.0.1", AS_HOST})
    with fixture(AS_HOST=AS_HOST, REGISTRATION="fail") as base:
        _, _, _, info, (records, _) = monolith.scan_live_server(
            base + "/mcp", allowed_hosts={"127.0.0.1", AS_HOST}, allow_private=True)
    ran = [r for r in records if getattr(r, "server", "").startswith("http://%s:" % AS_HOST)]
    assert {r.name for r in ran} >= {"issuer-identity", "token-cache-control", "jwks-keys", "client-auth"}, records


def test_second_host_authorization_server_out_of_scope_is_one_named_exclusion():
    with fixture(AS_HOST=AS_HOST) as base:
        _, _, _, info, (records, _) = monolith.scan_live_server(
            base + "/mcp", allowed_hosts={"127.0.0.1"}, allow_private=True)
    excluded = [r for r in records if r.status == "EXCLUDED" and r.probe_class == "authserver"]
    assert len(excluded) == 1, [(r.name, r.limitation) for r in excluded]
    import hashlib
    masked = "host#" + hashlib.sha256(AS_HOST.encode()).hexdigest()[:8]
    assert masked in excluded[0].limitation
    assert AS_HOST not in excluded[0].limitation
    assert "--allow-host <redacted>" in excluded[0].limitation
    assert not [r for r in records if AS_HOST in (getattr(r, "server", "") or "")]
    assert AS_HOST not in monolith.ALLOWED_HOSTS


# 3. Client registration
def test_default_run_registers_no_client():
    with fixture() as base:
        probes.run_oauth_assessment(base, None, base + "/mcp")
        st = _clients(base)
    assert st["registered"] == [] and st["deleted"] == []
    entry = probes.CLIENT_REPORTS[-1]
    assert entry["client_registered"] is False
    assert "--register-client" in entry["registration"]


def test_register_client_flag_registers_and_records_removal(monkeypatch):
    monkeypatch.setattr(probes, "REGISTER_CLIENT", True)
    with fixture(CLIENT_DELETE="ok") as base:
        probes.run_oauth_assessment(base, None, base + "/mcp")
        st = _clients(base)
    entry = probes.CLIENT_REPORTS[-1]
    assert entry["client_registered"] is True
    assert st["deleted"] == [entry["registered_client_id"]]
    assert entry["client_deleted"] is True and entry["client_removal"].startswith("deleted:")


def test_cli_registers_only_with_the_flag():
    import os, subprocess, sys
    from tests.test_probes_pkce_redirect import ROOT

    def _cli(base, *extra):
        env = {k: v for k, v in os.environ.items() if not k.startswith("MCPAUTHSCAN_")}
        return subprocess.run(
            [sys.executable, "-c", "import sys; from mcp_authscan.cli_wrapper import main; sys.exit(main())",
             base + "/mcp", "--allow-private", "--authorized-by", "X", "--auth-basis", "x",
             "--contact", "x@x.com", *extra], cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=60)
    with fixture() as base:
        _cli(base)
        before = _clients(base)["registered"]
        _cli(base, "--register-client")
        after = _clients(base)["registered"]
    assert before == [] and len(after) == 1


def test_excluded_second_host_row_and_unchanged_set_regression_1_1_55():
    before = set(monolith.ALLOWED_HOSTS)
    with fixture(AS_HOST=AS_HOST) as base:
        _, _, _, info, (records, _) = monolith.scan_live_server(base + "/mcp", allow_private=True)
    assert monolith.ALLOWED_HOSTS == before
    assert AS_HOST in (info or {}).get("discovered_hosts", [])          # recorded in discovery_info only
    rows = [r for r in records if r.status == "EXCLUDED" and r.name == "authorization-server-scope"]
    import hashlib
    masked = "host#" + hashlib.sha256(AS_HOST.encode()).hexdigest()[:8]
    assert len(rows) == 1
    assert masked in rows[0].limitation
    assert AS_HOST not in rows[0].limitation
    assert "--allow-host <redacted>" in rows[0].limitation


def test_scan_never_writes_the_authorised_set(monkeypatch):
    # The one path where a write inside scan_live_server could widen ALLOWED_HOSTS: a caller's
    # allowed_hosts naming a host that main() did not authorise at startup.
    monkeypatch.setattr(monolith, "ALLOWED_HOSTS", {"127.0.0.1"})
    with fixture(AS_HOST=AS_HOST, REGISTRATION="fail") as base:
        monolith.scan_live_server(base + "/mcp", allowed_hosts={"127.0.0.1", AS_HOST}, allow_private=True)
    assert monolith.ALLOWED_HOSTS == {"127.0.0.1"}
