import mcp_authscan.target_probes as tp
from tests.test_management_route_probe import run_fixture, stop


def _boom(*a, **k):
    raise RuntimeError("stubbed out for this test")


def test_run_target_probes_includes_management_route_record(monkeypatch):
    monkeypatch.setattr(tp, "cors_probe", _boom)
    monkeypatch.setattr(tp, "rate_limit_probe", _boom)
    monkeypatch.setattr(tp, "altprobe", _boom)
    p = run_fixture("tests/mgmt_fixture_mcp_only.py", 9215)
    try:
        records, _findings = tp.run_target_probes("http://127.0.0.1:9215/mcp",
                                                  allowed_hosts=["127.0.0.1"], allow_private=True)
    finally:
        stop(p)
    mgmt = [r for r in records if r.probe_id == "management-route-consistency"]
    assert len(mgmt) == 1, [r.probe_id for r in records]
    assert mgmt[0].status == "FAIL", mgmt[0].detail
    assert mgmt[0].detail.startswith("INCONSISTENT:"), mgmt[0].detail


def test_probe_exception_does_not_break_scan(monkeypatch):
    monkeypatch.setattr(tp, "cors_probe", _boom)
    monkeypatch.setattr(tp, "rate_limit_probe", _boom)
    monkeypatch.setattr(tp, "altprobe", _boom)
    import mcp_authscan.management_route_probe as mrp
    monkeypatch.setattr(mrp, "probe_management_routes", _boom)
    records, _ = tp.run_target_probes("http://127.0.0.1:1/mcp", allowed_hosts=["127.0.0.1"], allow_private=True)
    mgmt = [r for r in records if r.probe_id == "management-route-consistency"]
    assert len(mgmt) == 1 and mgmt[0].status != "FAIL", [(r.probe_id, r.status) for r in records]
