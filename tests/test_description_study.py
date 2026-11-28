import copy
import importlib.util
from pathlib import Path

from mcp_authscan import description_probe

_spec = importlib.util.spec_from_file_location(
    "description_study", Path(__file__).resolve().parents[1] / "tools" / "description_study.py")
ds = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ds)

TOOLS = [{"name": "echo", "description": "Echo the input back."}]


def _raw(urls):
    return ("\n".join(urls) + "\n").encode()


def _prober(seen):
    def probe(target):
        seen.append(target)
        return description_probe.grade(TOOLS, target)
    return probe


def _entry(urls, resolver=lambda h: True, seen=None):
    return ds.build_entry(_raw(urls), resolver=resolver, prober=_prober(seen if seen is not None else []),
                          workers=2, version="0.0.0+test", probe_set="test", now="2026-11-28T15:00:00+00:00",
                          study_id="desc-study-test")


def test_unresolvable_host_is_excluded_not_graded():
    seen = []
    e = _entry(["https://ok.example/mcp", "https://nx.invalid/mcp"], resolver=lambda h: h != "nx.invalid", seen=seen)
    assert seen == ["https://ok.example/mcp"]
    assert e["line_count"] == 2 and e["resolved_count"] == 1 and e["graded_count"] == 1
    assert e["skipped"] == [{"target": "https://nx.invalid/mcp", "host": "nx.invalid", "reason": "dns"}]
    assert e["skipped_reasons"] == {"dns": 1}
    assert [t["target"] for t in e["targets"]] == ["https://ok.example/mcp"]
    assert e["list_walk_date"] == "2026-11-09" and e["run_timestamp"].startswith("2026-11-28")
    assert "walked on 2026-11-09" in e["statement"] and "2026-11-28, 19 days later" in e["statement"]


def test_duplicate_lines_collapse_to_one_target():
    seen = []
    e = _entry(["https://host.example/mcp", " https://host.example/mcp ", "https://host.example/mcp"], seen=seen)
    assert e["line_count"] == 3 and e["target_count"] == 1
    assert seen == ["https://host.example/mcp"]


def test_study_hash_changes_when_one_row_flips():
    e = _entry(["https://a.example/mcp", "https://b.example/mcp"])
    assert ds.rows_hash(e["targets"]) == e["rows_hash"]
    flipped = copy.deepcopy(e["targets"])
    row = flipped[1]["rows"][0]
    row["status"] = "FLAGGED" if row["status"] != "FLAGGED" else "CLEAN"
    assert ds.rows_hash(flipped) != e["rows_hash"]


def test_registry_json_records_are_targets(tmp_path, monkeypatch, capsys):
    lines = [
        '{"url": "https://api.inference.sh/mcp", "namespace": "ac.inference.sh", "server_name": "ac.inference.sh/mcp", "headers": []}',
        '{"url": "https://apexai.academy/mcp", "namespace": "academy.apexai", "server_name": "academy.apexai/apex-ai-academy", "headers": [{"name": "Authorization"}]}',
        '{"namespace": "x.none", "server_name": "x.none/a", "headers": []}',
        '{not json',
    ]
    seen = []
    e = _entry(lines, seen=seen)
    assert seen == ["https://api.inference.sh/mcp", "https://apexai.academy/mcp"]
    assert e["line_count"] == 4 and e["target_count"] == 2
    assert e["skipped_reasons"] == {"no-remote": 1, "unparseable": 1}
    t = {r["target"]: r for r in e["targets"]}
    assert t["https://apexai.academy/mcp"]["server_name"] == "academy.apexai/apex-ai-academy"
    assert set(t["https://apexai.academy/mcp"]) == {"target", "host", "server_name", "rows"}
    assert t["https://api.inference.sh/mcp"]["host"] == "api.inference.sh"
    bad = tmp_path / "bad.txt"
    bad.write_text("{not json\n")
    monkeypatch.setenv("MCPAUTHSCAN_STUDY_SOURCE", str(bad))
    monkeypatch.setattr(ds, "tool_version", lambda: "0.0.0+test")
    assert ds.main(["--out", str(tmp_path / "o.json")]) == 3


def test_default_prober_scopes_egress_to_the_target_host(monkeypatch):
    from mcp_authscan import content_probe
    calls = []

    def fake_observe(endpoint, **kw):
        calls.append((endpoint, kw))
        return {"tools_items": TOOLS}
    monkeypatch.setattr(content_probe, "observe", fake_observe)
    rows = ds.default_prober("https://API.Example.com/mcp")
    assert calls == [("https://API.Example.com/mcp", {"allowed_hosts": {"api.example.com"}})]
    assert rows and all(r["status"] != "EXCLUDED" for r in rows)
