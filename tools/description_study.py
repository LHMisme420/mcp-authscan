"""Description study runner over the 9 November 2026 sample registry list.

    python tools/description_study.py [--out PATH] [--workers N]

Takes no target file argument. The target list is /home/lhmisme/sample-registry.txt
(MCPAUTHSCAN_STUDY_SOURCE overrides the path, for tests): one record per line, hosts already
deduped by the walk. A line is a JSON record {"url", "namespace", "server_name", "headers"}
(the registry fetch format) or a bare URL. Each url is kept as written, with its host and
the record's server_name. A record with no url skips as no-remote. Zero usable targets
exits 3. A line whose host will
not resolve is skipped with reason dns and never graded; the rest are probed.
"""
import argparse
import hashlib
import json
import os
import socket
import sys
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timezone
from importlib import metadata
from pathlib import Path
from urllib.parse import urlsplit

DEFAULT_SOURCE = Path("/home/lhmisme/sample-registry.txt")
LIST_WALK_DATE = "2026-11-09"  # stated by the list's owner; not derivable from the file
ROWS_SCHEME = "verdict-v4"
EVIDENCE_SCHEME = "probe-evidence-v1"


def source_path():
    return Path(os.environ.get("MCPAUTHSCAN_STUDY_SOURCE") or DEFAULT_SOURCE)


def statement(run_ts):
    run_day = run_ts[:10]
    gap = (date.fromisoformat(run_day) - date.fromisoformat(LIST_WALK_DATE)).days
    return ("The target list was walked on %s. The probes ran on %s, %d days later. "
            "Hosts that stopped resolving or answering in that gap are attrition, counted "
            "here as skipped or ungraded, not as findings." % (LIST_WALK_DATE, run_day, gap))


def _parse(line):
    """A JSON record with a url field (the registry fetch format), or a bare URL."""
    if line.startswith("{"):
        try:
            rec = json.loads(line)
        except ValueError:
            return None, "unparseable"
        if not isinstance(rec, dict):
            return None, "unparseable"
        if not isinstance(rec.get("url"), str) or not rec["url"].strip():
            return None, "no-remote"
        meta = {"server_name": rec["server_name"]} if isinstance(rec.get("server_name"), str) else {}
        return (rec["url"].strip(), meta), None
    return (line, {}), None


def targets_from(lines):
    """One target per record, url kept as written with its host; exact duplicate urls
    collapse, order kept. Plus the lines that could not be used, with reasons."""
    seen, out, bad = set(), [], []
    for n, line in enumerate(lines, 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        got, why = _parse(line)
        if got is None:
            bad.append({"line": n, "reason": why})
            continue
        url, meta = got
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        if parts.scheme not in ("http", "https") or not host:
            bad.append({"line": n, "value": url, "reason": "unparseable"})
            continue
        if url not in seen:
            seen.add(url)
            out.append((url, host, meta))
    return out, bad


def default_resolver(host):
    try:
        return bool(socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM))
    except (socket.gaierror, UnicodeError, OSError):
        return False


def default_prober(target):
    from mcp_authscan import content_probe, description_probe
    host = (urlsplit(target).hostname or "").lower()
    try:  # scoped to the target's own host, as the CLI scopes a scan (monolith ALLOWED_HOSTS)
        cobs = content_probe.observe(target, allowed_hosts={host})
    except Exception as exc:  # egress refusal or transport failure: graded as EXCLUDED
        return description_probe.grade(None, target, reason="probe error: %s" % type(exc).__name__)
    reason = next((r for r in (cobs.get("reasons") or [])
                   if r.startswith("tools/list") or r.startswith("session not established")), None)
    return description_probe.grade(cobs.get("tools_items"), target, reason=reason,
                                   prompts=cobs.get("prompts_items"),
                                   resources=cobs.get("resources_items"))


def _ser(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def rows_hash(results):
    from mcp_authscan.report_verify import probe_rows
    body = [{"target": r["target"], "rows": probe_rows(r["rows"])} for r in results]
    return hashlib.sha256(_ser({"scheme": ROWS_SCHEME, "targets": sorted(body, key=_ser)})).hexdigest()


def evidence_hash(results):
    from mcp_authscan.report_verify import evidence_hash as per_target
    body = [{"target": r["target"], "evidence_hash": per_target(r["rows"])} for r in results]
    return hashlib.sha256(_ser({"scheme": EVIDENCE_SCHEME, "targets": sorted(body, key=_ser)})).hexdigest()


def tool_version():
    return metadata.version("mcp-authscan")


def probe_set_version():
    from mcp_authscan.monolith import PROBE_SET_VERSION
    return PROBE_SET_VERSION


def _count(items, key="reason"):
    out = {}
    for i in items:
        out[i[key]] = out.get(i[key], 0) + 1
    return out


def build_entry(raw, *, resolver=default_resolver, prober=default_prober, workers=16,
                version=None, probe_set=None, now=None, study_id=None):
    started = now or datetime.now(timezone.utc).isoformat(timespec="seconds")
    lines = raw.decode("utf-8").splitlines()
    targets, skipped = targets_from(lines)
    with ThreadPoolExecutor(max_workers=workers) as ex:
        ok = list(ex.map(lambda t: resolver(t[1]), targets))
    resolved = [t for t, good in zip(targets, ok) if good]
    skipped += [{"target": u, "host": h, "reason": "dns"} for (u, h, _m), good in zip(targets, ok) if not good]
    with ThreadPoolExecutor(max_workers=workers) as ex:
        graded_rows = list(ex.map(lambda t: prober(t[0]), resolved))
    results = [dict({"target": u, "host": h}, **m, rows=rows) for (u, h, m), rows in zip(resolved, graded_rows)]
    ungraded = [{"target": r["target"], "reason": (r["rows"][0].get("limitation") or "excluded")}
                for r in results if all(row.get("status") == "EXCLUDED" for row in r["rows"])]
    run_ts = started
    return {
        "study_id": study_id or "desc-study-" + uuid.uuid4().hex[:12],
        "statement": statement(run_ts),
        "source_file": str(source_path()),
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "line_count": len(lines),
        "target_count": len(targets),
        "list_walk_date": LIST_WALK_DATE,
        "run_timestamp": run_ts,  # when the run started, before any lookup
        "entry_written_at": now or datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "tool_version": version or tool_version(),
        "probe_set_version": probe_set or probe_set_version(),
        "resolved_count": len(resolved),
        "skipped_count": len(skipped),
        "skipped_reasons": _count(skipped),
        "skipped": skipped,
        "graded_count": len(results) - len(ungraded),
        "ungraded_count": len(ungraded),
        "ungraded_reasons": _count(ungraded),
        "ungraded": ungraded,
        "rows_hash_scheme": ROWS_SCHEME,
        "rows_hash": rows_hash(results),
        "evidence_hash_scheme": EVIDENCE_SCHEME,
        "evidence_hash": evidence_hash(results),
        "targets": results,
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", default="description_study.json")
    ap.add_argument("--workers", type=int, default=16)
    a = ap.parse_args(argv)
    src = source_path()
    if not src.is_file():
        print("missing source: %s" % src, file=sys.stderr)
        return 2
    import mcp_authscan
    print("mcp-authscan package version: %s (%s)" % (tool_version(), mcp_authscan.__file__))
    entry = build_entry(src.read_bytes(), workers=a.workers)
    if not entry["target_count"]:
        print("no usable targets in %s: %s" % (src, entry["skipped_reasons"]), file=sys.stderr)
        return 3
    Path(a.out).write_text(json.dumps(entry, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    flagged = sum(1 for r in entry["targets"] for row in r["rows"] if row.get("status") == "FLAGGED")
    print("study %s: lines=%d targets=%d resolved=%d skipped=%d %s graded=%d ungraded=%d %s flagged_rows=%d"
          % (entry["study_id"], entry["line_count"], entry["target_count"], entry["resolved_count"],
             entry["skipped_count"], entry["skipped_reasons"], entry["graded_count"],
             entry["ungraded_count"], entry["ungraded_reasons"], flagged))
    print("list_walk_date=%s run_timestamp=%s probe_set=%s\n%s"
          % (entry["list_walk_date"], entry["run_timestamp"], entry["probe_set_version"], entry["statement"]))
    print("source_sha256=%s\nrows_hash=%s\nevidence_hash=%s\nwrote %s"
          % (entry["source_sha256"], entry["rows_hash"], entry["evidence_hash"], a.out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
