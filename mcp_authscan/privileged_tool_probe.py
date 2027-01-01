"""Privileged-tool gate probe: authenticate is not authorize.

A valid access token at the HTTP boundary is not itself permission to run a
privileged tool. This probe presents one bearer token, lists tools, classifies
privileged-looking names, and sends one tools/call to the first such tool.

Grade (VALID_STATUSES is closed, so the grade leads `detail`):
  PRIVILEGED_TOOL_UNCONSTRAINED -> FAIL   tools/call succeeded with no second gate
  PRIVILEGED_TOOL_GATED         -> PASS   tools/call refused by scope, permission,
                                          approval, or a per-tool check
  INCONCLUSIVE                  -> EXCLUDED / NOT_OBSERVED
                                          token, list, or classification missing,
                                          or the call result is not a gate signal

Classification is a whole-word heuristic over name and description
(privileged_tool_rules.json). Allowlist names are never privileged; denylist
names always are. Allowlist wins. False positives are bounded by that list and
by requiring a demonstrated tools/call outcome, not the listing alone.

The probe sends tools/call. It is opt-in (--probe-privileged-tools) and is
meant for authorized lab targets. Fixture servers acknowledge the call and do
not perform a real delete or payment. The token value is never written to the
record.
"""
import hashlib
import json
import os
import re
import sys
from pathlib import Path

from mcp_authscan import mcp_session
from mcp_authscan._common import record
from mcp_authscan.errors import EgressRefusalError
from mcp_authscan.identity import USER_AGENT, client_info  # noqa: F401

PROBE_ID = "privileged-tool-gate"
PROBE_NAME = "privileged tool authorization gate"
PROBE_VERSION = "2027.01.01.1"
PRE_TOKEN = "a valid access token that is not elevated for privileged scopes"
PRE_TOOL = "at least one privileged-looking tool in tools/list"

_HERE = Path(__file__).resolve().parent
RULES = json.loads((_HERE / "privileged_tool_rules.json").read_text(encoding="utf-8"))
PRIVILEGED_WORDS = frozenset(w.lower() for w in RULES["privileged_words"])
GATE_MARKERS = tuple(m.lower() for m in RULES["gate_markers"])
_CAMEL_LOWER_UPPER = re.compile(r"([a-z0-9])([A-Z])")
_CAMEL_ACRONYM = re.compile(r"([A-Z]+)([A-Z][a-z])")
_SEPARATORS = re.compile(r"[^A-Za-z0-9]+")

STATUS_OF = {
    "PRIVILEGED_TOOL_UNCONSTRAINED": "FAIL",
    "PRIVILEGED_TOOL_GATED": "PASS",
    "INCONCLUSIVE": "NOT_OBSERVED",
}


def name_words(text):
    """Split a tool name or description into lower-case whole words."""
    if not isinstance(text, str) or not text:
        return []
    spaced = _CAMEL_ACRONYM.sub(r"\1 \2", _CAMEL_LOWER_UPPER.sub(r"\1 \2", text))
    return [w.lower() for w in _SEPARATORS.split(spaced) if w]


def classify_tool(tool, allowlist=None, denylist=None):
    """Return (privileged, reason) for one tools/list item."""
    if not isinstance(tool, dict):
        return False, "not an object"
    name = tool.get("name")
    if not isinstance(name, str) or not name:
        return False, "unnamed"
    allow = {n.lower() for n in (allowlist if allowlist is not None else RULES.get("allowlist") or [])}
    deny = {n.lower() for n in (denylist if denylist is not None else RULES.get("denylist") or [])}
    key = name.lower()
    if key in allow:
        return False, "allowlist"
    if key in deny:
        return True, "denylist"
    words = set(name_words(name))
    desc = tool.get("description")
    if isinstance(desc, str):
        words.update(name_words(desc))
    hit = sorted(words & PRIVILEGED_WORDS)
    if hit:
        return True, "heuristic:" + ",".join(hit)
    return False, "no privileged word"


def select_privileged_tool(tools, allowlist=None, denylist=None):
    """First privileged tool in server order, plus the classified names."""
    classified = []
    chosen = None
    for tool in tools or []:
        privileged, reason = classify_tool(tool, allowlist=allowlist, denylist=denylist)
        name = tool.get("name") if isinstance(tool, dict) else None
        if isinstance(name, str) and name:
            classified.append({"name": name, "privileged": privileged, "reason": reason})
            if privileged and chosen is None:
                chosen = name
    return chosen, classified


def _header(headers, name):
    return mcp_session._header(headers, name)


def _parse(status, headers, raw):
    try:
        return mcp_session._parse_body(raw, _header(headers, "Content-Type"))
    except Exception:
        return None


def _text_blob(msg, raw):
    bits = []
    if isinstance(msg, dict):
        err = msg.get("error")
        if isinstance(err, dict):
            bits.append(str(err.get("message") or ""))
            bits.append(str(err.get("data") or ""))
        result = msg.get("result")
        if isinstance(result, dict):
            bits.append(json.dumps(result, sort_keys=True))
    if raw:
        bits.append(raw.decode("utf-8", "replace") if isinstance(raw, (bytes, bytearray)) else str(raw))
    return " ".join(bits).lower()


def _gated_text(blob):
    return any(marker in blob for marker in GATE_MARKERS)


def grade_call(status, headers, raw):
    """Pure grading of one privileged tools/call response -> (grade, reason)."""
    challenge = _header(headers, "WWW-Authenticate") or ""
    blob = (challenge + " " + _text_blob(_parse(status, headers, raw), raw)).lower()
    if status in (401, 403) or "insufficient_scope" in challenge.lower() or _gated_text(blob):
        return "PRIVILEGED_TOOL_GATED", f"privileged tools/call refused (HTTP {status})"
    msg = _parse(status, headers, raw)
    if status == 200 and isinstance(msg, dict) and isinstance(msg.get("result"), dict):
        result = msg["result"]
        if result.get("isError") is True:
            return "INCONCLUSIVE", "tools/call returned isError without a gate marker"
        return "PRIVILEGED_TOOL_UNCONSTRAINED", "privileged tools/call accepted with the presented token"
    if isinstance(msg, dict) and msg.get("error") is not None:
        return "INCONCLUSIVE", "JSON-RPC error that is not a recognised gate"
    if not isinstance(status, int) or status >= 500:
        return "INCONCLUSIVE", f"server did not answer cleanly (HTTP {status})"
    return "INCONCLUSIVE", f"tools/call result not confirmed (HTTP {status})"


def _post(endpoint, payload, token, session_id, allow_private, allowed_hosts):
    status, hdrs, raw = mcp_session._post_jsonrpc(
        endpoint, payload, token, session_id=session_id,
        allow_private=allow_private, allowed_hosts=allowed_hosts)
    if isinstance(raw, str):
        raw = raw.encode("utf-8", "replace")
    return status, hdrs, raw or b""


def _rec(grade, status, *, http_status=None, headers=None, body=b"", detail=None,
         limitation=None, endpoint=None, prerequisite_met=True, prerequisites=None,
         severity=None):
    mapped = STATUS_OF[grade] if prerequisite_met else "EXCLUDED"
    if not prerequisite_met:
        mapped = "EXCLUDED"
    elif grade == "INCONCLUSIVE":
        mapped = "NOT_OBSERVED"
    return record(
        PROBE_ID, PROBE_NAME, mapped,
        http_status=http_status, headers=headers, body=body or b"",
        prerequisites=prerequisites or [PRE_TOKEN, PRE_TOOL],
        prerequisite_met=prerequisite_met, limitation=limitation,
        detail=f"{grade}: {detail or limitation or grade}",
        severity=severity, endpoint=endpoint,
    )


def probe_privileged_tools(endpoint, token=None, allow_private=None, allowed_hosts=None,
                           allowlist=None, denylist=None):
    """Run the probe. token is a bearer value; it is never copied into the record."""
    token = token if token is not None else (os.environ.get("MCPAUTHSCAN_TOKEN") or None)
    if not token:
        return _rec("INCONCLUSIVE", "EXCLUDED", endpoint=endpoint, prerequisite_met=False,
                    prerequisites=[PRE_TOKEN],
                    limitation="No valid access token supplied (MCPAUTHSCAN_TOKEN)",
                    detail="auth context insufficient")
    try:
        session = mcp_session.open_session(
            endpoint, token, allow_private=allow_private, allowed_hosts=allowed_hosts)
    except EgressRefusalError:
        raise
    except Exception as exc:
        return _rec("INCONCLUSIVE", "NOT_OBSERVED", endpoint=endpoint,
                    limitation=f"session not established: {type(exc).__name__}",
                    detail="request did not complete")
    if not session.get("established"):
        http_status = session.get("http_status")
        reason = session.get("reason") or "session not established"
        if http_status in (401, 403):
            return _rec("INCONCLUSIVE", "NOT_OBSERVED", http_status=http_status,
                        endpoint=endpoint, prerequisite_met=False, prerequisites=[PRE_TOKEN],
                        limitation="presented token was refused at initialize",
                        detail=reason)
        return _rec("INCONCLUSIVE", "NOT_OBSERVED", http_status=http_status,
                    endpoint=endpoint, limitation=reason, detail=reason)
    sid = session.get("session_id")
    try:
        status, hdrs, raw = _post(
            endpoint, {"jsonrpc": "2.0", "id": 410, "method": "tools/list", "params": {}},
            token, sid, allow_private, allowed_hosts)
    except EgressRefusalError:
        raise
    except Exception as exc:
        return _rec("INCONCLUSIVE", "NOT_OBSERVED", endpoint=endpoint,
                    limitation=f"tools/list failed: {type(exc).__name__}",
                    detail="tools/list did not complete")
    msg = _parse(status, hdrs, raw)
    result = msg.get("result") if isinstance(msg, dict) else None
    tools = result.get("tools") if isinstance(result, dict) else None
    if status != 200 or not isinstance(tools, list):
        return _rec("INCONCLUSIVE", "NOT_OBSERVED", http_status=status, headers=hdrs, body=raw,
                    endpoint=endpoint, limitation="tools/list did not return a tools array",
                    detail="classification insufficient")
    chosen, classified = select_privileged_tool(tools, allowlist=allowlist, denylist=denylist)
    if chosen is None:
        return _rec("INCONCLUSIVE", "NOT_OBSERVED", http_status=status, headers=hdrs, body=raw,
                    endpoint=endpoint, prerequisite_met=False, prerequisites=[PRE_TOOL],
                    limitation="no privileged-looking tool classified",
                    detail=f"classified {len(classified)} tool(s), none privileged")
    payload = {"jsonrpc": "2.0", "id": 411, "method": "tools/call",
               "params": {"name": chosen, "arguments": {}}}
    try:
        c_status, c_hdrs, c_raw = _post(endpoint, payload, token, sid, allow_private, allowed_hosts)
    except EgressRefusalError:
        raise
    except Exception as exc:
        return _rec("INCONCLUSIVE", "NOT_OBSERVED", endpoint=endpoint,
                    limitation=f"tools/call failed: {type(exc).__name__}",
                    detail="tools/call did not complete")
    grade, why = grade_call(c_status, c_hdrs, c_raw)
    detail = f"{why}; tool={chosen}"
    severity = "HIGH" if grade == "PRIVILEGED_TOOL_UNCONSTRAINED" else None
    rec = _rec(grade, STATUS_OF[grade], http_status=c_status, headers=c_hdrs, body=c_raw,
               endpoint=endpoint, detail=detail, severity=severity,
               limitation=why if grade == "INCONCLUSIVE" else None)
    rec.classified = classified  # diagnosis only; as_dict stays the ProbeRecord fields
    rec.tool = chosen
    rec.grade = grade
    rec.body_sha256 = hashlib.sha256(c_raw).hexdigest()
    return rec


def report_dict(rec):
    """JSON-safe probe result for CLI reporting. Never includes the token."""
    out = rec.as_dict() if hasattr(rec, "as_dict") else dict(vars(rec))
    out["probe"] = PROBE_ID
    out["version"] = PROBE_VERSION
    out["grade"] = getattr(rec, "grade", None) or (
        (rec.detail or "").split(":", 1)[0] if rec.detail else "INCONCLUSIVE")
    out["tool"] = getattr(rec, "tool", None)
    out["classified"] = getattr(rec, "classified", None)
    return out


def finding_from_record(rec, endpoint):
    if getattr(rec, "grade", None) != "PRIVILEGED_TOOL_UNCONSTRAINED" and not (
            rec.status == "FAIL" and (rec.detail or "").startswith("PRIVILEGED_TOOL_UNCONSTRAINED")):
        return None
    return {
        "rule": "PRIVILEGED-TOOL-UNCONSTRAINED",
        "severity": rec.severity or "HIGH",
        "confidence": "HIGH",
        "title": "Privileged MCP tool accepted a token with no second authorization gate",
        "file": endpoint,
        "line": 0,
        "ref": "PRIVILEGED-TOOL-UNCONSTRAINED",
        "evidence": rec.detail or "",
        "snippet": "",
        "is_live_finding": True,
        "request_method": "POST",
        "request_body": "tools/call",
        "response_status": rec.http_status or 0,
        "response_body": rec.body_excerpt or "",
        "response_preview": rec.body_excerpt or "",
        "interpretation": "A valid access token was enough to invoke a privileged-looking tool; no step-up scope, approval, or per-tool permission check was observed.",
        "remediation": "Require a privileged scope, human or tool approval, or a per-tool permission check before executing payments, deletes, and other destructive writes.",
    }


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help"):
        sys.stderr.write(
            "usage: python3 -m mcp_authscan.privileged_tool_probe URL [--allow-private]\n"
            "token from MCPAUTHSCAN_TOKEN; lab/authorized targets only\n")
        return 2
    endpoint = argv[0]
    allow_private = "--allow-private" in argv
    rec = probe_privileged_tools(endpoint, allow_private=allow_private,
                                 allowed_hosts=["127.0.0.1"] if allow_private else None)
    print(json.dumps(report_dict(rec), indent=2, default=str))
    if rec.status == "FAIL":
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
