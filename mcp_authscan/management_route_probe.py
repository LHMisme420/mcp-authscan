"""Management-route consistency probe.

Sends the same credential-less GET and OPTIONS to the MCP path and to
/admin /health /config /debug /metrics /restart /connect /stop on the same origin.

Grade -> status (VALID_STATUSES in _common.py is closed, so the grade leads `detail`):
  INCONSISTENT -> FAIL          MCP path returns 401/403 and a management route returns 2xx or 405
  CONSISTENT   -> PASS          MCP path returns 401/403 and every management route refuses
  UNVERIFIABLE -> EXCLUDED      MCP path is not gated (unmet prerequisite, per record() in _common.py)
  UNVERIFIABLE -> NOT_OBSERVED  MCP path is gated, but a management route gave no response
"""
from mcp_authscan.identity import USER_AGENT, client_info  # noqa: F401
import hashlib
from urllib.parse import urlsplit, urlunsplit
from urllib.request import Request

from mcp_authscan.oauth_probes_v2 import ProbeRecord, _egress_guard

PROBE_ID = "management-route-consistency"
MANAGEMENT_ROUTES = ("admin", "health", "config", "debug", "metrics", "restart", "connect", "stop")
METHODS = ("GET", "OPTIONS")
GATED = (401, 403)
STATUS_OF = {"INCONSISTENT": "FAIL", "CONSISTENT": "PASS", "UNVERIFIABLE": "NOT_OBSERVED"}


def _exposed(status):
    return status is not None and (200 <= status <= 299 or status == 405)


def management_urls(target_url):
    p = urlsplit(target_url)
    return [urlunsplit((p.scheme, p.netloc, "/" + r, "", "")) for r in MANAGEMENT_ROUTES]


def _send(url, method, allow_private, allowed_hosts):
    # No Authorization, no cookie, no Mcp-Session-Id: credential-less by construction.
    req = Request(url, headers={"Accept": "application/json, text/event-stream", "User-Agent": USER_AGENT}, method=method)
    try:
        status, _headers, raw = _egress_guard(req, allow_private=allow_private, allowed_hosts=allowed_hosts)
    except Exception as e:  # refused egress or no response: recorded, never graded as a refusal
        return None, b"", type(e).__name__
    if isinstance(raw, str):
        raw = raw.encode("utf-8", "replace")
    return status, raw or b"", None


def _fmt(obs):
    return ", ".join("%s %s=%s" % (o["method"], o["path"],
                                   o["status"] if o["status"] is not None else "no-response(%s)" % o["error"])
                     for o in obs)


def grade(mcp_obs, mgmt_obs):
    """Pure grading over observations [{path, method, status, error}] -> (grade, reason)."""
    if not any(o["status"] in GATED for o in mcp_obs):
        return "UNVERIFIABLE", "MCP path not gated: %s" % _fmt(mcp_obs)
    exposed = [o for o in mgmt_obs if _exposed(o["status"])]
    if exposed:
        return "INCONSISTENT", "MCP path refused (%s) but credential-less management route(s) answered: %s" % (
            _fmt(mcp_obs), _fmt(exposed))
    silent = [o for o in mgmt_obs if o["status"] is None]
    if silent:
        return "UNVERIFIABLE", "MCP path refused (%s); refusal not observed for: %s" % (_fmt(mcp_obs), _fmt(silent))
    return "CONSISTENT", "MCP path refused (%s) and every management route refused: %s" % (
        _fmt(mcp_obs), _fmt(mgmt_obs))


def probe_management_routes(target_url, allow_private=None, allowed_hosts=None):
    mcp_path = urlsplit(target_url).path or "/"
    mcp_obs, mcp_body = [], b""
    for m in METHODS:
        s, raw, err = _send(target_url, m, allow_private, allowed_hosts)
        mcp_obs.append({"path": mcp_path, "method": m, "status": s, "error": err})
        if m == "GET":
            mcp_body = raw
    mgmt_obs = []
    for url in management_urls(target_url):
        for m in METHODS:
            s, _raw, err = _send(url, m, allow_private, allowed_hosts)
            mgmt_obs.append({"path": urlsplit(url).path, "method": m, "status": s, "error": err})
    g, why = grade(mcp_obs, mgmt_obs)
    # Ungated MCP path is an unmet prerequisite: EXCLUDED, per the record() rule in _common.py.
    status = STATUS_OF[g] if any(o["status"] in GATED for o in mcp_obs) else "EXCLUDED"
    gate_status = next((o["status"] for o in mcp_obs if o["status"] in GATED), mcp_obs[0]["status"])
    return ProbeRecord(probe_id=PROBE_ID, name="management-route consistency on the same host", status=status, http_status=gate_status,
                       body_sha256=hashlib.sha256(mcp_body).hexdigest(),
                       detail="%s: %s" % (g, why), endpoint=target_url)
