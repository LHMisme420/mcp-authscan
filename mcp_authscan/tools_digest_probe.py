from mcp_authscan.identity import USER_AGENT, client_info
import json
from urllib.request import Request

from mcp_authscan import oauth_probes_v2
from mcp_authscan.defpin import tools_digest
from mcp_authscan.mcp_session import SESSION_HEADER, open_session
from mcp_authscan.oauth_probes_v2 import (
    OAUTH_PROBE_VERSION,
    EgressRefusalError,
    _egress_guard,
)

TOOLS_DIGEST: dict = {}


def _capture_tools_digest(endpoint, token, extra_headers=None, allow_private=None, allowed_hosts=None):
    """Digest of the tools/list payload a live session returned. Provenance, not a verdict."""
    hdrs = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "Authorization": "Bearer %s" % token,
        "User-Agent": USER_AGENT,
    }
    if not token:
        hdrs.pop("Authorization", None)
    for k, v in (extra_headers or {}).items():
        if v:
            hdrs[k] = v
    has_session = any(k.lower() == "mcp-session-id" for k in hdrs)
    body = json.dumps({"jsonrpc": "2.0", "id": "digest", "method": "tools/list", "params": {}}).encode("utf-8")
    req = Request(endpoint, data=body, headers=hdrs, method="POST")
    try:
        status, resp_headers, raw = _egress_guard(req, allow_private=allow_private, allowed_hosts=allowed_hosts)
        if not (200 <= int(status) < 300):
            return {"digest": None, "http_status": status, "reason": "tools/list returned status %s" % status}
        from mcp_authscan.evidence_qualification import (
            _strict_object,
            _reject_constant,
        )

        def rejected(reason):
            return {
                "digest": None,
                "http_status": status,
                "reason": reason,
            }

        if type(status) is not int or status != 200:
            return rejected("tools/list requires HTTP 200")

        if len(raw) > 1048576:
            return rejected("tools/list exceeds evidence budget")

        def parse(value):
            return json.loads(
                value,
                object_pairs_hook=_strict_object,
                parse_constant=_reject_constant,
            )

        try:
            text = raw.decode("utf-8", "strict")

            ctype = next(
                (str(v) for k, v in resp_headers.items()
                 if str(k).lower() == "content-type"),
                "",
            ).split(";", 1)[0].strip().lower()

            if ctype == "text/event-stream":
                text = text.replace("\r\n", "\n").replace("\r", "\n")
                matching = []

                for event in text.split("\n\n")[:-1]:
                    lines = []

                    for line in event.split("\n"):
                        if line == "data":
                            lines.append("")
                        elif line.startswith("data:"):
                            value = line[5:]
                            if value.startswith(" "):
                                value = value[1:]
                            lines.append(value)

                    if not lines:
                        continue

                    candidate = parse("\n".join(lines))

                    if (
                        isinstance(candidate, dict)
                        and candidate.get("id") == "digest"
                    ):
                        matching.append(candidate)

                if len(matching) != 1:
                    return rejected(
                        "Expected exactly one correlated SSE response"
                    )

                msg = matching[0]
            else:
                msg = parse(text)

        except (ValueError, UnicodeError, RecursionError):
            return rejected("Unreadable tools/list response")

        if (
            not isinstance(msg, dict)
            or msg.get("jsonrpc") != "2.0"
            or msg.get("id") != "digest"
            or "error" in msg
            or not isinstance(msg.get("result"), dict)
        ):
            return rejected("Invalid or uncorrelated tools/list response")

        result = msg["result"]
        tools = result.get("tools")

        if not isinstance(tools, list):
            return rejected("tools/list response had no result.tools")

        if any(
            not isinstance(tool, dict)
            or not isinstance(tool.get("name"), str)
            or not tool["name"].strip()
            for tool in tools
        ):
            return rejected("Malformed tool metadata")

        names = [tool["name"] for tool in tools]

        if len(names) != len(set(names)):
            return rejected("Duplicate tool names")

        if result.get("nextCursor"):
            return rejected("Paginated tool inventory incomplete")

        return {
            "digest": tools_digest(tools),
            "tool_count": len(tools),
            "http_status": status,
            "session_header": has_session,
            "method": "tools/list",
        }
    except EgressRefusalError:
        raise
    except (TypeError, AttributeError, NameError):
        raise
    except Exception as exc:
        return {"digest": None, "reason": "tools/list not obtained: %s" % exc}


def report_payload(target, token=None, allow_private=None, allowed_hosts=None):
    """Capture the digest for the scanned endpoint. No verdict, no coverage movement."""
    if not isinstance(target, str) or not target.startswith(("http://", "https://")):
        return {"captured": False, "reason": "target is not an HTTP endpoint"}
    if allow_private is None:
        allow_private = oauth_probes_v2.ALLOW_PRIVATE_TARGETS
    session = open_session(target, token, allow_private=allow_private, allowed_hosts=allowed_hosts)
    if not session.get("established"):
        TOOLS_DIGEST.clear()
        TOOLS_DIGEST.update({
            "captured": False,
            "endpoint": target,
            "phase": "initialize",
            "reason": session.get("reason") or "session not established",
            "http_status": session.get("http_status"),
        })
        return dict(TOOLS_DIGEST)
    captured = _capture_tools_digest(target, token, {SESSION_HEADER: session["session_id"]},
                                     allow_private=allow_private, allowed_hosts=allowed_hosts)
    TOOLS_DIGEST.clear()
    TOOLS_DIGEST.update({
        "captured": captured.get("digest") is not None,
        "endpoint": target,
        "digest": captured.get("digest"),
        "tool_count": captured.get("tool_count"),
        "http_status": captured.get("http_status"),
        "unauthenticated_session": not token,
        "session_established": True,
        "protocol_version": session.get("protocol_version"),
        "server_name": session.get("server_name"),
        "server_version": session.get("server_version"),
    })
    if captured.get("reason"):
        TOOLS_DIGEST["reason"] = captured["reason"]
    return dict(TOOLS_DIGEST)
