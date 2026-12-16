"""Controlled laboratory collection for PCAA."""

import hashlib
import json
from datetime import datetime, timezone
from urllib.parse import urlsplit

from mcp_authscan.pcaa import BoundaryObservation, assess
from mcp_authscan.mcp_session import (
    _post_jsonrpc,
    _header,
    _parse_body,
    _rpc_result,
    open_session,
)


def collect_lab(endpoint, target, control, remediate):
    """Collect read-only MCP observations in an isolated loopback lab."""

    parsed = urlsplit(endpoint)
    if (
        parsed.scheme != "http"
        or parsed.hostname != "127.0.0.1"
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path != "/mcp"
        or parsed.query
        or parsed.fragment
        or not parsed.port
    ):
        raise ValueError("Explicit loopback MCP laboratory required")

    if not target or not control or target == control:
        raise ValueError("Distinct synthetic credentials required")

    receipts = []

    def observe(phase, token, session):
        payload = {
            "jsonrpc": "2.0",
            "id": len(receipts) + 100,
            "method": "tools/list",
        }
        status = None
        digest = None
        outcome = "NOT_OBSERVED"

        try:
            status, headers, raw = _post_jsonrpc(
                endpoint,
                payload,
                token,
                session_id=session,
                allow_private=True,
                allowed_hosts={"127.0.0.1"}, follow_redirects=False,
            )
            digest = hashlib.sha256(raw).hexdigest()

            if status == 401:
                challenge = _header(headers, "WWW-Authenticate")
                if challenge and challenge.split()[0].lower() == "bearer":
                    outcome = "REFUSED"

            elif status == 200:
                msg = _parse_body(
                    raw, _header(headers, "Content-Type")
                )
                result = _rpc_result(msg, payload["id"])
                if (
                    result is not None
                    and isinstance(result.get("tools"), list)
                ):
                    outcome = "ACCEPTED"

        except Exception:
            outcome = "NOT_OBSERVED"

        receipts.append({
            "phase": phase,
            "observed_at": datetime.now(timezone.utc).isoformat(),
            "request_id": payload["id"],
            "http_status": status,
            "response_sha256": digest,
            "outcome": outcome,
        })
        return outcome

    def establish(token):
        return open_session(
            endpoint,
            token,
            allow_private=True,
            allowed_hosts={"127.0.0.1"}, follow_redirects=False,
        )

    target_session = establish(target)
    control_session = establish(control)

    if not (
        target_session.get("established")
        and control_session.get("established")
        and target_session.get("session_id")
        and control_session.get("session_id")
        and target_session["session_id"]
        != control_session["session_id"]
    ):
        raise ValueError("Distinct established lab sessions required")

    ts = target_session["session_id"]
    cs = control_session["session_id"]

    anonymous = observe("anonymous_baseline", None, ts)
    baseline = observe("target_baseline", target, ts)
    independent_before = observe("control_baseline", control, cs)

    acknowledged = False
    post = "NOT_OBSERVED"
    independent_after = "NOT_OBSERVED"

    if (
        anonymous == "REFUSED"
        and baseline == "ACCEPTED"
        and independent_before == "ACCEPTED"
    ):
        acknowledged = remediate() is True
        post = observe("target_post_remediation", target, ts)
        independent_after = observe(
            "control_post_remediation", control, cs
        )
        anonymous_after = observe(
            "anonymous_post_remediation", None, ts
        )
        if anonymous_after != "REFUSED":
            independent_after = "NOT_OBSERVED"

    result = assess(
        [BoundaryObservation(
            boundary="mcp:tools/list:existing-session",
            baseline=baseline,
            post_remediation=post,
            independent_control=independent_after,
            anonymous_baseline=anonymous,
        )],
        remediation_acknowledged=acknowledged,
    )

    return {
        "schema": "pcaa-live-lab-v1",
        "environment": "CONTROLLED_LOOPBACK",
        "assessment": result,
        "receipts": receipts,
        "observation_authenticity": "NOT_INDEPENDENTLY_VERIFIED",
        "evidence_signature": "NOT_SIGNED",
    }
