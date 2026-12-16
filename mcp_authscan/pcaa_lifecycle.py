"""Controlled PCAA lifecycle assessment."""

import hashlib
import json
from datetime import datetime, timezone
from urllib.parse import urlsplit

from mcp_authscan.pcaa import BoundaryObservation, assess
from mcp_authscan.mcp_session import (
    _post_jsonrpc, _header, _parse_body, _rpc_result,
    PROTOCOL_VERSION, client_info,
)

SCHEMA = "pcaa-lifecycle-lab-v2"

PHASES = (
    "target_initialize",
    "target_initialized",
    "control_initialize",
    "control_initialized",
    "anonymous_baseline",
    "target_baseline",
    "control_baseline",
    "anonymous_initialize_baseline",
    "target_existing_after",
    "control_existing_after",
    "anonymous_after",
    "target_fresh_after",
    "control_fresh_after",
    "anonymous_initialize_after",
    "target_fresh_initialized",
    "target_fresh_tools",
    "control_fresh_initialized",
    "control_fresh_tools",
)


def classify(row):
    status = row["status"]
    kind = row["kind"]
    evidence = row["evidence"]

    if status == 401 and evidence.get("bearer_challenge") is True:
        return "REFUSED"

    if kind == "notification":
        return "ACCEPTED" if status == 202 else "NOT_OBSERVED"

    if status != 200:
        return "NOT_OBSERVED"

    if evidence.get("matching_rpc") is not True:
        return "NOT_OBSERVED"

    if kind == "initialize":
        if (
            evidence.get("protocol") == PROTOCOL_VERSION
            and evidence.get("valid_server") is True
            and evidence.get("valid_capabilities") is True
        ):
            return "ACCEPTED"

    if kind == "tools/list":
        if evidence.get("tools_array") is True:
            return "ACCEPTED"

    return "NOT_OBSERVED"


def collect(endpoint, target, control, remediate):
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
        raise ValueError("Controlled loopback laboratory required")

    if not target or not control or target == control:
        raise ValueError("Distinct synthetic credentials required")

    receipts = []

    def request(phase, kind, token, session=None, send=True):
        rid = len(receipts) + 1
        payload = {"jsonrpc": "2.0"}

        if kind == "notification":
            payload["method"] = "notifications/initialized"
        else:
            payload.update(id=rid, method=kind)

        if kind == "initialize":
            payload["params"] = {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": client_info(),
            }

        row = {
            "phase": phase,
            "kind": kind,
            "sequence": rid,
            "status": None,
            "response_sha256": None,
            "evidence": {},
        }

        sid = None

        if not send:
            row["observed_at"] = datetime.now(timezone.utc).isoformat()
            row["outcome"] = "NOT_OBSERVED"
            receipts.append(row)
            return "NOT_OBSERVED", None

        try:
            status, headers, raw = _post_jsonrpc(
                endpoint, payload, token,
                session_id=session,
                allow_private=True,
                allowed_hosts={"127.0.0.1"}, follow_redirects=False,
                protocol_version=(None if kind == "initialize"
                                  else PROTOCOL_VERSION),
            )

            row["status"] = status
            row["response_sha256"] = hashlib.sha256(raw).hexdigest()

            challenge = _header(headers, "WWW-Authenticate") or ""
            row["evidence"]["bearer_challenge"] = (
                bool(challenge.split())
                and challenge.split()[0].lower() == "bearer"
            )

            if status == 200 and kind != "notification":
                msg = _parse_body(
                    raw, _header(headers, "Content-Type")
                )
                result = _rpc_result(msg, rid)
                row["evidence"]["matching_rpc"] = result is not None

                if result is not None:
                    if kind == "initialize":
                        server = result.get("serverInfo")
                        row["evidence"].update(
                            protocol=(
                                PROTOCOL_VERSION
                                if result.get("protocolVersion")
                                == PROTOCOL_VERSION else None
                            ),
                            valid_server=(
                                isinstance(server, dict)
                                and isinstance(server.get("name"), str)
                                and bool(server["name"])
                                and isinstance(server.get("version"), str)
                                and bool(server["version"])
                            ),
                            valid_capabilities=isinstance(
                                result.get("capabilities"), dict
                            ),
                        )
                        sid = _header(headers, "Mcp-Session-Id")

                    elif kind == "tools/list":
                        row["evidence"]["tools_array"] = isinstance(
                            result.get("tools"), list
                        )

        except Exception:
            pass

        row["observed_at"] = datetime.now(timezone.utc).isoformat()
        row["outcome"] = classify(row)
        receipts.append(row)

        return row["outcome"], sid

    ti, ts = request("target_initialize", "initialize", target)
    if ti != "ACCEPTED" or not ts:
        raise ValueError("Target baseline initialization failed")

    tn, _ = request(
        "target_initialized", "notification", target, ts
    )

    ci, cs = request("control_initialize", "initialize", control)
    if ci != "ACCEPTED" or not cs or cs == ts:
        raise ValueError("Independent session establishment failed")

    cn, _ = request(
        "control_initialized", "notification", control, cs
    )

    anonymous, _ = request(
        "anonymous_baseline", "tools/list", None, ts
    )
    baseline, _ = request(
        "target_baseline", "tools/list", target, ts
    )
    independent, _ = request(
        "control_baseline", "tools/list", control, cs
    )

    if (
        tn != "ACCEPTED"
        or cn != "ACCEPTED"
        or anonymous != "REFUSED"
        or baseline != "ACCEPTED"
        or independent != "ACCEPTED"
    ):
        raise ValueError("Invalid baseline controls")

    ai, _ = request(
        "anonymous_initialize_baseline", "initialize", None
    )
    if ai != "REFUSED":
        raise ValueError("Invalid anonymous initialization control")

    acknowledged = remediate() is True

    request("target_existing_after", "tools/list", target, ts)
    request("control_existing_after", "tools/list", control, cs)
    request("anonymous_after", "tools/list", None, ts)
    tfi, tfs = request(
        "target_fresh_after", "initialize", target
    )
    cfi, cfs = request(
        "control_fresh_after", "initialize", control
    )
    request("anonymous_initialize_after", "initialize", None)

    tfn, _ = request(
        "target_fresh_initialized", "notification", target, tfs,
        send=tfi == "ACCEPTED" and bool(tfs)
        and tfs not in (ts, cs, cfs),
    )
    request(
        "target_fresh_tools", "tools/list", target, tfs,
        send=tfn == "ACCEPTED",
    )

    cfn, _ = request(
        "control_fresh_initialized", "notification", control, cfs,
        send=cfi == "ACCEPTED" and bool(cfs)
        and cfs not in (ts, cs, tfs),
    )
    request(
        "control_fresh_tools", "tools/list", control, cfs,
        send=cfn == "ACCEPTED",
    )

    record = {
        "schema": SCHEMA,
        "environment": "CONTROLLED_LOOPBACK",
        "remediation_acknowledged": acknowledged,
        "receipts": receipts,
        "observation_authenticity": "NOT_INDEPENDENTLY_VERIFIED",
    }

    record["assessment"] = recompute(record)
    return record


def recompute(record):
    if record["schema"] != SCHEMA:
        raise ValueError("Unsupported lifecycle schema")

    if record["environment"] != "CONTROLLED_LOOPBACK":
        raise ValueError("Unsupported environment")

    if record["observation_authenticity"] != (
        "NOT_INDEPENDENTLY_VERIFIED"
    ):
        raise ValueError("Unsupported authenticity claim")

    acknowledged = record["remediation_acknowledged"]
    if type(acknowledged) is not bool:
        raise ValueError("Invalid remediation acknowledgment")

    receipts = record["receipts"]

    if len(receipts) != len(PHASES):
        raise ValueError("Incomplete lifecycle")

    outcomes = {}
    previous = None

    for index, (phase, row) in enumerate(zip(PHASES, receipts), 1):
        if set(row) != {
            "phase", "kind", "sequence", "status",
            "response_sha256", "evidence",
            "observed_at", "outcome",
        }:
            raise ValueError("Unexpected receipt fields")

        evidence = row["evidence"]
        if not isinstance(evidence, dict):
            raise ValueError("Invalid evidence")

        allowed = {
            "bearer_challenge", "matching_rpc",
            "valid_server", "valid_capabilities",
            "tools_array", "protocol",
        }
        if set(evidence) - allowed:
            raise ValueError("Unexpected evidence fields")

        for key, value in evidence.items():
            if key == "protocol":
                if value not in (None, PROTOCOL_VERSION):
                    raise ValueError("Invalid protocol evidence")
            elif type(value) is not bool:
                raise ValueError("Invalid evidence predicate")

        if row["status"] is None and (
            row["response_sha256"] is not None or evidence
        ):
            raise ValueError("Evidence without HTTP observation")

        if type(row["sequence"]) is not int:
            raise ValueError("Invalid sequence type")

        if row["phase"] != phase or row["sequence"] != index:
            raise ValueError("Invalid receipt sequence")

        expected_kind = (
            "notification" if phase.endswith("_initialized")
            else "initialize" if (
                phase.endswith("_initialize")
                or phase.endswith("_fresh_after")
                or phase.startswith("anonymous_initialize_")
            )
            else "tools/list"
        )

        if row["kind"] != expected_kind:
            raise ValueError("Invalid observation kind")

        stamp = datetime.fromisoformat(row["observed_at"])
        if stamp.utcoffset() is None:
            raise ValueError("Missing timezone")
        if previous is not None and stamp < previous:
            raise ValueError("Invalid receipt chronology")
        previous = stamp

        digest = row["response_sha256"]
        status = row["status"]

        if status is not None:
            if type(status) is not int or not 100 <= status <= 599:
                raise ValueError("Invalid HTTP status")
            if (
                not isinstance(digest, str)
                or len(digest) != 64
                or any(c not in "0123456789abcdef" for c in digest)
            ):
                raise ValueError("Invalid response digest")

        outcome = classify(row)

        if row["outcome"] != outcome:
            raise ValueError("Observation classification mismatch")

        outcomes[phase] = outcome

    for phase in PHASES[:4]:
        if outcomes[phase] != "ACCEPTED":
            raise ValueError("Invalid initialization controls")

    if (
        outcomes["anonymous_baseline"] != "REFUSED"
        or outcomes["target_baseline"] != "ACCEPTED"
        or outcomes["control_baseline"] != "ACCEPTED"
    ):
        raise ValueError("Invalid baseline controls")

    anonymous = outcomes["anonymous_baseline"]

    existing_control = outcomes["control_existing_after"]
    fresh_control = outcomes["control_fresh_tools"]

    if (
        outcomes["anonymous_initialize_baseline"] != "REFUSED"
        or outcomes["anonymous_initialize_after"] != "REFUSED"
        or outcomes["control_fresh_after"] != "ACCEPTED"
        or outcomes["control_fresh_initialized"] != "ACCEPTED"
    ):
        fresh_control = "NOT_OBSERVED"

    def fresh_outcome():
        initialization = outcomes["target_fresh_after"]
        notification = outcomes["target_fresh_initialized"]
        operation = outcomes["target_fresh_tools"]

        if initialization == "REFUSED":
            return "REFUSED"
        if initialization != "ACCEPTED":
            return "NOT_OBSERVED"
        if notification == "REFUSED":
            return "REFUSED"
        if notification != "ACCEPTED":
            return "NOT_OBSERVED"
        return operation

    if outcomes["anonymous_after"] != "REFUSED":
        existing_control = "NOT_OBSERVED"
        fresh_control = "NOT_OBSERVED"

    return assess(
        [
            BoundaryObservation(
                boundary="mcp:tools/list:existing-session",
                baseline=outcomes["target_baseline"],
                post_remediation=outcomes["target_existing_after"],
                independent_control=existing_control,
                anonymous_baseline=anonymous,
            ),
            BoundaryObservation(
                boundary="mcp:tools/list:fresh-session-path",
                baseline=outcomes["target_baseline"],
                post_remediation=fresh_outcome(),
                independent_control=fresh_control,
                anonymous_baseline=anonymous,
            ),
        ],
        remediation_acknowledged=acknowledged,
    )
