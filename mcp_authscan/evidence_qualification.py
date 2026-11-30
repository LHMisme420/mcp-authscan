"""EQE-1: deterministic MCP initialization evidence qualification.

Qualifies protocol observations without assigning security verdicts.
No network access, credentials, or external dependencies.
"""

import json
import hashlib
from dataclasses import dataclass
from typing import Optional

QUALIFICATION_VERSION = "eqe-1"


@dataclass(frozen=True)
class QualifiedObservation:
    qualification: str
    http_status: Optional[int]
    body_sha256: str
    protocol_valid: bool = False
    operation_succeeded: bool = False
    protocol_version: Optional[str] = None
    compatible: Optional[bool] = None
    reason: str = ""


def _strict_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(value):
    raise ValueError("Nonstandard JSON constant")


def qualify_initialize(
    status,
    raw,
    request_id=1,
    supported_versions=("2025-06-18", "2024-11-05"),
):
    """Qualify a plain JSON initialization response.

    Structural validity and negotiated compatibility are separate.
    HTTP refusal does not independently prove authentication.
    """

    digest = hashlib.sha256(raw).hexdigest()

    def observation(code, reason, **kwargs):
        return QualifiedObservation(
            qualification=code,
            http_status=status,
            body_sha256=digest,
            reason=reason,
            **kwargs,
        )

    if status in (401, 403):
        return observation(
            "HTTP_REFUSAL_OBSERVED",
            "Request received an HTTP refusal",
        )

    if status != 200:
        return observation(
            "TRANSPORT_INCONCLUSIVE",
            "HTTP status does not establish initialization",
        )

    try:
        msg = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_strict_object,
            parse_constant=_reject_constant,
        )
    except (ValueError, UnicodeError, RecursionError):
        return observation(
            "UNREADABLE_RESPONSE",
            "Response is not strict JSON",
        )

    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
        return observation(
            "INVALID_PROTOCOL_ENVELOPE",
            "Expected JSON-RPC 2.0 response object",
        )

    if (
        "id" not in msg
        or type(msg["id"]) is not type(request_id)
        or msg["id"] != request_id
    ):
        return observation(
            "RESPONSE_ID_MISMATCH",
            "Response cannot be correlated with request",
        )

    has_result = "result" in msg
    has_error = "error" in msg

    if has_result == has_error:
        return observation(
            "INVALID_PROTOCOL_ENVELOPE",
            "Expected exactly one of result or error",
        )

    if has_error:
        error = msg["error"]
        if (
            not isinstance(error, dict)
            or type(error.get("code")) is not int
            or not isinstance(error.get("message"), str)
        ):
            return observation(
                "INVALID_PROTOCOL_ENVELOPE",
                "Malformed JSON-RPC error",
            )

        return observation(
            "VALID_OPERATION_ERROR",
            "Correlated error does not establish initialization success",
            protocol_valid=True,
        )

    result = msg["result"]

    if not isinstance(result, dict):
        return observation(
            "INVALID_OPERATION_RESULT",
            "Initialization result must be an object",
            protocol_valid=True,
        )

    version = result.get("protocolVersion")
    capabilities = result.get("capabilities")
    server = result.get("serverInfo")

    if not (
        isinstance(version, str)
        and version
        and isinstance(capabilities, dict)
        and isinstance(server, dict)
        and isinstance(server.get("name"), str)
        and server["name"]
        and isinstance(server.get("version"), str)
        and server["version"]
    ):
        return observation(
            "INVALID_OPERATION_RESULT",
            "Required initialization fields are missing or invalid",
            protocol_valid=True,
        )

    return observation(
        "VALID_OPERATION_RESULT",
        "Correlated initialization result satisfies structural checks",
        protocol_valid=True,
        operation_succeeded=True,
        protocol_version=version,
        compatible=version in supported_versions,
    )


def qualify_initialize_response(
    status,
    headers,
    raw,
    request_id=1,
    supported_versions=("2025-06-18", "2024-11-05"),
):
    """Qualify JSON or SSE while retaining the original body digest."""
    from dataclasses import replace

    if status != 200:
        return qualify_initialize(
            status, raw, request_id, supported_versions
        )

    content_type = next(
        (str(v) for k, v in headers.items()
         if str(k).lower() == "content-type"),
        "",
    ).split(";", 1)[0].strip().lower()

    if content_type != "text/event-stream":
        return qualify_initialize(
            status, raw, request_id, supported_versions
        )

    digest = hashlib.sha256(raw).hexdigest()

    def inconclusive(code, reason):
        return QualifiedObservation(
            qualification=code,
            http_status=status,
            body_sha256=digest,
            reason=reason,
        )

    try:
        text = raw.decode("utf-8")
    except UnicodeError:
        return inconclusive(
            "UNREADABLE_RESPONSE", "Invalid SSE encoding"
        )

    text = text.replace("\r\n", "\n").replace("\r", "\n")
    events = text.split("\n\n")[:-1]
    matching = []

    for event in events:
        lines = []

        for line in event.splitlines():
            if line == "data":
                lines.append("")
            elif line.startswith("data:"):
                value = line[5:]
                if value.startswith(" "):
                    value = value[1:]
                lines.append(value)

        if not lines:
            continue

        candidate = "\n".join(lines).encode("utf-8")

        try:
            msg = json.loads(
                candidate.decode("utf-8"),
                object_pairs_hook=_strict_object,
                parse_constant=_reject_constant,
            )
        except (ValueError, UnicodeError, RecursionError):
            return inconclusive(
                "UNREADABLE_RESPONSE",
                "Malformed SSE JSON event",
            )

        if (
            isinstance(msg, dict)
            and "id" in msg
            and type(msg["id"]) is type(request_id)
            and msg["id"] == request_id
        ):
            matching.append(candidate)

    if len(matching) != 1:
        return inconclusive(
            "SSE_RESPONSE_AMBIGUOUS",
            "Expected exactly one correlated SSE response",
        )

    result = qualify_initialize(
        status,
        matching[0],
        request_id,
        supported_versions,
    )

    return replace(result, body_sha256=digest)


@dataclass(frozen=True)
class PreflightObservation:
    classification: str
    assessment_eligible: bool
    initialization_observed: bool
    authentication_verified: bool
    body_sha256: str
    reason: str


def qualify_preflight(status, headers, raw, request_id=1):
    """Classify preflight evidence without overstating protocol identity."""
    digest = hashlib.sha256(raw).hexdigest()

    def result(code, eligible=False, initialized=False, reason=""):
        return PreflightObservation(
            classification=code,
            assessment_eligible=eligible,
            initialization_observed=initialized,
            authentication_verified=False,
            body_sha256=digest,
            reason=reason,
        )

    if len(raw) > 65536:
        return result(
            "NOT_OBSERVED",
            reason="Response exceeds evidence budget",
        )

    if status == 401:
        challenge = next(
            (str(v) for k, v in headers.items()
             if str(k).lower() == "www-authenticate"),
            "",
        )
        parts = challenge.split()
        scheme = parts[0].rstrip(",").lower() if parts else ""

        if scheme == "bearer":
            return result(
                "BEARER_CHALLENGE_OBSERVED",
                eligible=True,
                reason="Bearer challenge observed; MCP identity and authentication enforcement unverified",
            )

        return result(
            "NOT_OBSERVED",
            reason="HTTP refusal without recognized Bearer challenge",
        )

    if status not in (200, 400, 406):
        return result(
            "NOT_OBSERVED",
            reason="HTTP status does not establish initialization",
        )

    qualified = qualify_initialize_response(
        200, headers, raw, request_id=request_id
    )

    if (
        status == 200
        and qualified.qualification == "VALID_OPERATION_RESULT"
        and qualified.compatible is True
    ):
        return result(
            "INITIALIZE_RESULT_OBSERVED",
            eligible=True,
            initialized=True,
            reason="Correlated compatible initialization result",
        )

    if qualified.qualification == "VALID_OPERATION_ERROR":
        return result(
            "RPC_ERROR_OBSERVED",
            eligible=True,
            reason="Correlated JSON-RPC error; MCP identity and initialization success unverified",
        )

    return result(
        "NOT_OBSERVED",
        reason=qualified.qualification,
    )


def qualify_anonymous_enumeration(evidence, target):
    """Require target-bound anonymous tool enumeration evidence."""
    if not isinstance(evidence, dict):
        return False

    count = evidence.get("tool_count")

    return (
        isinstance(target, str)
        and bool(target)
        and evidence.get("endpoint") == target
        and evidence.get("unauthenticated_session") is True
        and evidence.get("session_established") is True
        and evidence.get("captured") is True
        and type(count) is int
        and count > 0
        and type(evidence.get("http_status")) is int
        and evidence.get("http_status") == 200
    )
