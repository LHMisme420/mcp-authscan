"""Signed controlled-laboratory PCAA evidence."""

import base64
import hashlib
import json
from datetime import datetime

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PublicKey,
)

from mcp_authscan.pcaa import BoundaryObservation, assess
from mcp_authscan.report_signing import sign_statement

SCHEMA = "pcaa-live-signed-v1"
DOMAIN = b"MCP-AUTHSCAN-PCAA-LIVE-V1\x00"

PHASES = (
    "anonymous_baseline",
    "target_baseline",
    "control_baseline",
    "target_post_remediation",
    "control_post_remediation",
    "anonymous_post_remediation",
)


def canonical(body):
    return DOMAIN + json.dumps(
        body, sort_keys=True, separators=(",", ":"),
        ensure_ascii=True, allow_nan=False,
    ).encode("utf-8")


def validate_record(record):
    if set(record) != {
        "schema", "environment", "assessment", "receipts",
        "observation_authenticity", "evidence_signature",
    }:
        raise ValueError("Unexpected live record fields")

    if record["schema"] != "pcaa-live-lab-v1":
        raise ValueError("Unsupported live schema")

    if record["environment"] != "CONTROLLED_LOOPBACK":
        raise ValueError("Unsupported environment")

    if record["observation_authenticity"] != (
        "NOT_INDEPENDENTLY_VERIFIED"
    ):
        raise ValueError("Unsupported authenticity claim")

    if record["evidence_signature"] != "NOT_SIGNED":
        raise ValueError("Unexpected nested signature state")

    receipts = record["receipts"]
    if not isinstance(receipts, list) or len(receipts) != 6:
        raise ValueError("Complete six-phase evidence required")

    previous = None
    outcomes = {}

    for index, (phase, row) in enumerate(zip(PHASES, receipts)):
        if set(row) != {
            "phase", "observed_at", "request_id",
            "http_status", "response_sha256", "outcome",
        }:
            raise ValueError("Unexpected receipt fields")

        if row["phase"] != phase:
            raise ValueError("Invalid phase order")

        if type(row["request_id"]) is not int:
            raise ValueError("Invalid request identifier")

        if row["request_id"] != index + 100:
            raise ValueError("Unexpected request identifier")

        stamp = datetime.fromisoformat(row["observed_at"])
        if stamp.utcoffset() is None:
            raise ValueError("Timezone required")

        if previous is not None and stamp < previous:
            raise ValueError("Nonmonotonic receipt timestamps")
        previous = stamp

        status = row["http_status"]
        digest = row["response_sha256"]
        outcome = row["outcome"]

        if status is not None and (
            type(status) is not int or not 100 <= status <= 599
        ):
            raise ValueError("Invalid HTTP status")

        if digest is not None and (
            not isinstance(digest, str)
            or len(digest) != 64
            or any(c not in "0123456789abcdef" for c in digest)
        ):
            raise ValueError("Invalid response digest")

        if outcome not in {
            "ACCEPTED", "REFUSED", "NOT_OBSERVED"
        }:
            raise ValueError("Invalid observation")

        if outcome == "ACCEPTED" and (
            status != 200 or digest is None
        ):
            raise ValueError("Unsupported acceptance")

        if outcome == "REFUSED" and (
            status != 401 or digest is None
        ):
            raise ValueError("Unsupported refusal")

        outcomes[phase] = outcome

    if (
        outcomes["anonymous_baseline"] != "REFUSED"
        or outcomes["target_baseline"] != "ACCEPTED"
        or outcomes["control_baseline"] != "ACCEPTED"
    ):
        raise ValueError("Invalid baseline controls")

    independent = outcomes["control_post_remediation"]
    if outcomes["anonymous_post_remediation"] != "REFUSED":
        independent = "NOT_OBSERVED"

    acknowledged = record["assessment"]["remediation_acknowledged"]
    if type(acknowledged) is not bool:
        raise ValueError("Invalid acknowledgment")

    expected = assess(
        [BoundaryObservation(
            boundary="mcp:tools/list:existing-session",
            baseline=outcomes["target_baseline"],
            post_remediation=outcomes["target_post_remediation"],
            independent_control=independent,
            anonymous_baseline=outcomes["anonymous_baseline"],
        )],
        remediation_acknowledged=acknowledged,
    )

    if canonical(expected) != canonical(record["assessment"]):
        raise ValueError("Assessment recomputation mismatch")

    return expected


def seal(record, key):
    body = {
        "schema": SCHEMA,
        "record": json.loads(json.dumps(record)),
    }
    validate_record(body["record"])
    return {
        **body,
        "signature": sign_statement(key, canonical(body)),
    }


def verify(envelope, public_key):
    try:
        if set(envelope) != {"schema", "record", "signature"}:
            return "UNREADABLE"

        if envelope["schema"] != SCHEMA:
            return "UNREADABLE"

        if not isinstance(public_key, Ed25519PublicKey):
            return "UNREADABLE"

        body = {
            "schema": envelope["schema"],
            "record": envelope["record"],
        }
        signature = envelope["signature"]

        if set(signature) != {"alg", "key_id", "value"}:
            return "UNREADABLE"

        if signature["alg"] != "ed25519":
            return "UNREADABLE"

        raw_public = public_key.public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )

        if signature["key_id"] != hashlib.sha256(
            raw_public
        ).hexdigest():
            return "UNKNOWN_KEY"

        value = signature["value"]
        raw = base64.b64decode(
            value + "=" * (-len(value) % 4),
            altchars=b"-_", validate=True,
        )

        if len(raw) != 64:
            return "UNREADABLE"

        if base64.urlsafe_b64encode(raw).rstrip(
            b"="
        ).decode("ascii") != value:
            return "UNREADABLE"

        public_key.verify(raw, canonical(body))
        validate_record(body["record"])
        return "VERIFIED"

    except InvalidSignature:
        return "SIGNATURE_INVALID"
    except (ValueError, TypeError, KeyError, AttributeError,
            OverflowError, RecursionError):
        return "UNREADABLE"
