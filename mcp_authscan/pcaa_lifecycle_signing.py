"""Signed lifecycle evidence with semantic recomputation."""

import base64
import hashlib
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PublicKey,
)

from mcp_authscan.pcaa_lifecycle import recompute
from mcp_authscan.report_signing import sign_statement

SCHEMA = "pcaa-lifecycle-signed-v2"
DOMAIN = b"MCP-AUTHSCAN-PCAA-LIFECYCLE-V2\x00"


def canonical(body):
    return DOMAIN + json.dumps(
        body, sort_keys=True, separators=(",", ":"),
        ensure_ascii=True, allow_nan=False,
    ).encode("utf-8")


def validate(record):
    if set(record) != {
        "schema", "environment", "remediation_acknowledged",
        "receipts", "observation_authenticity", "assessment",
    }:
        raise ValueError("Unexpected lifecycle fields")

    expected = recompute(record)

    if canonical(expected) != canonical(record["assessment"]):
        raise ValueError("Assessment recomputation mismatch")


def seal(record, key):
    record = json.loads(json.dumps(record))
    validate(record)

    body = {"schema": SCHEMA, "record": record}

    return {
        **body,
        "signature": sign_statement(key, canonical(body)),
    }


def verify(envelope, public):
    try:
        if set(envelope) != {"schema", "record", "signature"}:
            return "UNREADABLE"

        if envelope["schema"] != SCHEMA:
            return "UNREADABLE"

        if not isinstance(public, Ed25519PublicKey):
            return "UNREADABLE"

        signature = envelope["signature"]

        if set(signature) != {"alg", "key_id", "value"}:
            return "UNREADABLE"

        if signature["alg"] != "ed25519":
            return "UNREADABLE"

        raw_public = public.public_bytes(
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

        body = {
            "schema": envelope["schema"],
            "record": envelope["record"],
        }

        public.verify(raw, canonical(body))
        validate(body["record"])
        return "VERIFIED"

    except InvalidSignature:
        return "SIGNATURE_INVALID"

    except (
        ValueError, TypeError, KeyError, AttributeError,
        OverflowError, RecursionError,
    ):
        return "UNREADABLE"
