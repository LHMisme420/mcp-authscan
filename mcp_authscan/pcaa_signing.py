"""Standalone signed PCAA assessment envelopes."""

import base64
import hashlib
import json

from mcp_authscan.pcaa import validate_assessment
from mcp_authscan.report_signing import sign_statement

SCHEMA = "pcaa-signed-assessment-v1"
DOMAIN = b"MCP-AUTHSCAN-PCAA-V1\x00"


def canonical(record):
    return DOMAIN + json.dumps(
        record,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def validate_body(body):
    if not isinstance(body, dict):
        raise ValueError("Invalid envelope body")

    if set(body) != {"schema", "assessment"}:
        raise ValueError("Unexpected envelope fields")

    if body["schema"] != SCHEMA:
        raise ValueError("Unsupported envelope schema")

    assessment = body["assessment"]
    validate_assessment(assessment)

    if assessment.get("evidence_source") != "CALLER_SUPPLIED":
        raise ValueError("Explicit evidence source required")


def seal(assessment, key):
    body = {
        "schema": SCHEMA,
        "assessment": json.loads(json.dumps(assessment)),
    }

    validate_body(body)

    return {
        **body,
        "signature": sign_statement(key, canonical(body)),
    }


def verify(envelope, trusted_public_key):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PublicKey,
    )

    try:
        if not isinstance(envelope, dict):
            return "UNREADABLE"

        if set(envelope) != {
            "schema", "assessment", "signature"
        }:
            return "UNREADABLE"

        body = {
            k: v for k, v in envelope.items()
            if k != "signature"
        }

        validate_body(body)
        signature = envelope["signature"]

        if not isinstance(signature, dict):
            return "UNREADABLE"

        if set(signature) != {"alg", "key_id", "value"}:
            return "UNREADABLE"

        if signature["alg"] != "ed25519":
            return "UNREADABLE"

        if not isinstance(
            trusted_public_key, Ed25519PublicKey
        ):
            return "UNREADABLE"

        public = trusted_public_key.public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )

        if signature["key_id"] != hashlib.sha256(
            public
        ).hexdigest():
            return "UNKNOWN_KEY"

        value = signature["value"]

        if not isinstance(value, str):
            return "UNREADABLE"

        raw = base64.b64decode(
            value + "=" * (-len(value) % 4),
            altchars=b"-_",
            validate=True,
        )

        if len(raw) != 64:
            return "UNREADABLE"

        if base64.urlsafe_b64encode(
            raw
        ).rstrip(b"=").decode("ascii") != value:
            return "UNREADABLE"

        trusted_public_key.verify(raw, canonical(body))
        return "VERIFIED"

    except InvalidSignature:
        return "SIGNATURE_INVALID"
    except (ValueError, TypeError, KeyError):
        return "UNREADABLE"
