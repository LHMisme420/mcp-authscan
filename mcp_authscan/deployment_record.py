"""Offline form-5 record shape from upstream deployment_ack.record_structure.

Source: LHMisme420/mcp-authscan at df8683a9f5cf701f3dbc2fdf3fc7f680f9d961a9.
Only the signature's structural validation is needed here. No challenge fetch,
clock, DNS or scanner operations are imported into the saved-report verifier.
A verified signature authenticates the record, not the truth of its observation.
"""

_RECORD_KEYS = ("binding_scope", "challenge", "challenge_id", "limitations", "nonce", "observation",
                "observer", "publication_origin", "publication_url", "reason", "requested_target",
                "result", "schema", "statement", "target")
_OBSERVATION_KEYS = ("allow_private", "content_type", "credentials_sent", "error", "http_status",
                     "max_response_bytes", "method", "observed_at", "proxy_used", "redirects_followed",
                     "request_attempted", "resolved_address", "response_body_b64", "response_bytes",
                     "response_sha256", "timeout_seconds", "tls_certificate_verified",
                     "tls_peer_certificate_sha256", "tls_version", "url")
RECORD_SCHEMA = "deployment-acknowledgment-v1"
RESULTS = ("ACKNOWLEDGED", "NOT_OBSERVED", "MISMATCH", "EXPIRED", "INVALID")


def record_structure(record):
    """Shape check used by report_verify.signed_content. Messages start with the field name."""
    name = "deployment_acknowledgment"
    if not isinstance(record, dict) or sorted(record) != list(_RECORD_KEYS):
        raise ValueError(name + " must contain exactly: " + ", ".join(_RECORD_KEYS))
    obs = record["observation"]
    if not isinstance(obs, dict) or sorted(obs) != list(_OBSERVATION_KEYS):
        raise ValueError(name + ".observation must contain exactly: " + ", ".join(_OBSERVATION_KEYS))
    if record["schema"] != RECORD_SCHEMA or record["result"] not in RESULTS:
        raise ValueError(name + " schema or result is not recognised")
    if not isinstance(record["challenge"], dict):
        raise ValueError(name + ".challenge must be an object")
    return record
