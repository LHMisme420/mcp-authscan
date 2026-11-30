"""COUNTERPROOF: anonymous enumeration evidence qualification."""

import pytest

from mcp_authscan.evidence_qualification import (
    qualify_anonymous_enumeration,
)

TARGET = "https://counterproof.invalid/mcp"


def valid_evidence():
    return {
        "endpoint": TARGET,
        "unauthenticated_session": True,
        "session_established": True,
        "captured": True,
        "tool_count": 3,
        "http_status": 200,
    }


def test_valid_anonymous_enumeration():
    assert qualify_anonymous_enumeration(
        valid_evidence(), TARGET
    ) is True


@pytest.mark.parametrize("field,value", [
    ("endpoint", "https://different.invalid/mcp"),
    ("endpoint", None),
    ("unauthenticated_session", False),
    ("unauthenticated_session", None),
    ("unauthenticated_session", 1),
    ("unauthenticated_session", "true"),
    ("session_established", False),
    ("session_established", None),
    ("session_established", 1),
    ("captured", False),
    ("captured", None),
    ("captured", "true"),
    ("tool_count", True),
    ("tool_count", False),
    ("tool_count", -1),
    ("tool_count", 0),
    ("tool_count", 3.0),
    ("tool_count", "3"),
    ("tool_count", None),
    ("http_status", 401),
    ("http_status", 403),
    ("http_status", 404),
    ("http_status", 503),
    ("http_status", 201),
    ("http_status", "200"),
    ("http_status", 200.0),
    ("http_status", None),
])
def test_invalid_evidence(field, value):
    evidence = valid_evidence()
    evidence[field] = value

    assert qualify_anonymous_enumeration(
        evidence, TARGET
    ) is False


@pytest.mark.parametrize("field", list(valid_evidence()))
def test_missing_required_field(field):
    evidence = valid_evidence()
    del evidence[field]

    assert qualify_anonymous_enumeration(
        evidence, TARGET
    ) is False


@pytest.mark.parametrize("evidence", [
    None, [], "", 42, True, {},
])
def test_invalid_evidence_container(evidence):
    assert qualify_anonymous_enumeration(
        evidence, TARGET
    ) is False


@pytest.mark.parametrize("target", [
    None, "", 42, True,
])
def test_invalid_target(target):
    assert qualify_anonymous_enumeration(
        valid_evidence(), target
    ) is False


def test_deterministic_and_non_mutating():
    evidence = valid_evidence()
    original = dict(evidence)

    for _ in range(100):
        assert qualify_anonymous_enumeration(
            evidence, TARGET
        ) is True

    assert evidence == original
