"""Static rule A11: server defaults to listening on all interfaces with no required credential.

Fixtures are synthetic and live in rule_corpus/static_cases/network_listen_auth.
Must-trigger cases mirror the shapes of public bind-all / optional-auth advisories;
must-not-trigger cases are the loopback or always-authenticated counterparts.
"""
import os

import pytest

from mcp_authscan import monolith

ROOT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "rule_corpus", "static_cases", "network_listen_auth")

TRIGGER = [
    "trigger_ipv6_default_optional_middleware",
    "trigger_default_host_all_interfaces",
    "trigger_listen_without_host",
    "trigger_split_fail_open_token",
]
NO_TRIGGER = [
    "notrigger_loopback_default_optional_middleware",
    "notrigger_loopback_default_generated_token",
    "notrigger_loopback_bind_optional_token",
    "notrigger_all_interfaces_required_bearer",
    "notrigger_split_loopback_fail_open",
    "notrigger_listen_without_host_required_bearer",
    "notrigger_ephemeral_port_probe",
]


def a11(case):
    findings = monolith.scan(os.path.join(ROOT, case), include_tests=False)
    return [f for f in findings if f["rule"] == "A11"]


@pytest.mark.parametrize("case", TRIGGER)
def test_a11_must_trigger(case):
    assert a11(case), case


@pytest.mark.parametrize("case", NO_TRIGGER)
def test_a11_must_not_trigger(case):
    assert a11(case) == [], case
