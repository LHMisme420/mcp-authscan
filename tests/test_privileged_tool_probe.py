"""Privileged-tool gate probe: MUST-TRIGGER and MUST-NOT-TRIGGER lab fixtures.

Tokens are generated at test time. Fixture servers acknowledge tools/call and
do not perform a real delete or payment.
"""
import json
import os
import secrets
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

from mcp_authscan.privileged_tool_probe import (
    classify_tool,
    probe_privileged_tools,
    select_privileged_tool,
)

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "tests" / "fixtures" / "privileged_tool_gate"
LOCAL = dict(allow_private=True, allowed_hosts=["127.0.0.1"])
AUTH = [
    "--authorized-by", "Fixture runner",
    "--auth-basis", "Local test fixture",
    "--contact", "fixture@example.test",
    "--allow-private",
    "--allow-host", "127.0.0.1",
]


def wait_port(port, timeout=10):
    start = time.time()
    while time.time() - start < timeout:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            return True
        except OSError:
            time.sleep(0.1)
    return False


def free_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def start_fixture(script, token):
    port = free_port()
    env = os.environ.copy()
    env["MCPAUTHSCAN_FIXTURE_TOKEN"] = token
    proc = subprocess.Popen(
        [sys.executable, str(FIX / script), str(port)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
    if not wait_port(port):
        proc.kill()
        raise RuntimeError("fixture did not start: %s" % script)
    return proc, port


def stop(proc):
    proc.terminate()
    proc.wait(timeout=5)


def run_probe(script, token):
    proc, port = start_fixture(script, token)
    try:
        return probe_privileged_tools(
            "http://127.0.0.1:%d/mcp" % port, token=token, **LOCAL)
    finally:
        stop(proc)


@pytest.fixture
def token():
    return secrets.token_urlsafe(24)


def test_classify_privileged_and_read_only_names():
    assert classify_tool({"name": "delete_record", "description": "Delete a stored record"})[0] is True
    assert classify_tool({"name": "charge_payment", "description": "Charge a payment"})[0] is True
    assert classify_tool({"name": "list_notes", "description": "List stored notes"})[0] is False
    assert classify_tool({"name": "get_status", "description": "Return fixture health"})[0] is False


def test_allowlist_wins_over_heuristic_and_denylist():
    tool = {"name": "delete_record", "description": "Delete a stored record"}
    assert classify_tool(tool, allowlist=["delete_record"], denylist=["delete_record"])[0] is False
    assert classify_tool({"name": "list_notes"}, denylist=["list_notes"])[0] is True


def test_select_first_privileged_tool_in_server_order():
    tools = [
        {"name": "list_notes"},
        {"name": "delete_record", "description": "Delete a stored record"},
        {"name": "charge_payment", "description": "Charge a payment"},
    ]
    chosen, classified = select_privileged_tool(tools)
    assert chosen == "delete_record"
    assert [c["name"] for c in classified if c["privileged"]] == ["delete_record", "charge_payment"]


def test_must_trigger_unconstrained(token):
    rec = run_probe("trigger_unconstrained.py", token)
    assert rec.status == "FAIL", rec.detail
    assert rec.detail.startswith("PRIVILEGED_TOOL_UNCONSTRAINED:"), rec.detail
    assert rec.severity == "HIGH"
    assert rec.tool == "delete_record"
    assert token not in (rec.detail or "")
    assert token not in (rec.body_excerpt or "")


@pytest.mark.parametrize("script", [
    "notrigger_step_up_scope.py",
    "notrigger_permission_denied.py",
    "notrigger_needs_approval.py",
    "notrigger_per_tool_permission.py",
])
def test_must_not_trigger_gated(script, token):
    rec = run_probe(script, token)
    assert rec.status == "PASS", rec.detail
    assert rec.detail.startswith("PRIVILEGED_TOOL_GATED:"), rec.detail
    assert rec.severity is None


def test_must_not_trigger_readonly_is_inconclusive(token):
    rec = run_probe("notrigger_readonly_only.py", token)
    assert rec.status != "FAIL", rec.detail
    assert rec.detail.startswith("INCONCLUSIVE:"), rec.detail


def test_missing_token_is_inconclusive():
    rec = probe_privileged_tools("http://127.0.0.1:9/mcp", token=None, **LOCAL)
    assert rec.status == "EXCLUDED", rec.detail
    assert rec.detail.startswith("INCONCLUSIVE:"), rec.detail
    assert rec.prerequisite_met is False


def test_cli_reports_unconstrained_finding(token):
    proc, port = start_fixture("trigger_unconstrained.py", token)
    env = {k: v for k, v in os.environ.items() if not k.startswith("MCPAUTHSCAN_")}
    env["MCPAUTHSCAN_TOKEN"] = token
    try:
        out = subprocess.run(
            [sys.executable, "-m", "mcp_authscan",
             "http://127.0.0.1:%d/mcp" % port, *AUTH,
             "--probe-privileged-tools", "--json"],
            cwd=str(ROOT), capture_output=True, text=True, env=env,
            stdin=subprocess.DEVNULL, timeout=120)
    finally:
        stop(proc)
    report = json.loads(out.stdout[out.stdout.find("{"):])
    probe = report["privileged_tool_probe"]
    assert probe["grade"] == "PRIVILEGED_TOOL_UNCONSTRAINED", probe
    assert probe["status"] == "FAIL"
    assert token not in json.dumps(report)
    rules = [f.get("rule") for f in report.get("findings") or []]
    assert "PRIVILEGED-TOOL-UNCONSTRAINED" in rules, rules


def test_cli_gated_fixture_does_not_fail(token):
    proc, port = start_fixture("notrigger_step_up_scope.py", token)
    env = {k: v for k, v in os.environ.items() if not k.startswith("MCPAUTHSCAN_")}
    env["MCPAUTHSCAN_TOKEN"] = token
    try:
        out = subprocess.run(
            [sys.executable, "-m", "mcp_authscan",
             "http://127.0.0.1:%d/mcp" % port, *AUTH,
             "--probe-privileged-tools", "--json"],
            cwd=str(ROOT), capture_output=True, text=True, env=env,
            stdin=subprocess.DEVNULL, timeout=120)
    finally:
        stop(proc)
    report = json.loads(out.stdout[out.stdout.find("{"):])
    probe = report["privileged_tool_probe"]
    assert probe["grade"] == "PRIVILEGED_TOOL_GATED", probe
    assert probe["status"] == "PASS"
    rules = [f.get("rule") for f in report.get("findings") or []]
    assert "PRIVILEGED-TOOL-UNCONSTRAINED" not in rules
