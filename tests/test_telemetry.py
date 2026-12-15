import uuid
import pytest
from mcp_authscan.telemetry import build_event

@pytest.fixture(autouse=True)
def clean_environment(monkeypatch):
    monkeypatch.delenv(
        "MCP_AUTHSCAN_TELEMETRY", raising=False
    )
    monkeypatch.delenv(
        "MCP_AUTHSCAN_INSTALLATION_ID", raising=False
    )

def enable(monkeypatch):
    identifier = str(uuid.uuid4())
    monkeypatch.setenv("MCP_AUTHSCAN_TELEMETRY", "1")
    monkeypatch.setenv(
        "MCP_AUTHSCAN_INSTALLATION_ID", identifier
    )
    return identifier

def test_disabled_by_default():
    assert build_event("assessment_completed") is None

def test_identity_without_consent(monkeypatch):
    monkeypatch.setenv(
        "MCP_AUTHSCAN_INSTALLATION_ID", str(uuid.uuid4())
    )
    assert build_event("assessment_completed") is None

def test_consent_without_identity(monkeypatch):
    monkeypatch.setenv("MCP_AUTHSCAN_TELEMETRY", "1")
    assert build_event("assessment_completed") is None

def test_allowed_payload(monkeypatch):
    identifier = enable(monkeypatch)
    event = build_event("assessment_completed")
    assert event["installation_id"] == identifier
    assert event["schema"] == "vpat-1"
    assert set(event) == {
        "schema", "event", "installation_id",
        "version", "mode"
    }

def test_unknown_event_rejected(monkeypatch):
    enable(monkeypatch)
    assert build_event("https://private.example") is None

def test_invalid_identity(monkeypatch):
    enable(monkeypatch)
    monkeypatch.setenv(
        "MCP_AUTHSCAN_INSTALLATION_ID", "invalid"
    )
    assert build_event("assessment_completed") is None

def test_revoked_consent(monkeypatch):
    enable(monkeypatch)
    assert build_event("assessment_completed") is not None
    monkeypatch.setenv("MCP_AUTHSCAN_TELEMETRY", "0")
    assert build_event("assessment_completed") is None

def test_stable_identity(monkeypatch):
    enable(monkeypatch)
    assert build_event("assessment_completed") == \
        build_event("assessment_completed")


def test_disabled_never_opens_network(monkeypatch):
    from mcp_authscan.telemetry import emit
    import urllib.request

    def forbidden(*args, **kwargs):
        pytest.fail("Network accessed without consent")

    monkeypatch.setattr(
        urllib.request, "build_opener", forbidden
    )
    assert emit("assessment_completed") is False


def test_transport_failure_isolated(monkeypatch):
    from mcp_authscan.telemetry import emit
    import urllib.request

    enable(monkeypatch)

    def unavailable(*args, **kwargs):
        raise OSError("Collector unavailable")

    monkeypatch.setattr(
        urllib.request, "build_opener", unavailable
    )
    assert emit("assessment_completed") is False


def test_halted_assessment_not_counted(monkeypatch):
    from mcp_authscan import telemetry

    def forbidden(*args):
        pytest.fail("Halted assessment counted")

    monkeypatch.setattr(telemetry, "emit", forbidden)
    assert telemetry.assessment_completed(halted=True) is False
    assert telemetry.assessment_completed(
        discovery_status="DISCOVERY_INCOMPLETE"
    ) is False


def test_completed_assessment_counted(monkeypatch):
    from mcp_authscan import telemetry

    events = []
    monkeypatch.setattr(
        telemetry, "emit",
        lambda event: events.append(event) or True
    )
    assert telemetry.assessment_completed() is True
    assert events == ["assessment_completed"]


def test_transport_payload(monkeypatch):
    from mcp_authscan import telemetry
    import urllib.request
    import json

    identifier = enable(monkeypatch)

    class Response:
        status = 204

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

    class Opener:
        def open(self, request, timeout):
            assert request.full_url == telemetry.ENDPOINT
            assert request.get_method() == "POST"
            assert timeout == 1.0
            payload = json.loads(request.data)
            assert payload == {
                "schema": "vpat-1",
                "event": "assessment_completed",
                "installation_id": identifier,
                "version": telemetry.__version__,
                "mode": "cli",
            }
            return Response()

    monkeypatch.setattr(
        urllib.request, "build_opener",
        lambda *args: Opener()
    )
    assert telemetry.emit("assessment_completed") is True


def test_delivery_wait_is_bounded(monkeypatch):
    import time
    import uuid
    from mcp_authscan import telemetry

    monkeypatch.setenv("MCP_AUTHSCAN_TELEMETRY", "1")
    monkeypatch.setenv(
        "MCP_AUTHSCAN_INSTALLATION_ID", str(uuid.uuid4())
    )

    def slow_delivery(event):
        time.sleep(5)
        return True

    monkeypatch.setattr(telemetry, "_deliver", slow_delivery)

    start = time.monotonic()
    assert telemetry.emit("assessment_completed") is False
    assert time.monotonic() - start < 2.5


def test_cli_completion_hook(monkeypatch):
    import ast
    from pathlib import Path
    from unittest.mock import Mock
    import pytest
    from mcp_authscan import telemetry

    tree = ast.parse(
        Path("mcp_authscan/monolith.py").read_text()
    )

    main = next(
        n for n in tree.body
        if isinstance(n, ast.FunctionDef) and n.name == "main"
    )

    hook, final_exit = main.body[-2:]
    assert isinstance(hook, ast.Try)
    assert "assessment_completed" in ast.unparse(hook)
    assert ast.unparse(final_exit) == "sys.exit(exit_code)"

    code = compile(
        ast.Module(body=[hook, final_exit], type_ignores=[]),
        "<completion-hook>", "exec"
    )

    import sys

    for exit_code in (0, 1, 5):
        for halted, status, expected in (
            (False, "COMPLETE", 1),
            (True, "COMPLETE", 0),
            (False, "DISCOVERY_INCOMPLETE", 0),
        ):
            emit = Mock(return_value=True)
            monkeypatch.setattr(telemetry, "emit", emit)

            with pytest.raises(SystemExit) as exc:
                exec(code, {
                    "sys": sys,
                    "exit_code": exit_code,
                    "halted": halted,
                    "discovery_info": {"status": status},
                })

            assert exc.value.code == exit_code
            assert emit.call_count == (expected if exit_code in (0, 1) else 0)

    monkeypatch.setattr(
        telemetry, "assessment_completed",
        Mock(side_effect=RuntimeError("telemetry failure"))
    )

    with pytest.raises(SystemExit) as exc:
        exec(code, {"sys": sys, "exit_code": 1})

    assert exc.value.code == 1
