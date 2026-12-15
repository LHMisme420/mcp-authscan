"""VPAT-1: explicitly consented product usage telemetry."""
import os
import uuid
from . import __version__

EVENTS = frozenset({
    "assessment_completed",
    "policy_evaluation_completed",
    "pcaa_assessment_completed",
    "verification_completed",
})

def build_event(event):
    """Construct only allowlisted, consented usage metadata."""
    if os.environ.get("MCP_AUTHSCAN_TELEMETRY") != "1":
        return None

    if event not in EVENTS:
        return None

    try:
        installation = uuid.UUID(
            os.environ.get("MCP_AUTHSCAN_INSTALLATION_ID", "")
        )
        if installation.version != 4:
            return None
    except (ValueError, AttributeError, TypeError):
        return None

    return {
        "schema": "vpat-1",
        "event": event,
        "installation_id": str(installation),
        "version": __version__,
        "mode": "cli",
    }

# Reserved endpoint. Requires a deployed VPAT collector.
ENDPOINT = "https://vata-adoption-telemetry.lhmisme2011-f61.workers.dev/v1/events"

def _deliver(event):
    """Best-effort delivery; never changes assessment results."""
    try:
        payload = build_event(event)
        if payload is None:
            return False

        import json
        import urllib.request

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *args, **kwargs):
                return None

        opener = urllib.request.build_opener(NoRedirect())
        request = urllib.request.Request(
            ENDPOINT,
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "User-Agent": "VPAT-1",
            },
            method="POST",
        )
        with opener.open(request, timeout=1.0) as response:
            return response.status in (200, 202, 204)
    except Exception:
        return False


def assessment_completed(halted=False, discovery_status=None):
    if halted or discovery_status == "DISCOVERY_INCOMPLETE":
        return False
    return emit("assessment_completed")


def emit(event):
    """Best-effort delivery with bounded caller wait."""
    try:
        if build_event(event) is None:
            return False

        import threading
        result = [False]

        def deliver():
            result[0] = _deliver(event)

        worker = threading.Thread(
            target=deliver,
            daemon=True,
            name="vpat-delivery",
        )
        worker.start()
        worker.join(timeout=1.5)

        return not worker.is_alive() and result[0]
    except Exception:
        return False
