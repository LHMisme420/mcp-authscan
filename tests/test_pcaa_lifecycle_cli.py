import json
import os
import pty
import select
import subprocess
import sys
import threading
import time
from pathlib import Path
from http.server import ThreadingHTTPServer

import pytest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from tests.test_pcaa_live import LiveAuthorityHandler
from tests.test_pcaa_session_authority import TOKEN, CONTROL

CLI = Path(sys.executable).parent / "mcp-authscan-pcaa-live"


@pytest.mark.parametrize("mode,expected", [
    ("enforced", 0),
    ("vulnerable", 10),
    ("inconclusive", 20),
])
def test_installed_lifecycle_cli(tmp_path, mode, expected):
    assert CLI.is_file(), "Installed console entry required"

    key = Ed25519PrivateKey.generate()
    private = tmp_path / "private.pem"
    public = tmp_path / "public.pem"
    output = tmp_path / "assessment.json"

    private.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    private.chmod(0o600)

    public.write_bytes(key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ))

    server = ThreadingHTTPServer(
        ("127.0.0.1", 0), LiveAuthorityHandler
    )
    server.mode = mode
    server.active = {TOKEN, CONTROL}
    server.sessions = {}
    server.requests = 0

    worker = threading.Thread(
        target=server.serve_forever, daemon=True
    )
    worker.start()

    master, slave = pty.openpty()
    process = None
    transcript = bytearray()

    def wait_for(marker):
        deadline = time.monotonic() + 20
        while marker not in transcript:
            remaining = deadline - time.monotonic()
            assert remaining > 0, "CLI prompt timeout"
            ready, _, _ = select.select(
                [master], [], [], remaining
            )
            assert ready, "CLI prompt timeout"
            try:
                chunk = os.read(master, 4096)
            except OSError:
                pytest.fail("CLI exited before expected prompt")
            assert chunk
            transcript.extend(chunk)

    try:
        env = dict(os.environ)
        env["MCP_AUTHSCAN_SIGNING_KEY"] = str(private)

        process = subprocess.Popen(
            [
                str(CLI), "collect",
                f"http://127.0.0.1:{server.server_port}/mcp",
                "--authorized-lab",
                "--sign",
                "--output", str(output),
            ],
            stdin=slave,
            stdout=slave,
            stderr=slave,
            env=env,
            start_new_session=True,
        )

        os.close(slave)
        slave = None

        wait_for(b"Synthetic target credential:")
        os.write(master, TOKEN.encode() + b"\n")

        wait_for(b"Independent lab credential:")
        os.write(master, CONTROL.encode() + b"\n")

        wait_for(b"Type REMEDIATED")
        server.active.discard(TOKEN)
        os.write(master, b"REMEDIATED\n")

        assert process.wait(timeout=30) == expected
        assert output.is_file()

        raw = output.read_text()
        assert TOKEN not in raw
        assert CONTROL not in raw

        command = [
            str(CLI), "verify", str(output),
            "--public-key", str(public),
        ]

        verified = subprocess.run(
            command,
            capture_output=True, text=True, timeout=30,
        )

        assert verified.returncode == 0, verified.stdout
        assert json.loads(
            verified.stdout
        )["verification"] == "VERIFIED"

        gated = subprocess.run(
            command + ["--require-enforcement"],
            capture_output=True, text=True, timeout=30,
        )

        assert gated.returncode == expected

        record = json.loads(raw)
        record["record"]["receipts"][0][
            "response_sha256"
        ] = "0" * 64
        output.write_text(json.dumps(record))

        tampered = subprocess.run(
            command,
            capture_output=True, text=True, timeout=30,
        )

        assert tampered.returncode == 50
        assert json.loads(
            tampered.stdout
        )["verification"] == "SIGNATURE_INVALID"

    finally:
        if process is not None and process.poll() is None:
            process.kill()
            process.wait(timeout=5)

        os.close(master)
        if slave is not None:
            os.close(slave)

        server.shutdown()
        server.server_close()
        worker.join(timeout=5)


def test_noninteractive_collection_refused(tmp_path):
    result = subprocess.run(
        [
            str(CLI), "collect",
            "http://127.0.0.1:8080/mcp",
            "--authorized-lab",
            "--output", str(tmp_path / "report.json"),
        ],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=10,
    )

    assert result.returncode == 40
    assert not (tmp_path / "report.json").exists()
