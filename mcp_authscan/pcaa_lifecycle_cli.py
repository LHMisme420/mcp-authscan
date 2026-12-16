"""Controlled laboratory lifecycle CLI."""

import argparse
import getpass
import json
import os
import sys
from pathlib import Path

from mcp_authscan.pcaa_cli import read_json, EXIT_CODES
from mcp_authscan.pcaa_lifecycle import collect
from mcp_authscan.pcaa_lifecycle_signing import seal, verify


def write_evidence(path, output):
    data = json.dumps(
        output, indent=2, sort_keys=True, allow_nan=False
    ) + "\n"
    fd = os.open(
        path, os.O_WRONLY | os.O_CREAT | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0), 0o600
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Controlled loopback PCAA lifecycle assessment"
    )

    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("collect")
    run.add_argument("endpoint")
    run.add_argument("--sign", action="store_true")
    run.add_argument("--output", type=Path, required=True)
    run.add_argument(
        "--authorized-lab", action="store_true", required=True
    )

    check = sub.add_parser("verify")
    check.add_argument("record", type=Path)
    check.add_argument("--public-key", type=Path, required=True)
    check.add_argument("--require-enforcement", action="store_true")

    args = parser.parse_args(argv)

    try:
        if args.command == "verify":
            from cryptography.hazmat.primitives import serialization

            envelope = read_json(args.record)
            public = serialization.load_pem_public_key(
                args.public_key.read_bytes()
            )
            result = verify(envelope, public)

            print(json.dumps({"verification": result}))

            if result != "VERIFIED":
                return 50

            if args.require_enforcement:
                return EXIT_CODES[
                    envelope["record"]["assessment"]["verdict"]
                ]

            return 0

        if not sys.stdin.isatty():
            raise ValueError("Interactive terminal required")

        target = getpass.getpass("Synthetic target credential: ")
        control = getpass.getpass("Independent lab credential: ")

        def remediate():
            print(
                "Perform authorized laboratory remediation now.",
                file=sys.stderr,
            )
            return input(
                "Type REMEDIATED to acknowledge: "
            ).strip() == "REMEDIATED"

        record = collect(
            args.endpoint, target, control, remediate
        )

        output = record

        if args.sign:
            from mcp_authscan.report_signing import load_signing_key
            output = seal(record, load_signing_key())

        write_evidence(args.output, output)

        verdict = record["assessment"]["verdict"]
        print(json.dumps({"verdict": verdict}))
        return EXIT_CODES[verdict]

    except Exception as exc:
        print(json.dumps({
            "verdict": "INPUT_OR_COLLECTION_ERROR",
            "error_type": type(exc).__name__,
        }))
        return 40


if __name__ == "__main__":
    sys.exit(main())
