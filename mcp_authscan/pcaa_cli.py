"""Offline Post-Compromise Authority Assurance CLI."""

import argparse
import json
import sys
from pathlib import Path

from mcp_authscan.pcaa import BoundaryObservation, assess

EXIT_CODES = {
    "ALL_TESTED_BOUNDARIES_REFUSED": 0,
    "RESIDUAL_AUTHORITY_OBSERVED": 10,
    "NOT_OBSERVED": 20,
    "INVALID_CONTROLS": 30,
}


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def reject_constant(value):
    raise ValueError("Nonstandard JSON constant")


def read_json(path):
    with path.open("rb") as stream:
        raw = stream.read(8 * 1024 * 1024 + 1)
    if len(raw) > 8 * 1024 * 1024:
        raise ValueError("Input exceeds size limit")
    return json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=unique_object,
        parse_constant=reject_constant,
    )


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Evaluate supplied post-remediation observations offline."
    )
    parser.add_argument("observations", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--sign", action="store_true")
    mode.add_argument("--verify", type=Path, metavar="PUBLIC_PEM")
    parser.add_argument(
        "--require-coverage",
        action="store_true",
        help="Require complete caller-declared boundary coverage",
    )
    parser.add_argument(
        "--require-enforcement",
        action="store_true",
        help="Require signed assessment, declared coverage and observed refusal",
    )
    args = parser.parse_args(argv)

    if args.require_enforcement:
        if not args.verify:
            parser.error("--require-enforcement requires --verify")
        args.require_coverage = True


    try:
        data = read_json(args.observations)

        if args.verify:
            from cryptography.hazmat.primitives import serialization
            from mcp_authscan.pcaa_signing import verify

            public = serialization.load_pem_public_key(
                args.verify.read_bytes()
            )
            verdict = verify(data, public)

            if verdict == "VERIFIED" and args.require_coverage:
                coverage = data["assessment"].get("coverage")
                if not coverage or coverage.get("verdict") != (
                    "DECLARED_COVERAGE_COMPLETE"
                ):
                    print(json.dumps({
                        "signature_verification": "VERIFIED",
                        "coverage_verification": "REQUIRED_COVERAGE_MISSING",
                        "observation_authenticity": "NOT_ASSESSED",
                    }))
                    return 70

            if verdict == "VERIFIED" and args.require_enforcement:
                assessment = data["assessment"]
                enforcement = assessment["verdict"]
                print(json.dumps({
                    "signature_verification": "VERIFIED",
                    "coverage_verification": "DECLARED_COVERAGE_COMPLETE",
                    "enforcement_verdict": enforcement,
                    "observation_authenticity": "NOT_ASSESSED",
                }))
                return EXIT_CODES[enforcement]

            print(json.dumps({
                "signature_verification": verdict,
                "observation_authenticity": "NOT_ASSESSED",
            }))
            return 0 if verdict == "VERIFIED" else 50

        if not isinstance(data, dict):
            raise ValueError("Expected JSON object")
        if data.get("schema") != "pcaa-observations-v1":
            raise ValueError("Unsupported observation schema")
        if set(data) - {
            "schema", "remediation_acknowledged",
            "boundaries", "expected_boundaries",
        }:
            raise ValueError("Unexpected observation fields")

        acknowledged = data["remediation_acknowledged"]
        if type(acknowledged) is not bool:
            raise ValueError("Acknowledgment must be boolean")
        rows = data["boundaries"]
        if not isinstance(rows, list):
            raise ValueError("Boundaries must be a list")
        allowed = {"ACCEPTED", "REFUSED", "NOT_OBSERVED"}
        observations = []
        for row in rows:
            item = BoundaryObservation(**row)
            for value in (
                item.baseline,
                item.post_remediation,
                item.independent_control,
                item.anonymous_baseline,
            ):
                if not isinstance(value, str) or value not in allowed:
                    raise ValueError("Invalid observation status")
            observations.append(item)

        result = assess(
            observations,
            remediation_acknowledged=acknowledged,
        )
        result["evidence_source"] = "CALLER_SUPPLIED"
        result["authenticity"] = "NOT_ASSESSED"

        if args.require_coverage and "expected_boundaries" not in data:
            print(json.dumps({
                "verdict": "REQUIRED_COVERAGE_MISSING",
            }))
            return 70

        if "expected_boundaries" in data:
            from mcp_authscan.pcaa_coverage import validate_coverage

            coverage = validate_coverage(
                data["expected_boundaries"],
                [row["boundary"] for row in result["boundaries"]],
            )

            if coverage["verdict"] != "DECLARED_COVERAGE_COMPLETE":
                print(json.dumps({
                    "verdict": "INCOMPLETE_COVERAGE",
                    "coverage": coverage,
                    "assessment": result,
                }, indent=2, sort_keys=True))
                return 70

            result["coverage"] = coverage

        output = result
        if args.sign:
            from mcp_authscan.pcaa_signing import seal
            from mcp_authscan.report_signing import (
                load_signing_key, SigningError,
            )
            try:
                output = seal(result, load_signing_key())
            except SigningError:
                print(json.dumps({"verdict": "SIGNING_ERROR"}))
                return 60


    except (OSError, ValueError, TypeError, KeyError, ImportError, RecursionError) as exc:
        print(json.dumps({
            "verdict": "INPUT_ERROR",
            "error_type": type(exc).__name__,
        }))
        return 40

    print(json.dumps(output, indent=2, sort_keys=True))
    return EXIT_CODES[result["verdict"]]


if __name__ == "__main__":
    sys.exit(main())
