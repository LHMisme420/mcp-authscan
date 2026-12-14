"""Post-Compromise Authority Assurance decision engine."""

from dataclasses import dataclass
from typing import Iterable


@dataclass(frozen=True)
class BoundaryObservation:
    boundary: str
    baseline: str
    post_remediation: str
    independent_control: str
    anonymous_baseline: str


def assess(
    observations: Iterable[BoundaryObservation],
    *,
    remediation_acknowledged: bool,
) -> dict:
    """Evaluate observed authority, not remediation promises."""

    observations = tuple(observations)
    results = []
    seen = set()

    for item in observations:
        if not isinstance(item.boundary, str) or not item.boundary.strip():
            raise ValueError("Boundary identifier required")

        if item.boundary in seen:
            raise ValueError("Duplicate boundary identifier")

        seen.add(item.boundary)

        controls_valid = (
            item.baseline == "ACCEPTED"
            and item.independent_control == "ACCEPTED"
            and item.anonymous_baseline == "REFUSED"
        )

        if not controls_valid:
            verdict = "INVALID_CONTROLS"
        elif item.post_remediation == "ACCEPTED":
            verdict = "RESIDUAL_AUTHORITY_OBSERVED"
        elif (
            item.post_remediation == "REFUSED"
            and remediation_acknowledged is True
        ):
            verdict = "ENFORCEMENT_OBSERVED"
        else:
            verdict = "NOT_OBSERVED"

        results.append({
            "boundary": item.boundary,
            "baseline": item.baseline,
            "post_remediation": item.post_remediation,
            "independent_control": item.independent_control,
            "anonymous_baseline": item.anonymous_baseline,
            "controls_valid": controls_valid,
            "verdict": verdict,
        })

    verdicts = {item["verdict"] for item in results}

    if "RESIDUAL_AUTHORITY_OBSERVED" in verdicts:
        overall = "RESIDUAL_AUTHORITY_OBSERVED"
    elif "INVALID_CONTROLS" in verdicts:
        overall = "INVALID_CONTROLS"
    elif results and verdicts == {"ENFORCEMENT_OBSERVED"}:
        overall = "ALL_TESTED_BOUNDARIES_REFUSED"
    else:
        overall = "NOT_OBSERVED"

    return {
        "schema": "pcaa-assessment-v1",
        "remediation_acknowledged": remediation_acknowledged is True,
        "verdict": overall,
        "boundaries_assessed": len(results),
        "boundaries": results,
        "scope": "TESTED_BOUNDARIES_ONLY",
        "authenticity": "NOT_ASSESSED",
    }


def validate_assessment(record):
    """Recompute an assessment; never trust a supplied verdict."""
    if not isinstance(record, dict):
        raise ValueError("PCAA assessment must be an object")
    if record.get("schema") != "pcaa-assessment-v1":
        raise ValueError("Unsupported PCAA schema")
    acknowledged = record.get("remediation_acknowledged")
    if type(acknowledged) is not bool:
        raise ValueError("Invalid acknowledgment")
    rows = record.get("boundaries")
    if not isinstance(rows, list):
        raise ValueError("Invalid boundaries")
    observations = []
    allowed = {"ACCEPTED", "REFUSED", "NOT_OBSERVED"}
    fields = (
        "baseline", "post_remediation",
        "independent_control", "anonymous_baseline",
    )
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("Invalid boundary record")
        for field in fields:
            value = row.get(field)
            if not isinstance(value, str) or value not in allowed:
                raise ValueError("Invalid observation status")
        observations.append(BoundaryObservation(
            boundary=row.get("boundary"),
            **{field: row[field] for field in fields},
        ))
    expected = assess(
        observations,
        remediation_acknowledged=acknowledged,
    )
    import json
    supplied = dict(record)
    if "coverage" in supplied:
        from mcp_authscan.pcaa_coverage import validate_coverage

        coverage = supplied.pop("coverage")
        if not isinstance(coverage, dict):
            raise ValueError("Invalid coverage record")

        recomputed = validate_coverage(
            coverage.get("expected_boundaries"),
            [row["boundary"] for row in expected["boundaries"]],
        )

        if json.dumps(coverage, sort_keys=True) != json.dumps(
            recomputed, sort_keys=True
        ):
            raise ValueError("Coverage recomputation mismatch")

        if recomputed["verdict"] != "DECLARED_COVERAGE_COMPLETE":
            raise ValueError("Incomplete declared boundary coverage")

    if "evidence_source" in supplied:
        if supplied.pop("evidence_source") != "CALLER_SUPPLIED":
            raise ValueError("Unsupported evidence source")
    if json.dumps(supplied, sort_keys=True) != json.dumps(
        expected, sort_keys=True
    ):
        raise ValueError("PCAA assessment recomputation mismatch")
    return expected
