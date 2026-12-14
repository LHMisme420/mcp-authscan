"""Validate declared PCAA boundary coverage."""


def validate_coverage(expected, observed):
    if not isinstance(expected, list) or not expected:
        raise ValueError("Nonempty boundary inventory required")

    if not isinstance(observed, list):
        raise ValueError("Invalid observed boundaries")

    for name in expected + observed:
        if not isinstance(name, str) or not name.strip():
            raise ValueError("Invalid boundary identifier")

    if len(set(expected)) != len(expected):
        raise ValueError("Duplicate expected boundary")

    if len(set(observed)) != len(observed):
        raise ValueError("Duplicate observed boundary")

    return {
        "schema": "pcaa-coverage-v1",
        "basis": "CALLER_DECLARED",
        "expected_boundaries": sorted(expected),
        "observed_boundaries": sorted(observed),
        "missing_boundaries": sorted(set(expected) - set(observed)),
        "unexpected_boundaries": sorted(set(observed) - set(expected)),
        "verdict": (
            "DECLARED_COVERAGE_COMPLETE"
            if set(expected) == set(observed)
            else "DECLARED_COVERAGE_INCOMPLETE"
        ),
    }
