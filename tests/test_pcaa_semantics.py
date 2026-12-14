import pytest

from mcp_authscan.pcaa import (
    BoundaryObservation, assess, validate_assessment,
)


def record():
    return assess([
        BoundaryObservation(
            "synthetic-resource", "ACCEPTED", "REFUSED",
            "ACCEPTED", "REFUSED",
        )
    ], remediation_acknowledged=True)


def test_valid_assessment():
    r = record()
    assert validate_assessment(r) == r


@pytest.mark.parametrize("field,value", [
    ("verdict", "RESIDUAL_AUTHORITY_OBSERVED"),
    ("boundaries_assessed", 99),
    ("scope", "ALL_INFRASTRUCTURE"),
    ("authenticity", "VERIFIED"),
    ("remediation_acknowledged", "true"),
    ("boundaries_assessed", True),
    ("evidence_source", "INDEPENDENTLY_VERIFIED"),
])
def test_false_assessment_rejected(field, value):
    r = record()
    r[field] = value
    with pytest.raises(ValueError):
        validate_assessment(r)


@pytest.mark.parametrize("field,value", [
    ("post_remediation", "ACCEPTED"),
    ("controls_valid", False),
    ("verdict", "NOT_OBSERVED"),
    ("post_remediation", "INVALID"),
])
def test_false_boundary_rejected(field, value):
    r = record()
    r["boundaries"][0][field] = value
    with pytest.raises(ValueError):
        validate_assessment(r)
