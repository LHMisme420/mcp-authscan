import pytest

from mcp_authscan.pcaa import BoundaryObservation, assess


def observation(
    name="resource-a",
    post="REFUSED",
    baseline="ACCEPTED",
    control="ACCEPTED",
    anonymous="REFUSED",
):
    return BoundaryObservation(
        name, baseline, post, control, anonymous
    )


@pytest.mark.parametrize("post,expected", [
    ("REFUSED", "ALL_TESTED_BOUNDARIES_REFUSED"),
    ("ACCEPTED", "RESIDUAL_AUTHORITY_OBSERVED"),
    ("NOT_OBSERVED", "NOT_OBSERVED"),
    ("UNKNOWN", "NOT_OBSERVED"),
])
def test_observed_authority(post, expected):
    result = assess(
        [observation(post=post)],
        remediation_acknowledged=True,
    )
    assert result["verdict"] == expected


@pytest.mark.parametrize("field,value", [
    ("baseline", "REFUSED"),
    ("control", "REFUSED"),
    ("anonymous", "ACCEPTED"),
    ("control", "NOT_OBSERVED"),
])
def test_invalid_controls(field, value):
    result = assess(
        [observation(**{field: value})],
        remediation_acknowledged=True,
    )
    assert result["verdict"] == "INVALID_CONTROLS"


def test_acknowledgment_alone_is_insufficient():
    result = assess([], remediation_acknowledged=True)
    assert result["verdict"] == "NOT_OBSERVED"


def test_refusal_without_acknowledgment():
    result = assess(
        [observation()],
        remediation_acknowledged=False,
    )
    assert result["verdict"] == "NOT_OBSERVED"


def test_residual_authority_without_acknowledgment():
    result = assess(
        [observation(post="ACCEPTED")],
        remediation_acknowledged=False,
    )
    assert result["verdict"] == "RESIDUAL_AUTHORITY_OBSERVED"


def test_residual_authority_overrides_clean_boundary():
    result = assess([
        observation(),
        observation("resource-b", post="ACCEPTED"),
    ], remediation_acknowledged=True)
    assert result["verdict"] == "RESIDUAL_AUTHORITY_OBSERVED"


def test_residual_authority_survives_invalid_other_boundary():
    result = assess([
        observation(post="ACCEPTED"),
        observation("resource-b", control="REFUSED"),
    ], remediation_acknowledged=True)
    assert result["verdict"] == "RESIDUAL_AUTHORITY_OBSERVED"


def test_inconclusive_boundary_blocks_clean_verdict():
    result = assess([
        observation(),
        observation("resource-b", post="NOT_OBSERVED"),
    ], remediation_acknowledged=True)
    assert result["verdict"] == "NOT_OBSERVED"


def test_duplicate_boundaries_rejected():
    with pytest.raises(ValueError):
        assess(
            [observation(), observation()],
            remediation_acknowledged=True,
        )


def test_empty_boundary_rejected():
    with pytest.raises(ValueError):
        assess(
            [observation(name="")],
            remediation_acknowledged=True,
        )


def test_scope_and_authenticity_separation():
    result = assess(
        [observation()],
        remediation_acknowledged=True,
    )
    assert result["scope"] == "TESTED_BOUNDARIES_ONLY"
    assert result["authenticity"] == "NOT_ASSESSED"
    assert result["boundaries_assessed"] == 1
