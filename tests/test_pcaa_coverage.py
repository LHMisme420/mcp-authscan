import pytest

from mcp_authscan.pcaa_coverage import validate_coverage


@pytest.mark.parametrize("expected,observed,verdict", [
    (["a"], ["a"], "DECLARED_COVERAGE_COMPLETE"),
    (["a", "b"], ["b", "a"], "DECLARED_COVERAGE_COMPLETE"),
    (["a", "b"], ["a"], "DECLARED_COVERAGE_INCOMPLETE"),
    (["a"], ["a", "b"], "DECLARED_COVERAGE_INCOMPLETE"),
    (["a"], [], "DECLARED_COVERAGE_INCOMPLETE"),
    (["a"], ["b"], "DECLARED_COVERAGE_INCOMPLETE"),
])
def test_coverage(expected, observed, verdict):
    result = validate_coverage(expected, observed)
    assert result["verdict"] == verdict
    assert result["basis"] == "CALLER_DECLARED"
    assert result["missing_boundaries"] == sorted(
        set(expected) - set(observed)
    )
    assert result["unexpected_boundaries"] == sorted(
        set(observed) - set(expected)
    )
    print(verdict)


@pytest.mark.parametrize("expected,observed", [
    ([], []),
    (["a", "a"], ["a"]),
    (["a"], ["a", "a"]),
    ([""], [""]),
    (["a"], [None]),
    ([1], [1]),
    ("a", ["a"]),
    (["a"], "a"),
])
def test_invalid_inventory(expected, observed):
    with pytest.raises(ValueError):
        validate_coverage(expected, observed)


def test_inventory_order_deterministic():
    assert validate_coverage(
        ["a", "b"], ["b", "a"]
    ) == validate_coverage(
        ["b", "a"], ["a", "b"]
    )
