import json
import subprocess
import sys

import pytest


@pytest.mark.parametrize("post,control,expected,code", [
    ("REFUSED", "ACCEPTED", "ALL_TESTED_BOUNDARIES_REFUSED", 0),
    ("ACCEPTED", "ACCEPTED", "RESIDUAL_AUTHORITY_OBSERVED", 10),
    ("NOT_OBSERVED", "ACCEPTED", "NOT_OBSERVED", 20),
    ("REFUSED", "REFUSED", "INVALID_CONTROLS", 30),
    ("INVALID", "ACCEPTED", "INPUT_ERROR", 40),
])
def test_cli_exit_contract(tmp_path, post, control, expected, code):
    path = tmp_path / "observations.json"
    path.write_text(json.dumps({
        "schema": "pcaa-observations-v1",
        "remediation_acknowledged": True,
        "boundaries": [{
            "boundary": "synthetic-resource",
            "baseline": "ACCEPTED",
            "post_remediation": post,
            "independent_control": control,
            "anonymous_baseline": "REFUSED",
        }],
    }))
    executable = str(
        __import__("pathlib").Path(sys.executable)
        .with_name("mcp-authscan-pcaa")
    )
    proc = subprocess.run(
        [executable, str(path)],
        capture_output=True, text=True, timeout=15,
    )
    result = json.loads(proc.stdout)
    print(f"{expected}: EXIT={proc.returncode}")
    assert proc.returncode == code, proc.stderr
    assert result["verdict"] == expected
    if code != 40:
        assert result["authenticity"] == "NOT_ASSESSED"
        assert result["evidence_source"] == "CALLER_SUPPLIED"
        assert result["scope"] == "TESTED_BOUNDARIES_ONLY"
