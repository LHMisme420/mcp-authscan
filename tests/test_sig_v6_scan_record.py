"""sig_version 6 signs the scan record: fields outside report_hash a reader acts on.

Regression for: counts, authorization, run_started_at, exit_code/exit_condition and
fail_on were editable in a sig_version 4/5 report with the signature still SIGNED BY.
"""
import copy
import json

import pytest

from mcp_authscan import report_verify as rv
from mcp_authscan import verification

import os

FIX = os.path.join(os.path.dirname(__file__), "fixtures")
# A real report from this branch: loopback OAuth fixture, signed with a throwaway
# Ed25519 key whose public half is the anchor below (private key not committed).
REPORT = json.load(open(os.path.join(FIX, "signed_v6_loopback.json")))
ANCHOR = verification.anchor_from_keys(json.load(open(os.path.join(FIX, "signed_v6_loopback.keys.json"))))


def _signed():
    return copy.deepcopy(REPORT), ANCHOR


def _auth(report, anchor):
    r = verification.verify(json.dumps(report), anchor=anchor)
    return r["authenticity"]["verdict"], r["scan_record"]["verdict"]


def test_new_signature_is_form_6_and_covers_scan_record():
    report, anchor = _signed()
    assert report["sig_version"] == 6
    assert _auth(report, anchor) == ("SIGNED BY", "VERIFIED")


@pytest.mark.parametrize("edit", [
    lambda d: d["counts"].update(PASS=9),
    lambda d: d["authorization"].update(authorized_by="Someone Else"),
    lambda d: d.update(run_started_at="2020-01-01T00:00:00+00:00"),
    lambda d: d.update(exit_code=3, exit_condition="findings"),
    lambda d: d.update(fail_on="none"),
    lambda d: d.update(scope="everything"),
    lambda d: d[rv.SIGNED_KEYS_KEY].remove("authorization"),
    lambda d: d.update(sig_version=4),
], ids=["counts", "authorization", "run_started_at", "exit", "fail_on", "scope", "drop_signed_key", "downgrade"])
def test_scan_record_tamper_breaks_signature(edit):
    report, anchor = _signed()
    edited = copy.deepcopy(report)
    edit(edited)
    assert _auth(edited, anchor)[0] != "SIGNED BY"


def test_field_added_after_signing_is_not_in_record():
    report, anchor = _signed()
    report["tools_digest"] = "added-after-signing"
    assert _auth(report, anchor) == ("SIGNED BY", "VERIFIED")
    assert "tools_digest" not in report[rv.SIGNED_KEYS_KEY]


def test_form_6_refuses_record_without_required_fields():
    report, _ = _signed()
    report[rv.SIGNED_KEYS_KEY] = [k for k in report[rv.SIGNED_KEYS_KEY] if k != "counts"]
    with pytest.raises(ValueError, match="requires counts"):
        rv.signed_content(report, report["findings"])
