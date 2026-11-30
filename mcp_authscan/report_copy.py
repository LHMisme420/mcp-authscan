"""Data-driven report generation from OAuth probe records."""
from .counts import count_probes, coverage, testable, CoverageError, reached_line

PASS_EVIDENCE = {
    "issuer-identity": "authorization server metadata names its own issuer",
    "resource-binding": "resource metadata binds to the scanned MCP endpoint",
    "token-cache-control": "token endpoint responses are marked no-store",
    "token-cors": "token endpoint 2xx response did not let the tested origin read it (no Access-Control-Allow-Origin header)",
    "jwks-keys": "signing keys are asymmetric",
    "password-grant": "password grant is not supported",
    "pkce-s256": ("the server refused an authorization request without a PKCE challenge and refused one "
                  "using the plain method, so only S256 was accepted"),
    "redirect-uri-exact": ("the server accepted the registered redirect_uri and refused the same URI "
                           "with one character appended to its path"),
    "client-auth": "client authentication is enforced before grant validation",
}

def _pass_evidence(r):
    """PASS sentence for one record; token-cors names any other origin the response allowed."""
    if r.name == "token-cors":
        acao = (r.headers_observed or {}).get("access-control-allow-origin", "")
        if acao:
            return ("token endpoint 2xx response did not let the tested origin read it "
                    "(Access-Control-Allow-Origin named %s)" % acao)
    return PASS_EVIDENCE.get(r.name, r.name)

def check_counts(records):
    """Verify accounting: return (passed, failed, not_observed, excluded)."""
    if not records:
        return 0, 0, 0, 0
    
    passed = sum(1 for r in records if r.status == "PASS")
    failed = sum(1 for r in records if r.status == "FAIL")
    not_obs = sum(1 for r in records if r.status == "NOT_OBSERVED")
    excluded = sum(1 for r in records if r.status == "EXCLUDED")
    
    return passed, failed, not_obs, excluded

def render_summary(records):
    """Build summary from actual probe verdicts with human-readable evidence."""
    if not records:
        return []

    lines = []
    
    # Group records by status
    passed = [r for r in records if r.status == "PASS"]
    failed = [r for r in records if r.status == "FAIL"]
    not_obs = [r for r in records if r.status == "NOT_OBSERVED"]
    excluded = [r for r in records if r.status == "EXCLUDED"]
    not_impl = [r for r in records if r.status == "NOT_IMPLEMENTED"]

    # PASSED: show with evidence from PASS_EVIDENCE mapping
    if passed:
        evidence = "; ".join(_pass_evidence(r) for r in passed)
        lines.append(f"PASSED ({len(passed)}): {evidence}")

    # EXCLUDED: never sent (prerequisite not met); each probe's reason on its own line
    if excluded:
        excl_rows = []
        for r in excluded:
            reason = "; ".join(x for x in (r.limitation, r.detail) if x) or "(no reason recorded)"
            if (r.name, reason) not in excl_rows:
                excl_rows.append((r.name, reason))
        if len(excl_rows) == len(excluded):
            lines.append(f"EXCLUDED ({len(excluded)}, prerequisite missing, never sent):")
        else:
            lines.append(f"EXCLUDED ({len(excl_rows)} distinct over {len(excluded)} records, prerequisite missing, never sent):")
        for name, reason in excl_rows:
            lines.append(f"  {name}: {reason}")

    else:
        lines.append("EXCLUDED (0, nothing dropped)")

    # NOT_IMPLEMENTED: the probe is not built yet; nothing was sent, the target blocked nothing
    if not_impl:
        names = ", ".join(r.name for r in not_impl)
        lines.append(f"NOT IMPLEMENTED ({len(not_impl)}, probe not yet built, never sent): {names}")

    # NOT_OBSERVED: inconclusive; each probe's reason on its own line
    if not_obs:
        lines.append(f"NOT OBSERVED ({len(not_obs)}, inconclusive):")
        for r in not_obs:
            lines.append(f"  {r.name}: {r.detail or r.limitation or '(no reason recorded)'}")

    # FAILED: actual findings
    if failed:
        names = ", ".join(r.name for r in failed)
        lines.append(f"FAILED PROBES ({len(failed)}): {names}")

    # Coverage over the testable probes (in_scope - EXCLUDED), the same counts.coverage() the JSON uses
    counts = count_probes(records)
    reached = counts["PASS"] + counts["FAIL"]
    try:
        cov = f"Coverage: {reached} of {testable(counts)} testable probes reached a verdict ({coverage(counts):.2f})"
    except CoverageError:
        cov = "Coverage: no testable probes; not assessable (exit 5)"
    if excluded:
        cov += f", {len(excl_rows)} distinct over {len(excluded)} records" if len(excl_rows) != len(excluded) else f", {len(excluded)} excluded"
    if not_impl:
        cov += f"; {len(not_impl)} not implemented"
    cov += "; " + reached_line(counts)
    lines.append(cov)

    return lines


def rate_limit_line(record):
    """Report line for the rate-limit probe, derived from its own record."""
    if record is None:
        return "Rate limiting: no record was produced for this scan"
    return "Rate limiting (%s): %s" % (record.status.lower(), record.detail or record.limitation or "reached a verdict")
