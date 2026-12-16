# Post-Compromise Authority Assurance (PCAA)

PCAA evaluates supplied authorization observations following
credential revocation or another remediation action.

## Capabilities

- Deterministic boundary assessment.
- Baseline and independent control qualification.
- Residual authority detection.
- Caller-declared boundary coverage.
- Ed25519 signed assessment envelopes.
- Semantic recomputation during verification.
- Strict coverage and enforcement policy gates.
- Offline CLI evaluation and verification.

## Usage

Evaluate supplied observations:

    mcp-authscan-pcaa observations.json

Require declared coverage:

    mcp-authscan-pcaa observations.json --require-coverage

Sign an assessment using the configured signing key:

    mcp-authscan-pcaa observations.json --sign --require-coverage

Verify a signed assessment:

    mcp-authscan-pcaa signed.json --verify public.pem

Require signature verification, declared coverage and
observed enforcement:

    mcp-authscan-pcaa signed.json --verify public.pem --require-enforcement

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Selected evaluation or verification policy satisfied |
| 2 | Invalid CLI arguments |
| 10 | Residual authority observed |
| 20 | Enforcement not observed |
| 30 | Invalid controls |
| 40 | Input error |
| 50 | Signature verification unsuccessful |
| 60 | Signing error |
| 70 | Required coverage missing or incomplete |

## Assurance limitations

PCAA evaluates caller-supplied observations. A valid signature
establishes integrity and provenance relative to the supplied
trusted public key, not the truth of the observations.

Declared coverage establishes agreement between the supplied
inventory and observations. It does not establish independent
discovery of every authorization boundary.

Remediation acknowledgment alone does not establish enforcement.

Synthetic localhost qualification demonstrates behavior under
controlled conditions, not production detection accuracy.

Standalone PCAA browser verification and independent observation
authentication are not implemented in this release.

## Qualification receipt

Final repository regression:

- 1627 passed
- 3 skipped
- 114 subtests passed
- Exit code 0

These results precede final package and publication qualification.

## Controlled live lifecycle assessment

The experimental `mcp-authscan-pcaa-live` command collects
HTTP observations from an explicitly authorized loopback
laboratory using distinct synthetic credentials.

    mcp-authscan-pcaa-live collect \
        http://127.0.0.1:8080/mcp \
        --authorized-lab --sign --output lifecycle.json

Remediation is performed by the laboratory operator.

Verify signed lifecycle evidence:

    mcp-authscan-pcaa-live verify lifecycle.json \
        --public-key public.pem --require-enforcement

The v2 lifecycle records 18 ordered observation phases.
It distinguishes existing-session tools/list authorization
from fresh-session initialization, initialized notification,
and tools/list authorization. Fresh-session identifiers must
be distinct from existing and independent sessions.
Unqualified paths remain NOT_OBSERVED. Evidence files are
created exclusively with owner-only permissions.

Response digests and normalized observation predicates
are cryptographically bound to the assessment. Verification
recomputes classifications from those predicates, not from
independently authenticated raw server responses.

This experimental capability is restricted to controlled
loopback environments. It does not establish production
interoperability, IIS remediation, absence of persistence,
or universal elimination of attacker access.
