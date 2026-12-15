# VPAT-1: VATA Privacy-Preserving Adoption Telemetry

Telemetry is disabled by default.

## Opt in

Generate a random installation identifier once:

    python3 -c 'import uuid; print(uuid.uuid4())'

Save that identifier and reuse it when opting in:

    export MCP_AUTHSCAN_INSTALLATION_ID="YOUR-SAVED-UUID"
    export MCP_AUTHSCAN_TELEMETRY=1

## Opt out

    export MCP_AUTHSCAN_TELEMETRY=0
    unset MCP_AUTHSCAN_INSTALLATION_ID

Opting out prevents new telemetry submissions.

## Transmitted fields

- Schema identifier
- Event type
- Random installation UUID
- AuthScan version
- CLI mode

The telemetry payload does not include scan targets,
credentials, findings, reports, or hardware identifiers.

## Collection and retention

Events are transmitted over HTTPS to a dedicated
Cloudflare Worker and aggregated in a separate D1 database.

Source IP addresses are processed for rate limiting.
The application does not persist them in D1.
Cloudflare may process network metadata independently.

A daily deletion job is configured to retain 90 UTC
calendar days of application telemetry.

## Limitations

Installation identifiers are pseudonymous, not anonymous.
Telemetry is self-reported and is not proof of customer
identity, unique human users, or total product adoption.

Delivery is best effort. The CLI waits up to approximately
1.5 seconds for delivery. A background request may finish
after that wait while the process remains alive.

Telemetry does not determine assessment findings,
report signatures, or policy verdicts.


Only assessments reaching the normal completion hook
with exit code 0 or 1 are eligible for submission.
Halted and incomplete-discovery assessments are excluded.
