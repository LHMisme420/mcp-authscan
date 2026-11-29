# Public synthetic compatibility fixtures

Generated offline by `tests/generate_verifier_152_fixture.py`, using the actual
PyPI `mcp_authscan-1.1.52-py3-none-any.whl` (SHA-256
`f961017b13073f9705f579832ce59144cc836d7c9f039f6ee28a7bffe437d339`).
The wheel's description grader, canonical report serializer, evidence hash,
form-5 serializer and signing function generated these files. These are
serializer fixtures, **not scans or client assessments**. The deployment
observation explicitly says network was disabled. No target was contacted.

`signed-bytes.sha256` pins the canonical signed bytes produced by that wheel.
`keys.json` is a **test-only public trust anchor**, never a production registry.
The corresponding throwaway private key was generated in memory and discarded;
automated tests also generate fresh ephemeral keys.

- `unsigned.json`: INTACT / NOT SIGNED.
- `signed.json`: INTACT / SIGNED BY with the test anchor; UNKNOWN KEY with the
  real production anchor (intentionally).
- `altered.json`: HIGH changed to LOW, severity counts made consistent, original
  hashes/signature retained: ALTERED / SIGNATURE INVALID.
- `rehashed.json`: same change with recomputed hashes, original signature:
  INTACT / SIGNATURE INVALID.
- `unknown.json`: unknown probe set: UNREADABLE, later stages NOT CHECKED.

## Description identity (display-instance-v1)

In scanner 1.1.52 `description_probe._grade_items`, `DESC-0` is the rule result
for *each* clean listed tool, prompt or resource. Flagged DESC-T* rules can also
occur more than once. It is not a unique probe-instance ID.

For comparison only, match description rows by the tuple `(probe_id, name)`.
The name includes kind and tool/resource identity; flagged names also contain
field, offset and the JSON-quoted substring. Both tuple fields are already
covered by verdict-v4. Two occurrences of the **same tuple** are ambiguous and
comparison refuses them. Array index, endpoint and ungraded evidence must not
disambiguate rows. All non-description probe IDs retain unique-ID matching.

Hashing and signing keep every row (including identical duplicates) exactly as
the historical contract requires. Nothing is deduplicated, historical reports
are not edited, scanner IDs do not change, and no new hash or probe-set version
is needed. Only the display comparison identity is versioned.

The quoted-substring consistency check applies to the `2026.11.28.3` contract.
Earlier description probe sets `.1` and `.2` did not encode that substring in
the row name, so the new display check must not reject their historical reports.
