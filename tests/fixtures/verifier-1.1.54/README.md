# Controlled EQE-1 compatibility fixtures — NOT assessment reports

Generated offline by `tests/generate_verifier_154_fixture.py` using the actual
PyPI 1.1.54 wheel, independently matched to GitHub SHA256SUMS:
`6003586755a7baf695480f270a46b9b8a4a471c4f6962323a43782c575d70525`.
Catalog: `3b9342375f1c02db7349f64f44598131482e53294de6fb6b623a219fb3cace26`.
Release source: `05e68f01c875ec69db200ac4b19df3015aa8b397`.

The official EQE-1 qualifier consumed an in-memory synthetic initialize response
and rejected an intentionally mismatched request ID. Its real serializer and
signer produced the fixtures. No endpoint was contacted. This is not evidence
of a customer assessment, scanner network coverage, or a production signing run.

The private key was generated in memory and discarded. `keys.json` is a
test-only public anchor, never copied into either website key registry.
`signed-bytes.sha256` pins the official wheel's canonical signed-byte digest.

- `signed` and `signed-form5`: INTACT / SIGNED BY **with the isolated test
  anchor**. Both supported EQE-1 signature forms match official wheel bytes;
  the form-5 deployment observation explicitly records network disabled.
- `altered-qualification`: INTACT / SIGNATURE INVALID; qualification is signed
  but is not part of the graded report hash.
- `downgraded`: INTACT / DIVERGENCE; forms 1–3 cannot cover qualification.
- `legacy-injection`: valid form-3 signature before unsigned qualification
  injection, then INTACT / DIVERGENCE.

Historical sample JSON files and their original metadata remain unchanged.
Artifact hashes agree, but PyPI's wheel provenance endpoint returned HTTP 404
(`No provenance available`). Digest agreement is not provenance authentication.
The official receipt's live website validation remains PENDING. Preview tests
with an isolated trust anchor do not establish production release acceptance.
