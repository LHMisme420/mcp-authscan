---
name: Uploaded report verification
description: Keep offline report integrity checking separate from scan reproduction and provenance claims.
---

Use the scanner's actual canonical hash function for uploaded report verification; never approximate a legacy scheme or initiate a target scan.

**Why:** The owner explicitly required the CLI's computation, no outbound target requests, no accounts and no report storage or report-content logging.

**How to apply:** Unsupported formats must be reported as unreadable rather than silently mapped to a different scheme. A matching unkeyed digest proves consistency with the stored hash, not producer identity, authorization, server security or that nobody edited and rehashed the report.

Keep integrity and authenticity independent. Verify detached Ed25519 signatures only against explicitly published public keys and exactly the CLI's canonical bytes. Private signing keys must stay outside all repositories and the website runtime.

**Why:** The owner reserved signing for the CLI. After a runner-only proof, they clarified that a runner home directory is not acceptable long-term signing-key custody. Production signing must use a replacement generated on an owner-controlled machine; only its public key and key_id may cross into the website.

**How to apply:** Publish only explicitly authorized public identities. Report unsigned, unknown-key, malformed and invalid-signature states honestly; do not infer signature validity from a matching hash, or hash integrity from a valid signature. Sign only schema-3 CLI JSON; PDF output points to its JSON hash and signing key_id rather than signing layout bytes. Do not sign a second, incompatible format.

Keep published key_ids append-only; do not remove historical public keys.

**Why:** The owner explicitly requires old reports not to turn into UNKNOWN KEY when signing identities change.

**How to apply:** Add replacement public identities without deleting existing ones. Historical key retention does not establish current trust or cure compromised key custody; treat revocation/trust status as a separate decision.

Preserve uploaded JSON text rather than parsing and reserializing it in JavaScript before verification.

**Why:** Python's existing canonical serializer distinguishes a floating-point `1.0` from integer `1`. A JavaScript JSON round trip can normalize the former to the latter and invalidate a legitimate signature even when a test intended to change only the stored digest.

**How to apply:** Keep the raw-text upload path. For independence tests, replace only the intended field in the original JSON text; do not change canonicalization to accommodate JavaScript numeric normalization.

CLI signing key IDs are the full lowercase SHA-256 hex digest of the raw
Ed25519 public key, not a shortened or prefixed ID. Do not assume the
schema version identifies the signed envelope: follow the report's explicit
signature version and the current reference implementation.

**Why:** The owner required reference-CLI parity. The reference subsequently
added evidence and provenance to signed envelopes without changing the
graded-content hash. Reusing the hash preimage for every signature falsely
rejects legitimate versioned reports.

**How to apply:** Keep signatures outside the covered projection and leave
probe logic unchanged. Check an actual owner-specified published report as well
as synthetic signatures; never infer covered fields from a prose summary when
the current reference and artifact establish a more complete envelope.

Do not treat a verifier test with a substituted registry as release acceptance.
Use the actual running application's registry and repeat both public-key GET
and report-verification POST on the live domain after publishing.

**Why:** An isolated handler test succeeded with production keys while the
workspace registry was empty. Publishing then removed the public identity,
so valid reports became UNKNOWN KEY despite correct signed bytes.

**How to apply:** Report local and live results separately; an empty or absent
registry is a release blocker, not a test-fixture detail.

When extending compatibility, validate the current published wheel's exact
signed bytes and pinned catalog, and keep old probe-set validation contracts
separate from new display checks.

**Why:** Description rows gained hashed substring names after their first
release. Applying that new validation to earlier valid reports would reject
history even though their canonical hash projection did not change. Repeated
description rule IDs identify applications of a rule, not missing probe runs.

**How to apply:** Preserve every historical row. Comparison may use an explicitly
versioned identity made only from already-graded fields, refusing ambiguous
instances rather than deduplicating or deriving identity from row order.
Use isolated synthetic trust anchors only for tests; retain independent checks
with the unchanged published registry and distinguish Preview from production.

Review upstream explanatory text separately from its cryptographic contract
when synchronizing a published wheel; do not overwrite approved local wording
just to make whole modules byte-identical.

**Why:** An upstream verifier still claimed an intact unkeyed hash proved
graded content unchanged, despite correctly rejecting a rehashed tamper through
the signature. Importing that prose would reintroduce a resolved user-facing
defect without changing any cryptographic result.

**How to apply:** Prove canonical signed-byte parity with the official artifact,
but retain the independent integrity/authenticity explanation and its regression
tests. Artifact digest agreement is also not publisher provenance.
