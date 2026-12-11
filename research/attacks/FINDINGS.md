# QBAP Adversarial Review — Findings Report

Target: /workspace/qbap.py
SHA-256 tested: b8768db6d4e585c1f698f5c7d77d4a2856472588362f6ff63d930da02f1a4265 (2486 lines, mtime 2026-12-11 02:48:08Z)
Reviewed: 2026-12-11 02:46–02:55 UTC
Attack scripts: /workspace/.tmpwork/attacks/ (a1..a11)
No changes were made to qbap.py.

Note: the file was being edited by the producer during the first minutes of this
review (it grew 2418 -> 2486 lines and the DSSE PAE fix landed mid-review). All
results below are against the final hash above, which was re-confirmed unchanged
after the last test run.

===========================================================================
CLAIM UNDER TEST
===========================================================================
"Binding the four component digests as AEAD associated data (not as key
material) means: if ANY of the four is altered, verification MUST fail."

VERDICT ON THE CLAIM: TRUE for alteration, FALSE for omission.

* ALTERATION — holds, and holds redundantly. The ML-DSA-65 signature covers
  canonical_json(manifest), which contains all four components, and the AEAD
  AAD independently contains them again. 233 recursive manifest mutations and
  22 targeted substitution attacks were all rejected.
* OMISSION — does not hold. The protocol permits a manifest with zero, one or
  two of the four components and the verifier accepts it. The AEAD binds
  "whatever is present"; nothing asserts that all four are present.
* The verifier also never compares the subject digests against the artifacts
  the verifier actually holds unless the caller opts in with --software/--model.

===========================================================================
FINDINGS
===========================================================================

--- F1  HIGH  The default in-toto export produces an envelope with NO signature
qbap.py:1975-2031 (to_in_toto), qbap.py:2023 ("signatures": []), qbap.py:2463-2476 (_in_toto), qbap.py:2407 (--keys default=None)

Repro:
  $ qbap.py in-toto --bundle full.json
  rc=0  envelope['signatures'] = []
Then rewrite predicate.origin / predicate.expires_at / subject digests in the
base64 payload: nothing detects it. verify_in_toto() returns False only because
there are no signatures to check.

Impact: the exported in-toto Statement v1 is the "profile not protocol" deliver-
able of the design review (rev 7.1). In its default form it carries no
authentication whatsoever, and the manifest_signature embedded in the predicate
is unverifiable by any third party because the manifest itself is not in the
envelope ("statement contains the manifest? False"). A provenance consumer that
accepts such an envelope attests to attacker-chosen origin, expiry and subjects.
Fix direction: make --keys mandatory, or refuse to emit an envelope with an
empty signature list.

--- F2  HIGH  Four-way binding is not enforced: subjects are optional
qbap.py:1822-1825 (if software: / if model:), qbap.py:1912-1968 (verify_manifest never requires a subject), qbap.py:1991 (export skips absent subjects)

Repro:
  b = seal(b"pay", origin="spiffe://o/x", keyring=kr, signer_id="signer-1")
  $ qbap.py verify --bundle no_subjects.json --keys keys.json
  rc=0  VERIFIED | origin: spiffe://o/x | plaintext: 3 bytes
Also accepted: software-only bundles (no model), model-only bundles.

Impact: this is the direct hole in the claim under test. A bundle that binds
only origin+payload is indistinguishable, at the QBAP layer, from a four-way
bundle. Exporting it yields a statement whose only subject is
"payload:encrypted" (verified) with nothing signalling that the software/model
binding was absent. A deployment that requires quad-binding must enforce it
outside this code; the protocol itself will not.
Fix direction: make the required subject set a policy input to verify_manifest
(e.g. require_subjects={"software","model"}) and refuse to seal/verify a
manifest that omits them.

--- F3  HIGH  The in-toto export path is a signing oracle: it verifies nothing
qbap.py:2463-2476 (_in_toto: json.load -> to_in_toto, no verify_manifest call)

Repro:
  tamper manifest.context.origin -> "spiffe://ATTACKER/evil"
  $ qbap.py verify   --bundle tampered.json --keys keys.json
    rc=2  ERROR: SIGNATURE INVALID
  $ qbap.py in-toto  --bundle tampered.json --keys keys.json
    rc=0  exported origin = spiffe://ATTACKER/evil   signatures = 1
    verify_in_toto(exported envelope) = True
The exporter re-signs the statement with the signer's key over whatever manifest
it is handed, so a bundle that verify rejects comes back with a fresh, valid
DSSE signature.

Impact: this is the strongest fail-open path found. The exported attestation is
the artifact an ecosystem verifier (cosign / in-toto verifier) actually checks,
and it attests to attacker-supplied content. Any service exposing the export
step to untrusted bundles becomes an attestation-signing oracle.
Fix direction: _in_toto must call verify_manifest() before exporting and refuse
to export on failure.

--- F4  MEDIUM  algs is never validated by the verifier, and a false algs claim is exported downstream
qbap.py:1912-1968 (verify_manifest never reads manifest["algs"]), qbap.py:1815 (build_header sets it), qbap.py:2008 (export copies it into the predicate)

Repro: forge a fully consistent bundle (re-encrypt so the AAD still matches)
with algs = {hash: MD5, sig: ML-DSA-44, kem: ML-KEM-512, aead: AES-128-GCM}:
  ACCEPTED. manifest claims algs = {...}
  in-toto predicate.algs exported to downstream: {'aead':'AES-128-GCM','hash':'MD5','kem':'ML-KEM-512','sig':'ML-DSA-44'}

Impact: no cryptographic downgrade is possible (the code always uses
ML-DSA-65 / AES-256-GCM / SHA-384 / ML-KEM-768), but the signed manifest and
the exported attestation can make a false claim about the algorithms in use.
The design review (rev 4, "Cryptographic agility ... Absent") requires
negotiated algorithm identifiers to be enforced by the verifier.

--- F5  MEDIUM  The in-toto export silently drops bound subjects
qbap.py:1991-1997 (for kind in ("software","model") only)

Repro: a manifest binding a third subject ("dataset") verifies at the QBAP
layer (bound subjects: ['dataset','model','software']); the export emits
['software:software','model:model','payload:encrypted'] only.

Impact: the export does not faithfully represent what was signed — it
under-reports the binding. This is exactly the "could it misrepresent the
binding" question: yes, by omission.

--- F6  MEDIUM  The export hardcodes the digest algorithm and does not validate the prefix
qbap.py:1996, qbap.py:2000 -> {"sha384": entry["digest"].split(":",1)[1]}

Repro: manifest with subject digest "md5:aaaa..." verifies; the export claims
digest algorithm ['sha384'] with the md5 bytes. A digest with no ":" at all
makes the export crash with IndexError.

Impact: downstream in-toto tooling looks the subject up under the wrong
algorithm. The manifest's own digest prefix is never validated either.

--- F7  MEDIUM  A failed artifact check burns the nonce, contradicting the code's own comment
qbap.py:1960-1963 ("Record only after every check has passed, so a corrupted
bundle cannot burn a legitimate nonce") vs qbap.py:2451 (check_artifacts runs
AFTER verify_manifest has already recorded the nonce)

Repro:
  $ qbap.py verify --bundle full.json --keys keys.json --ledger L --model wrong.bin
    rc=2  ERROR: ARTIFACT MISMATCH: model: local file digest ... != signed digest ...
    ledger L now contains the nonce
  $ qbap.py verify --bundle full.json --keys keys.json --ledger L --model model.bin
    rc=2  ERROR: REPLAY: nonce already used
The legitimate bundle can never be verified again on that ledger.

--- F8  MEDIUM  Replay protection is opt-in and off by default
qbap.py:1949/1963 (ledger only when not None), qbap.py:2398 (--ledger default None)

Repro: 3 consecutive "qbap.py verify --bundle full.json --keys keys.json" with
no --ledger -> rc=0 VERIFIED every time. With --ledger the 2nd attempt fails
with REPLAY.
Additional: the ledger is per-verifier (no cross-verifier protection), and
check()/record() are not atomic, so two concurrent verifiers can both pass the
check before either records (TOCTOU at qbap.py:1949 vs 1963).

--- F9  LOW  extra_context silently overrides the core binding fields
qbap.py:1827-1828 (header["context"].update(extra_context))

Repro:
  seal(..., origin="spiffe://good/x",
       extra_context={"origin":"spiffe://ATTACKER/evil",
                      "expires_at":"9999-01-01T00:00:00Z"})
  -> manifest context.origin  = spiffe://ATTACKER/evil
  -> manifest context.expires_at = 9999-01-01T00:00:00Z
  -> verify_manifest ACCEPTED
The caller's own origin argument is discarded, and the bundle effectively never
expires. Footgun: any caller passing user-controlled data into extra_context
loses origin and expiry binding.

--- F10 LOW  The "trusted clock" is a caller-supplied argument
qbap.py:1941 (now = now or _utcnow()), qbap.py:1943-1946

Repro: a properly forged bundle with expires_at=2000-01-01 is rejected with
the real clock, but verify_manifest(..., now=1999-06-01) ACCEPTS it.
The library has no trusted-time source; it trusts the caller. The CLI is fine
(it uses the system clock). The design review's verification order requires
"check expires_at against a trusted clock".

--- F11 LOW  Duplicate JSON keys are accepted, not rejected (RFC 8785 section 3.2.3)
qbap.py:2445 / all json.load / json.loads call sites (no object_pairs_hook)

Repro: inject "origin": "spiffe://ATTACKER/evil" BEFORE the real origin key in
the manifest -> rc=0 VERIFIED, the injected value is silently discarded by
Python's last-wins rule. A parser that keeps the FIRST occurrence (or that
errors) sees the attacker value while QBAP said VERIFIED.
Dangerous direction is closed: with the attacker's duplicate placed LAST the
value wins, the canonical bytes change and verification fails with
SIGNATURE INVALID (verified for origin, model, software, manifest, signature
and ciphertext duplicates).

--- F12 LOW  The bundle envelope is unauthenticated
qbap.py:1845-1846 (bundle keys), qbap.py:1912+ (verify_manifest ignores qbap_version)

Repro: change bundle["qbap_version"] to "QBAP-v0" -> still VERIFIED. Add any
top-level field to the bundle -> still VERIFIED. The authoritative version is
manifest["version"], which IS checked (qbap.py:1921) and IS signed. A consumer
that trusts bundle["qbap_version"] for negotiation is misled.

--- F13 LOW  The verifier process holds the signing private key
qbap.py:2443 (_verify -> Keyring.load(args.keys)), qbap.py:1727-1738 (keygen
writes both private keys in plaintext JSON)

trust_anchor() correctly excludes the signer private key, but the CLI verify
path loads the whole keyring file, which contains signer.dsa_sk. The verifier
host should hold public trust material only.

--- F14 LOW  Non-QbapError exceptions escape the CLI as tracebacks
qbap.py:2482-2486 (top level catches only QbapError); ValueError from
AES-GCM (qbap.py:1512), TypeError from JCS (qbap.py:1595/1601),
UnicodeEncodeError from a lone surrogate in a JSON string.

Repro: a manifest containing 1.0 / NaN / Infinity / "\ud800" -> rc=1 with a
Python traceback instead of "ERROR: ...". A GCM AAD mismatch likewise raises
ValueError. Fail-closed (non-zero exit) but noisy, and it also breaks the
demo's tamper table, which only catches QbapError (qbap.py:2185).

--- F15 LOW  Local-artifact comparison is opt-in and can be applied partially
qbap.py:1888-1910 (check_artifacts), qbap.py:2399-2402 (--software/--model default None)

"qbap.py verify --bundle b --keys k --software agent.so" with a WRONG model.bin
on disk -> rc=0. The model is never compared unless --model is also passed.
The docstring at qbap.py:1891-1894 says "A verifier that never makes this
comparison is trusting a name, not a binary", but the default posture does not
make it.

--- F16 NOT-A-BUG (design gap)  No independent component signatures or revocation
The design review (section 5, "Two signatures or one?") asks for software and
model to be signed under their own keys with signer_key_id, so each can be
revoked independently. The implementation binds both under one manifest
signature with no signer_key_id and no revocation path. Subjects also carry no
per-component signature. Not a bug in the code as written, but the code does
not implement the review's recommended shape.

===========================================================================
ATTACKS THAT SUCCEEDED (a bundle verified when it should not have)
===========================================================================
 1. Seal with no software and no model at all -> VERIFIED (F2).
 2. Seal with software only (no model) -> VERIFIED (F2).
 3. Re-seal consistently with algs downgraded to MD5/ML-DSA-44/ML-KEM-512/
    AES-128-GCM -> VERIFIED, and the lie is exported (F4).
 4. Re-seal consistently with an extra "dataset" subject -> VERIFIED, and the
    export drops it (F5).
 5. Re-seal consistently with subject digest "md5:..." -> VERIFIED, and the
    export relabels it sha384 (F6).
 6. Re-seal consistently with expires_at=2000 and verify with now=1999 ->
    VERIFIED (F10).
 7. extra_context overriding origin/expires_at -> the ATTACKER's origin is what
    gets bound (F9).
 8. Duplicate JSON key injected before the real one -> VERIFIED (F11).
 9. bundle["qbap_version"] changed, or extra top-level bundle fields -> VERIFIED (F12).
10. Default in-toto export -> an envelope with zero signatures, fully mutable (F1).
11. in-toto export of a bundle that verify rejects -> a fresh valid DSSE
    signature over the attacker's manifest (F3).
12. Failed artifact check -> nonce burned -> the legitimate bundle then fails
    with REPLAY (F7).
13. Same bundle verified N times without --ledger (F8).

===========================================================================
ATTACKS THAT FAILED (correctly rejected), and why
===========================================================================
Substitution of every signed field — rejected with SIGNATURE INVALID:
  software digest, model digest, origin, context.nonce, expires_at, issued_at,
  algs (aead/sig/hash), algs removed, subjects.model added, subjects replaced by
  a list, signer_id, version, payload.kem_ciphertext, payload.aead_nonce,
  ciphertext_digest removed, ciphertext_digest swapped, extra manifest field,
  extra context key.
  Why: the signature is over canonical_json(manifest), which contains all of
  them. I confirmed the signed bytes literally contain the software digest,
  the model digest, the origin and the ciphertext digest, and that changing one
  hex character of the software digest changes the signed message. Keeping a
  valid signature would require an ML-DSA-65 forgery (FIPS 204), i.e. breaking
  the primitive, which the brief states is bit-exact vs an independent
  implementation. ML-DSA-65 signing is deterministic here, and a signature
  never re-verifies on a different message.

Ciphertext substitution -> CIPHERTEXT DIGEST MISMATCH (empty, random, truncated tag).

Re-signing a tampered manifest with the legitimate signer key -> rejected by the
AEAD, not by the signature ("AES-GCM authentication failed"). This is a positive
result: the AAD binding is independent of the signature. Any change to any AAD
field (including algs) invalidates the ciphertext even when the signature is
validly re-issued.

Duplicate key with the attacker's value LAST -> SIGNATURE INVALID (origin,
model, software, manifest, signature, ciphertext) — Python keeps the last
occurrence, so the canonical bytes change and the signature no longer matches.

233-mutation recursive fuzz over every manifest leaf (delete / null / empty /
int / list / dict / bool / value-flip at every level) -> 0 acceptances at the
manifest level. (The 49 acceptances reported by the harness were my own path
handling adding harmless extra top-level bundle keys, not manifest mutations.)

Future issued_at -> NOT YET VALID. Past expires_at -> EXPIRED.
Replayed bundle with the same ledger -> REPLAY.
Corrupted bundle -> does not burn the nonce (the ledger file was not even
created) — this invariant holds for signature/expiry/AEAD failures; it does
NOT hold for the artifact check (F7).

===========================================================================
CATEGORY-BY-CATEGORY SUMMARY
===========================================================================
1. BINDING COMPLETENESS — alteration: secure. Omission: NOT secure (F2).
   algs downgrade: not enforced (F4). Extra subject: secure at the QBAP layer,
   dropped by the export (F5). expires_at: secure, modulo the caller-controlled
   clock (F10). Software/model substitution: the digests are bound, but the
   verifier only compares them to local files when the operator passes
   --software/--model (F15).
2. KEY SEPARATION — CONFIRMED correct. With the KEM shared secret pinned:
   key(honest sw/model/origin) == key(evil sw/model/origin) -> True, so no
   digest is key material. key(A) != key(C) for a different context nonce ->
   True, and the HKDF salt is exactly the context nonce. The AAD differs
   whenever any of the four change. Independent recomputation
   HKDF-SHA384(ss, context_nonce, "QBAP-v1|enc", 32) reproduces the AEAD key
   exactly. The seal-time AAD and the verify-time AAD are byte-identical
   (2094 bytes each in the same test). The ciphertext digest is deliberately
   not in the AAD (it cannot be); the ciphertext is bound by the GCM tag and by
   the signature.
3. CANONICALIZATION — no collision found. JCS rejects floats/NaN, -0 and 0
   canonicalize identically to "0" (correct), True and 1 differ, NFC and NFD
   unicode differ (correct per RFC 8785), big ints are emitted exactly (RFC
   8785 would reject them; harmless here). The verifier RE-CANONORIZES rather
   than trusting the stored bytes — a reordered/whitespaced bundle still
   verifies, which is correct JCS behaviour but means the wire bytes are not
   authenticated (F11 covers the parser-differential consequence).
4. FAIL-OPEN PATHS — none in verify_manifest: every exception handler in the
   file is fail-closed (mldsa65.verify catches everything and returns False at
   qbap.py:1322; unb64 and _parse_iso re-raise QbapError). The fail-open paths
   are in the SURROUNDING commands: the in-toto export (F1, F3), the optional
   artifact check (F7, F15), and the optional ledger (F8).
5. REPLAY — opt-in only (F8); nonces are random and unique (25/25 distinct,
   32 bytes, secrets.token_bytes); a caller-supplied nonce can be reused
   (seal(nonce=...)), which reuses the AEAD key across two payloads with
   different GCM nonuses (GCM-safe, but it breaks nonce-uniqueness semantics
   and the second bundle is rejected by the ledger).
6. IN-TOTO EXPORT — with --keys the DSSE signature is over the PAE exactly as
   the spec requires (verified: sig over PAE verifies, sig over the raw payload
   does not), and tampering breaks it. Without --keys the envelope is
   unsigned (F1). The export drops bound subjects (F5), hardcodes the digest
   algorithm (F6), embeds an unverifiable manifest_signature, and signs
   unverified bundles (F3).

===========================================================================
DESIGN REVIEW vs CODE
===========================================================================
Implemented correctly vs the review's "corrected design" (section 5):
 four digests moved out of key material into the AEAD AAD (the review's
 single highest-value change) - DONE and verified;
 HKDF-SHA384(salt=nonce, ikm=ss, info="QBAP-v1|enc") - DONE and verified;
 AES-256-GCM with the manifest as AAD - DONE;
 ML-KEM-768 + ML-DSA-65 - DONE (primitives verified elsewhere);
 canonical encoding (RFC 8785) - DONE and clean;
 nonce + expiry + issued_at - DONE;
 subject digests in the signed manifest - DONE.
Not implemented / diverging:
 no required-subject policy (F2) - the review assumes all four are present;
 no algs enforcement (F4) - the review's rev 4 asks for negotiated identifiers;
 replay set is opt-in and per-verifier (F8) - the review asks for it as a
   lifecycle primitive;
 no revocation path, no transparency log, no separate component signatures
   (F16) - the review lists all of these as missing;
 no EAT/RATS or TPM origin attestation - origin remains a self-asserted
   string in a signed manifest (the review's rev 4, section 4, notes that
   "hash verified origin proves nothing - origins need attestation evidence");
 the in-toto export path is not the "profile over in-toto/DSSE" the review
   recommends, because in its default form it emits an unsigned envelope (F1)
   and will sign unverified manifests (F3).
