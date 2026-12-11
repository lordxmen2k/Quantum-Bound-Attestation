# Design Review — Quad-Bound PQ Attestation Protocol (QBAP)

**Reviewer note:** assessing the proposed scheme — *signed software (hash-verified) + signed model (hash-verified) + transaction origin (hash-verified) + encrypted data (hash-verified), keyed via a salted combination of all four hashes.*

**Verdict:** The **binding structure** is the right idea and is a real contribution. The **key derivation** is fatally broken, the **"hash verified"** framing conflates two different properties, and the scheme as written is **not quantum resistant** because no PQ algorithm has been specified. Fix those three and you have a strong protocol; leave them and you have a design review finding that a hostile reviewer will find in an afternoon.

---

## 1. The fatal flaw: four public digests cannot be key material

The scheme derives the encryption key from a salted combination of all four component hashes. Let's trace the entropy of that key.

| Component | Public? | Why |
|---|---|---|
| `H(software)` | **Yes** | Software is distributed. Everyone computes the same digest. |
| `H(model)` | **Yes** | Model weights are downloaded. Everyone computes the same digest. |
| `H(origin)` | **Yes** | Origin identity is by definition a public identifier. |
| `H(encrypted data)` | **Circular** | See below. |
| `salt` | ??? | Depends on distribution. |

**Case A — salt is transmitted or public.** Then the entire key is computable by anyone who holds the ciphertext and the manifest. The scheme provides **no confidentiality whatsoever**. Anyone who downloads the model and the software can decrypt the payload.

**Case B — salt is secret.** Then the *only* secret in the key is the salt. `H(software)` and `H(model)` are deterministic functions of artifacts the attacker already possesses, so they contribute **zero entropy**. The scheme is cryptographically equivalent to a pre-shared-key scheme with extra steps.

**Case C — `H(encrypted data)` means a hash of the ciphertext.** Then the scheme is **circular and not constructible**: you cannot compute the ciphertext digest before you encrypt with a key derived from that digest. There is no fixed point to solve here. If you instead mean a hash of the *plaintext*, you have a hash of the secret committed in the clear — for any low-entropy or guessable payload (a flag, a yes/no, a known-schema record) that is a **guess-and-check oracle** for the attacker, and it leaks the payload without any key knowledge.

### The minimal fix (preserves most of your design)

Drop `H(ciphertext)` from the **key input** and make it an **output field**:

```
key = KDF(salt, H(software) || H(model) || H(origin))   // salt is secret, PSK-style
manifest.hashes.encrypted_data = H(ciphertext)           // computed after encryption
```

This removes the circularity. Confidentiality now rests on the salt, and the three digests give you the **binding** property you wanted (you cannot swap the model or the software without invalidating the ciphertext).

### The better fix (what I would actually build)

Keep **all four** digests, but move them out of the key and into the **AEAD associated data**. AEAD's AAD is authenticated-but-not-encrypted, which is exactly the semantics "these four things are bound to this ciphertext":

```
shared_secret = ML-KEM.Decaps(encaps(ML-KEM-768, recipient_pk))
K_enc         = HKDF-SHA384(salt = nonce, ikm = shared_secret, info = "QBAP-v1|enc")
K_wrap        = HKDF-SHA384(salt = nonce, ikm = shared_secret, info = "QBAP-v1|wrap")

AAD  = canonical_manifest_bytes   // contains all four digests
ct   = AES-256-GCM(K_enc, nonce, plaintext, AAD)
```

Now the four hashes do exactly what you wanted — bind software, model, origin, and payload into one inseparable unit — while key material comes from a PQ key-establishment mechanism that an attacker cannot compute.

---

## 2. "Hash verified" conflates two distinct properties

These are not the same thing and they have different failure modes:

| Property | Mechanism | Detects | Does **not** detect |
|---|---|---|---|
| **Integrity** | Hash | Accidental corruption; tampering by someone who can't recompute the hash | An attacker who can recompute the hash — i.e. anyone who has the artifact |
| **Authenticity / provenance** | Signature over the digest, chained to a trust anchor | Substitution, forgery, wrong signer | Compromise of the signing key; a compromised-but-correctly-signed artifact |

The scheme already has signatures for software and model, and **a signature commits to the digest**. So verifying the hash adds no verification power that the signature did not already provide. It is useful for **content addressing** (referencing the artifact, dedup, cache invalidation) — that is its real job, and it is a good one.

Two corollaries worth internalizing:

- **A hash verifies nothing against an adversary.** It only verifies against *corruption*. If the artifact and its hash travel together over the same channel, an attacker who modifies the artifact simply recomputes the hash. Only the signature prevents that.
- **Signing a hash vs. signing the data is the same thing.** Choose one canonical form (sign the digest — it is standard and it is what in-toto does) and never have two.

---

## 3. Where the quantum resistance actually comes from

This is the most important correction. **Hashing is not what makes a protocol quantum resistant.** SHA-256 and SHA-384 are already fine — Grover reduces preimage security to `2^128`/`2^192`, and the best known quantum collision attack on SHA-256 (eprint 2021/292) only beats the generic bound when you have `S < 2^12` quantum computers, which is out of reach for decades. NIST SP 800-107 Rev. 1 keeps SHA-256 approved, and BSI TR-02102-1 approves SHA-256/SHA-384/SHA-512 for all listed mechanisms.

The quantum risk lives in the **public-key** layer. If "signed software" and "signed model" mean RSA, ECDSA, or Ed25519, **the whole protocol is broken by Shor's algorithm** and none of the hashing sophistication saves it.

| Layer | Quantum-vulnerable today | Quantum-resistant target | Status (Dec 2026) |
|---|---|---|---|
| Signatures | RSA, ECDSA, Ed25519 | **ML-DSA-65** (FIPS 204) · **SLH-DSA** (FIPS 205, hash-based) · composite | FIPS 204/205 published Aug 2024. **FIPS 206 (FN-DSA) not yet published** — do not plan on it |
| Hybrid signatures | — | Composite ML-DSA + classical, e.g. **RFC 10073** for X.509 | RFC 10073 published |
| Key establishment | ECDH | **ML-KEM-768** (FIPS 203) · hybrid **X25519MLKEM768** | RFC 9954 (hybrid KEX TLS 1.3), RFC 10024 (ECDHE-MLKEM), RFC 9935 (ML-KEM X.509 OIDs). `draft-ietf-tls-mlkem` in RFC Editor queue |
| Bulk encryption | AES-128 | **AES-256** (retains ~128 bits under Grover) | fine, already standard |
| Hashing | SHA-1 | **SHA-384** (192-bit collision) | Prefer ≥384-bit output for long-lived evidentiary value (BSI TR-02102-1 §5.3.5) |

**Deadlines that should drive your schedule** (NIST IR 8547, Oct 2026):
- Quantum-vulnerable public-key crypto **deprecated after 2030**, **disallowed after 2035**.
- EO 14412 + OMB M-26-15: high-value / high-impact systems must adopt PQ **key establishment by 31 Dec 2030** and PQ **digital signatures by 31 Dec 2031**.
- NSM-10 target: 2035 for the overall federal migration.

Your protocol is a PQ-signature-and-KEM protocol. The signatures and the KEM are the whole story.

---

## 4. What your scheme is missing (and already exists)

Your four components map onto a well-trodden, already-standardized landscape. Every gap below has an existing answer — which is good news, because it means you can compose rather than invent.

| Your component / need | Existing standard | Gap in your design |
|---|---|---|
| Signed software artifact | **Sigstore / Cosign** + Rekor transparency log; **SLSA** L1–L3 | No trust anchor, no key lifecycle |
| Signed model artifact | **CycloneDX ML-BOM** (v1.5+, ECMA-424); **KitOps ModelKit** attestation format; in-toto Statements over model digests | No model provenance link (dataset → training run → weights) |
| Atomic binding of 4 artifacts | **in-toto Statement v1** with **multiple subjects** + **DSSE** envelope | You need exactly this primitive — it already exists |
| Transaction origin | **TPM 2.0** measured boot + TCG Platform Certificates & RIM; **SPIFFE/SPIRE**; **RATS** (RFC 9334) + **EAT** (RFC 9711) | "Hash verified origin" proves nothing — origins need attestation evidence, not a digest |
| Freshness / anti-replay | TUF snapshot + timestamp roles; EAT nonce claims | **No nonce, no expiry, no timestamp anywhere** → trivial replay |
| Revocation / rotation | TUF delegation revocation, root rotation | **No revocation path** for a poisoned model or a burned software key |
| Rollback protection | TUF (mix-and-match, rollback, freeze attacks) | Absent |
| Non-repudiation / public audit | Transparency logs (Rekor, CT-style), RFC 3161 timestamps | Absent |
| Cryptographic agility | Negotiated algorithm identifiers in signed metadata | Absent — hardcoding algorithms makes migration impossible |

**The closest existing art to your actual contribution.** In August 2026, arXiv 2608.00801 argued for *hardware-rooted attestation for AI-agent evidence*, composing IETF RATS with "action evidence packages" (AEPs) — signed, append-only records of what an agent did, who authorized it, and the outcome. Its central finding is precisely your instinct: **a software attestation alone cannot answer "did the specific model version the operator claims to have deployed actually produce this output, on unmodified hardware?"** That question requires binding software + model + origin + output into one verifiable unit — your four-way structure. Separately, MITRE's *Continuous Remote Attestation Framework* v0.9.6 (July 2026) added AI workload attestation controls and GPU TEE attestation guidance to a continuous-attestation framework, and IETF's `draft-gilda-audit-restoration-evidence-01` (Nov 2026) defines AI-agent incident evidence records as in-toto Statement v1 in DSSE envelopes.

So the **gap you are filling is real and recognized**. The right move is to *position your protocol as a profile over these primitives*, not to compete with them.

---

## 5. Corrected design

```
QBAP Manifest (canonical CBOR or JCS-JSON — pick one, version it):

  version:      "QBAP-v1"
  algs:         { hash: "SHA-384", sig: "ML-DSA-65", kem: "ML-KEM-768", aead: "AES-256-GCM" }
  subjects:
    software:   { digest: "sha384:...", name, version, signer_key_id }
    model:      { digest: "sha384:...", name, version, signer_key_id,
                  training_ref: "<dataset/run digest>" }
  payload:
    kem_ciphertext: <ML-KEM-768 encapsulation>
    aead_nonce:     <12 random bytes>
    ciphertext:     <AES-256-GCM>
    plaintext_hash: <sha384:...>   # only if you need a proof independent of decryption
  context:
    origin:       "<SPIFFE ID / DID / X.509 subject>"
    origin_attestation: <EAT / RATS evidence, or TPM quote>
    nonce:        <32 random bytes>
    issued_at:    <RFC 3339>
    expires_at:   <RFC 3339>
  signature:     <ML-DSA-65 over canonical_manifest_bytes>
```

**Key schedule**
```
ss          = ML-KEM.Decaps(kem_ciphertext, recipient_sk)
K_enc       = HKDF-SHA384(salt = nonce, ikm = ss, info = "QBAP-v1|enc")
K_wrap       = HKDF-SHA384(salt = nonce, ikm = ss, info = "QBAP-v1|wrap")
AAD          = canonical_manifest_bytes    # <-- all four digests land HERE
ciphertext   = AES-256-GCM(K_enc, aead_nonce, plaintext, AAD)
```

**Verification order**
1. Canonicalize and re-serialize the manifest; verify the ML-DSA signature against a pinned root.
2. Check `expires_at` against a trusted clock; check `nonce` against your replay set.
3. Verify the origin attestation (EAT/RATS/TPM quote) and its binding to the manifest digest.
4. Decapsulate ML-KEM, derive keys, open AEAD — AAD mismatch fails here, which is exactly the "no component substitution" property you wanted.
5. Compare `subjects.*.digest` against the bytes you actually hold.
6. Anchor the manifest digest in a transparency log for public, timestamped existence proof.

**Design decisions to make explicit**
- **Sign the digest, not the data.** It is what in-toto does and it avoids re-hashing gigabytes of weights on every verification.
- **Do not commit the plaintext hash in the clear** unless you specifically need a proof that survives key loss — it is a guess-and-check oracle for low-entropy payloads.
- **Canonical encoding is mandatory.** Use deterministic CBOR (RFC 8949 §4.2.1) or JCS (RFC 8785). Non-canonical encodings are the root cause of the JWT/JWS parsing-differential malleability class of bugs.
- **Two signatures or one?** Sign the *software* and *model* separately under their own keys (so each can be revoked independently and each has its own trust anchor), then sign the *manifest* with a third key that asserts the combination. Your "one manifest, one trust decision" instinct is right — but keep the component signatures verifiable independently.
- **Hash-verify the model against the *training artifact*, not just the weights.** A hash of weights proves the bytes; an in-toto/SLSA attestation over the training run proves provenance.

---

## 6. Advantages vs. what exists

**Genuine advantages of your approach**
1. **Atomic binding.** One signed unit covers software + model + origin + payload. Existing tools sign each artifact separately and rely on the consumer to stitch them together — the stitching is the weak point, and your structure closes it.
2. **Single trust decision.** One manifest, one signature verification, one policy engine invocation. Operationally far simpler than reconciling N independent attestations.
3. **Content-addressed and cacheable.** Digests make artifacts addressable and make "same model, same software" cheap to assert and to detect.
4. **Verifier-cheap.** Verification is signature-check + AEAD-open. No heavy trusted-compute or TEE requirement on the verifier.
5. **Correctly anticipates the AI-agent gap.** The arXiv 2608.00801 and MITRE v0.9.6 work independently confirms that model-and-hardware-and-output binding is an open, active problem.

**Disadvantages relative to what exists**
1. **The key derivation as specified has zero confidentiality** (§1). This is disqualifying on its own.
2. **Nothing in the design is PQ yet** (§3). "Quantum resistant" is currently a claim about hash functions that were never the weak link.
3. **No freshness, expiry, or anti-replay.** A captured manifest replays forever. TUF has solved this for a decade.
4. **No revocation.** A compromised model signing key, a poisoned model version, a burned software key — no path to invalidate.
5. **"Hash verified" origin is not authentication.** A digest of an origin string proves nothing about who *holds* the origin. That needs attestation evidence (TPM quote, EAT, SPIFFE identity).
6. **Redundant hashing** adds surface area and confusion without adding verification power over the signatures.
7. **Custom protocol = no ecosystem.** Reviewers, auditors, and procurement will ask "why not Sigstore + in-toto + TUF?" A composition that answers that question is worth 10x a bespoke format.
8. **Signature cost is real.** ML-DSA-65 ≈ 3,309 B signature / 1,952 B public key / ~31 ms sign / ~12 ms verify; SLH-DSA ≈ 16,224 B signature / ~77 s sign. Signatures must not be per-transaction at high volume.
9. **No downgrade, rollback, or algorithm-agility protection** — absent entirely.

---

## 7. Recommendations

1. **Do not build a new protocol. Build a new *profile*.** Bind your four components with an in-toto Statement v1 carrying multiple subjects, in a DSSE envelope, signed with ML-DSA-65. You inherit every ecosystem integration for free and your contribution — the four-way binding, the model slot, the origin slot — becomes the differentiating part.
2. **Move all four digests into AEAD AAD.** This is the single highest-value change and it preserves your core intent exactly.
3. **Add the missing lifecycle primitives**: nonce + expiry + trusted clock + replay set (TUF-shaped), plus a revocation story for component signing keys.
4. **Use SLH-DSA only where a hash-based signature is a hard requirement** (e.g. constrained-device firmware roots, where the security argument reduces to hash collision resistance). Everywhere else, ML-DSA-65.
5. **Signatures go over digests, not payloads** — you already have this instinct; just make it explicit and use SHA-384 for the long-lived evidentiary story.
6. **Get the model provenance right**: an ML-BOM + SLSA-style training attestation is what makes `H(model)` mean something beyond "these are the bytes."
7. **Track Sigstore's PQ timeline rather than duplicating it.** Sigstore's Oct 2026 plan targets a production PQC public instance in mid-2027 with strict classical/PQ algorithm isolation; the classical public instance stays up until a 2029–2030 turndown; Cosign ML-DSA support is in flight (sigstore/cosign#5269). Building your own transparency log against that timeline is wasted motion.
8. **Do not build on FIPS 206.** FN-DSA is selected but unpublished as of mid-2026.

**If you want a contribution that is genuinely novel rather than merely good engineering:** the recognized open problem is *hardware-rooted* binding — proving the output came from the specific model on specific unmodified hardware, not merely from software that claims to. A QBAP that binds software + model + origin + payload is a good architecture for that; a QBAP that additionally binds a TPM/attestation-key quote over a model-artefact measurement, with an output-binding protocol folding the payload hash and a fresh appraiser nonce into the quote, would be a publishable extension of the 2026 literature.
