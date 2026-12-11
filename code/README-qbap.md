# QBAP - Quad-Bound Post-Quantum Attestation Protocol

A single-file, zero-dependency reference implementation of a protocol that binds
**signed software + signed model + transaction origin + encrypted payload** into
one verifiable unit.

```bash
python3 qbap.py demo        # end-to-end demo with tamper detection
python3 qbap.py selftest    # cryptographic selftest (16 checks)
```

No installation. No repository. No third-party packages. Copy `qbap.py` anywhere
and run it.

---

## Why this protocol exists

The original design derived the encryption key from a salted combination of all
four component hashes. That is broken in two independent ways:

**1. Public digests are not secrets.** The software and model digests are
computable by anyone who can download the artifacts - that is what makes them
verifiable in the first place. They contribute *zero* entropy to a key. If the
salt travels with the message, the key is publicly computable and confidentiality
is exactly zero. If the salt is secret, the scheme is a pre-shared-key scheme in
disguise.

**2. The ciphertext hash is circular.** A hash of the encrypted data cannot be
an input to the key that produces the encryption. There is no fixed point to
solve. (Hashing the *plaintext* instead publishes a guess-and-check oracle for
any low-entropy payload.)

### The fix

Bind the digests as **AEAD associated data**, not as key material:

```
shared_secret = ML-KEM.Decaps(kem_ciphertext, recipient_sk)
K_enc         = HKDF-SHA384(salt = nonce, ikm = shared_secret, info = "QBAP-v1|enc")
AAD           = canonical_manifest_bytes      # contains all four digests
ciphertext    = AES-256-GCM(K_enc, nonce, plaintext, AAD)
```

AAD is authenticated but not encrypted - exactly the semantics of "these four
things are bound to this ciphertext". The key comes only from the ML-KEM shared
secret, which an attacker cannot compute.

---

## Crypto

| Layer | Algorithm | Standard |
|---|---|---|
| Key establishment | ML-KEM-768 | FIPS 203 (Aug 2024) |
| Signatures | ML-DSA-65 | FIPS 204 (Aug 2024) |
| Bulk encryption | AES-256-GCM | SP 800-38D |
| Digests | SHA-384 | FIPS 180-4 |
| Key derivation | HKDF-SHA384 | RFC 5869 |
| Canonical encoding | JCS | RFC 8785 |
| Attestation export | in-toto Statement v1 | in-toto spec |

ML-KEM-768 and ML-DSA-65 are implemented **in this file in pure Python**
(stdlib only), because no production-grade Python PQ library was available in
the target environment. They are validated bit-exactly against an independent
audited implementation - see *Validation* below - but they are **slow**:
milliseconds become tens of milliseconds. For production, swap in a native
FIPS 203/204 implementation and keep the protocol layer unchanged.

---

## Verification order

```
1. ML-DSA-65 signature over the canonical manifest
2. expiry against a trusted clock
3. replay check on the transaction nonce
4. ciphertext digest
5. AEAD open  <- enforces the four-way binding
```

The nonce is recorded only after **every** check passes, so a corrupted bundle
cannot burn a legitimate nonce.

---

## CLI

```bash
# Generate keys (ML-KEM recipient keypair + ML-DSA signer keypair)
python3 qbap.py keygen --out keys.json --signer-id acme-signer

# Seal a payload, binding a software artifact and a model artifact
python3 qbap.py seal \
    --payload invoice.bin \
    --software agent.so \
    --model model.safetensors \
    --origin spiffe://acme/ns/prod/runner \
    --keys keys.json \
    --out bundle.json

# Verify and decrypt (add --ledger for replay protection)
python3 qbap.py verify --bundle bundle.json --keys keys.json \
    --out recovered.bin --ledger nonces.txt

# Export as an in-toto Statement v1 in a DSSE envelope
python3 qbap.py in-toto --bundle bundle.json --out envelope.json
```

---

## Library use

```python
import qbap

kr = qbap.Keyring.generate("acme-signer")
trust = kr.trust_anchor()

bundle = qbap.seal(
    b"payload",
    software="agent.so",
    model="model.safetensors",
    origin="spiffe://acme/ns/prod/runner",
    keyring=kr,
)

manifest, plaintext = qbap.verify_manifest(bundle, trust)
```

---

## Validation

The cryptographic primitives are checked against an **independent audited
implementation** (noble, FIPS 203/204/205), not merely against themselves:

| Check | Result |
|---|---|
| ML-KEM-768 keygen / encaps / decaps, 3 vectors | bit-exact |
| ML-DSA-65 keygen / deterministic sign / verify, 3 vectors | bit-exact |
| Oracle decrypts *our* ML-KEM ciphertext | pass |
| Oracle verifies *our* ML-DSA signature | pass |
| ML-KEM implicit rejection on a modified ciphertext | pass |
| AES-256-GCM vs native `cryptography` library, 40 random cases | byte-exact |
| AES-256 known answer (FIPS 197 C.3) | pass |
| AES-256-GCM known answers (NIST SP 800-38D TC13/TC14) | pass |
| HKDF-SHA384 vs native `cryptography` library, 10 random cases | byte-exact |
| QBAP tamper cases (8 variants + replay) | all rejected |
| Full CLI round trip, in-toto export, replay rejection | pass |
| DSSE envelope verifies under the standard PAE rule | pass |
| Tampered DSSE payload / wrong key | rejected |
| Local artifact swapped after signing | detected |

Run `python3 qbap.py selftest` to reproduce the self-contained subset - the
known-answer hashes are embedded, so it needs no network and no libraries.

---

## Design notes

**Canonical encoding is mandatory.** The manifest is serialized with RFC 8785
(JCS) before signing, so a signer and a verifier that agree on the manifest
always agree on the signed bytes. Key order, escaping and integer formatting
are deterministic - this is the class of bug behind JWT/JWS
parsing-differential vulnerabilities. Floats are rejected outright: ECMAScript
number formatting is subtle and no part of this manifest needs it.

**Profile, not a new protocol.** `qbap.py in-toto` renders the bundle as an
in-toto Statement v1 with multiple subjects inside a DSSE envelope, so existing
provenance tooling (Sigstore, SLSA, in-toto verifiers) can consume it. The
four-way binding is the contribution; the envelope is borrowed.

The DSSE signature covers **PAE(payloadType, payload)** - the rule a standard
DSSE verifier applies - not the raw payload and not the manifest. Pass
`--keys` to emit a genuine DSSE-native signature; the manifest signature is
kept in the predicate as `manifest_signature` so the two cross-reference.

**A signature proves "these bytes were signed", not "these bytes are
installed."** This is the most important operational caveat. If a verifier
only checks the bundle, an attacker who swaps the binary on disk *after*
signing goes undetected. Compare the signed digests against the bytes the
verifier actually holds:

```bash
python3 qbap.py verify --bundle bundle.json --keys keys.json \
    --software ./agent.so --model ./model.safetensors
```

which fails with `ARTIFACT MISMATCH` if either local file differs from what
was signed. In library form, call `qbap.check_artifacts(manifest, software=...,
model=...)`.

**What this is not.** This is a reference implementation, not a hardened
production library. It has no constant-time guarantees for the ML-KEM/ML-DSA
code, no HSM integration, no key revocation, and no transparency log. The
protocol layer is what you would keep; the primitives are what you would
replace.

See `qbap-design-review.md` for the full design review, including the gap
analysis against Sigstore, SLSA, TUF, RATS/EAT and CycloneDX ML-BOM.
