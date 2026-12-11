# Verified Source Ledger — IETF Specifications & Attestation Standards

**Book:** PhD-level book on a post-quantum attestation protocol (Tico Internet LLC)
**Verification date:** 2026-12-11 (UTC)
**Method:** Every identifier below was resolved against the *primary* record — rfc-editor.org (info page **and** RFC plain-text header block), github.com/in-toto, github.com/secure-systems-lab/dsse, slsa.dev, docs.sigstore.dev, theupdateframework.io — by loading the page. The HTTP status shown is what was **actually observed** via `curl -o /dev/null -w '%{http_code}' -L` against the cited URL on the date above. No identifier in this ledger was written from memory.
**Sandbox caveat:** datatracker.ietf.org, ietf.org/archive, and typesense.ietf.org are Cloudflare-blocked from this environment (HTTP **403** for both curl and the built-in fetcher). Items that could *only* be checked on those hosts are marked **UNVERIFIED** in section D rather than guessed.

---

## A. SOURCE LEDGER

| # | Source | Identifier / locator | Verified URL + HTTP status observed | What it supports in the book |
|---|---|---|---|---|
| 1 | IETF — RFC 9954 | **RFC 9954**, *Hybrid Key Exchange in TLS 1.3*, July 2026, **Informational** (Stebila, Fluhrer, Gueron) | https://www.rfc-editor.org/info/rfc9954 — **200**; https://www.rfc-editor.org/rfc/rfc9954.txt — **200** | The generic hybrid-key-exchange construction: concatenation of shared secrets, key-share concatenation, insertion into the TLS 1.3 key schedule. Informational, *not* a Standards Track document. |
| 2 | IETF — RFC 10024 | **RFC 10024**, *Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3*, August 2026, **Proposed Standard / Standards Track** (Kwiatkowski, Kampanakis, Westerbaan, Stebila) | https://www.rfc-editor.org/info/rfc10024 — **200**; https://www.rfc-editor.org/rfc/rfc10024.txt — **200** | The three concrete hybrid groups: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024. Chapter on PQ key agreement. |
| 3 | IETF — RFC 9935 | **RFC 9935**, *Internet X.509 Public Key Infrastructure — Algorithm Identifiers for the Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM)*, March 2026, **Proposed Standard / Standards Track** (Turner, Kampanakis, Massimo, Westerbaan) | https://www.rfc-editor.org/info/rfc9935 — **200**; https://www.rfc-editor.org/rfc/rfc9935.txt — **200** | ML-KEM in X.509/PKIX: the id-alg-ml-kem-* OIDs, SubjectPublicKeyInfo encoding, key-usage rule. The brief's guess ("ML-KEM in X.509") is **confirmed correct**. |
| 4 | IETF — RFC 10073 | **RFC 10073**, *Composite Module-Lattice-Based Digital Signature Algorithm (ML-DSA) for Use in X.509 Public Key Infrastructure*, November 2026, **Proposed Standard / Standards Track** (Ounsworth, Gray, Pala, Klaußner, Fluhrer) | https://www.rfc-editor.org/info/rfc10073 — **200**; https://www.rfc-editor.org/rfc/rfc10073.txt — **200** | Composite ML-DSA signatures in X.509: the 18 registered composite OIDs (1.3.6.1.5.5.7.6.37–.54), prefix/label/CTX construction, DER encoding. The brief's guess ("composite signatures in X.509") is **confirmed correct**. |
| 5 | IETF — RFC 9794 | **RFC 9794**, *Terminology for Post-Quantum Traditional Hybrid Schemes*, June 2025, **Informational** (Driscoll, Parsons, Hale) | https://www.rfc-editor.org/info/rfc9794 — **200**; https://www.rfc-editor.org/rfc/rfc9794.txt — **200** | Canonical vocabulary for the PQ/T book chapters: "traditional algorithm", "post-quantum algorithm", "hybrid", "component algorithm". Use this wording rather than inventing terms. |
| 6 | IETF — RFC 9711 | **RFC 9711**, *The Entity Attestation Token (EAT)*, April 2025, **Proposed Standard / Standards Track** (Lundblade, Mandyam, O'Donoghue, Wallace) | https://www.rfc-editor.org/info/rfc9711 — **200**; https://www.rfc-editor.org/rfc/rfc9711.txt — **200** | EAT claims sets (CWT or JWT form) and the EAT token-type lineage. **CORRECTION: this is NOT TAPS** — see section C. |
| 7 | IETF — RFC 9052 | **RFC 9052**, *CBOR Object Signing and Encryption (COSE): Structures and Process*, August 2022, **Standards Track (STD 96)**, Obsoletes 8152 (Schaad) | https://www.rfc-editor.org/info/rfc9052 — **200**; https://www.rfc-editor.org/rfc/rfc9052.txt — **200** | COSE message structures. **COSE_Sign1 is defined here, in §4.2 ("Signing with One Signer")** — not in RFC 9053. |
| 8 | IETF — RFC 9053 | **RFC 9053**, *CBOR Object Signing and Encryption (COSE): Initial Algorithms*, August 2022, **Informational**, Obsoletes 8152 (Schaad) | https://www.rfc-editor.org/info/rfc9053 — **200**; https://www.rfc-editor.org/rfc/rfc9053.txt — **200** | COSE algorithm registry: EdDSA, ES256/384/512, HMAC, ChaCha20, AES-CCM, etc. **CORRECTION: this is the "algorithms" RFC, and its title is "Initial Algorithms".** |
| 9 | IETF — RFC 9054 | **RFC 9054**, *CBOR Object Signing and Encryption (COSE): Hash Algorithms*, August 2022, **Informational** (Schaad) | https://www.rfc-editor.org/info/rfc9054 — **200**; https://www.rfc-editor.org/rfc/rfc9054.txt — **200** | COSE hash-algorithm identifiers (SHA-256/384/512, SHAKE128/256). **CORRECTION: this is the *hash algorithms* RFC, not the algorithms RFC.** |
| 10 | IETF — RFC 8949 | **RFC 8949**, *Concise Binary Object Representation (CBOR)*, December 2020, **Standards Track (STD 94)**, Obsoletes 7049 (Bormann, Hoffman) | https://www.rfc-editor.org/info/rfc8949 — **200**; https://www.rfc-editor.org/rfc/rfc8949.txt — **200** | The CBOR data model, canonical/deterministic encoding rules, and the major types that COSE and EAT build on. |
| 11 | IETF — RFC 8785 | **RFC 8785**, *JSON Canonicalization Scheme (JCS)*, June 2020, **Informational — Independent Submission** (Rundgren, Jordan, Erdtman) | https://www.rfc-editor.org/info/rfc8785 — **200**; https://www.rfc-editor.org/rfc/rfc8785.txt — **200** | Canonical JSON rules for signing/verifying DSSE JSON payloads. Not an IETF WG document — an independent submission. |
| 12 | IETF — RFC 5869 | **RFC 5869**, *HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*, May 2010, **Informational** (Krawczyk, Eronen) | https://www.rfc-editor.org/info/rfc5869 — **200**; https://www.rfc-editor.org/rfc/rfc5869.txt — **200** | HKDF-Extract / HKDF-Expand equations, salt handling, output-length bound. Used by the TLS 1.3 key schedule and by the book's KDF discussion. |
| 13 | IETF — RFC 2104 | **RFC 2104**, *HMAC: Keyed-Hashing for Message Authentication*, February 1997, **Informational** (Krawczyk, Bellare, Canetti) | https://www.rfc-editor.org/info/rfc2104 — **200**; https://www.rfc-editor.org/rfc/rfc2104.txt — **200** | The HMAC construction (ipad/opad), the base primitive underlying HKDF. |
| 14 | IRTF — RFC 8032 | **RFC 8032**, *Edwards-Curve Digital Signature Algorithm (EdDSA)*, January 2017, **Informational — IRTF** (Josefsson, Liusvaara) | https://www.rfc-editor.org/info/rfc8032 — **200**; https://www.rfc-editor.org/rfc/rfc8032.txt — **200** | Ed25519 (§5.1), Ed448 (§5.2), Ed25519ctx/Ed25519ph. The traditional algorithm in the composite ML-DSA instantiations. |
| 15 | IETF — RFC 8446 | **RFC 8446**, *The Transport Layer Security (TLS) Protocol Version 1.3*, August 2018, **Standards Track**, Obsoletes 5077, 5246, 6961 (Rescorla) | https://www.rfc-editor.org/info/rfc8446 — **200**; https://www.rfc-editor.org/rfc/rfc8446.txt — **200** | The TLS 1.3 key schedule (PSK to Early Secret to Handshake Secret to Main Secret), key_share, NamedGroup negotiation — the substrate RFC 9954/10024 amend in practice. |
| 16 | IETF — RFC 9334 | **RFC 9334**, *Remote ATtestation procedureS (RATS) Architecture*, January 2023, **Informational** (Birkholz, Thaler, Richardson, Smith, Pan) | https://www.rfc-editor.org/info/rfc9334 — **200**; https://www.rfc-editor.org/rfc/rfc9334.txt — **200** | The RATS role/artifact vocabulary: attester, verifier, relying party, endorser, reference values, evidence, attestation result, appraisal policy. |
| 17 | in-toto | **in-toto/attestation release v1.2.0**, published **2026-03-18T17:52:36Z**; spec version string in spec/v1/README.md is **"Version: v1.2"** | https://github.com/in-toto/attestation — **200**; https://github.com/in-toto/attestation/releases/tag/v1.2.0 — **200**; https://raw.githubusercontent.com/in-toto/attestation/v1.2.0/spec/v1/statement.md — **200**; .../spec/v1/envelope.md — **200** | The current in-toto attestation layers: Envelope -> Statement -> Predicate -> Bundle. Statement v1 schema, envelope requirements, media types. |
| 18 | in-toto | in-toto/in-toto-spec — **does not exist** | https://github.com/in-toto/in-toto-spec — **404** | Negative result. The classic framework spec lives at **in-toto/specification** (formerly in-toto/docs, repo id 87951491, redirected); https://github.com/in-toto/specification — **200**; tags v1.0, v0.9; last commit 2026-07-24. |
| 19 | DSSE | **DSSE v1.0.2** (secure-systems-lab/dsse), dated **May 10, 2024** in both envelope.md and protocol.md | https://github.com/secure-systems-lab/dsse/blob/v1.0.2/envelope.md — **200**; https://raw.githubusercontent.com/secure-systems-lab/dsse/v1.0.2/protocol.md — **200** | The DSSE JSON Envelope (payload / payloadType / signatures) and the **PAE (Pre-Authentication Encoding)** definition. This is the exact tag the in-toto v1.2.0 envelope spec cites as "DSSE v1.0". |
| 20 | SLSA | **SLSA v1.2** (tag v1.2 on slsa-framework/slsa); spec restructured into tracks | https://slsa.dev/spec/v1.2/provenance — **200**; https://slsa.dev/spec/v1.2/build-track-basics — **200**; https://github.com/slsa-framework/slsa/releases/tag/v1.2 — **200** | The current SLSA build provenance predicate and the build-level definitions. **Note: slsa.dev/spec/v1.2/levels is 404 — v1.2 moved levels to build-track-basics.** |
| 21 | SLSA | SLSA provenance **predicate type URI** https://slsa.dev/provenance/v1 (unchanged in v1.2) | https://slsa.dev/spec/v1.2/provenance — **200**; source: https://raw.githubusercontent.com/slsa-framework/slsa/v1.2/docs/spec/v1.2/build-provenance.md — **200** | The in-toto predicateType value that identifies SLSA build provenance. Unchanged across v1.0 to v1.2 because minor versions do not bump the URI. |
| 22 | SLSA | SLSA v1.2 build levels: **Build L0, L1, L2, L3** (L4 appears only in an HTML comment as a *future* possibility) | https://raw.githubusercontent.com/slsa-framework/slsa/v1.2/docs/spec/v1.2/build-track-basics.md — **200** | The level ladder for the book: L0 No guarantees / L1 Provenance exists / L2 Hosted build platform / L3 Hardened builds. |
| 23 | Sigstore | **Sigstore docs** (current revision, no numeric version string; site at docs.sigstore.dev) | https://docs.sigstore.dev/ — **200**; https://docs.sigstore.dev/about/faq/ — **200** | Sigstore architecture narrative: keyless signing, Rekor, Fulcio, bundle format. |
| 24 | Sigstore | **Rekor** — transparency log; public instance rekor.sigstore.dev; latest release **v1.6.5 (2026-11-22)** | https://github.com/sigstore/rekor — **200**; https://github.com/sigstore/rekor/releases — **200**; https://docs.sigstore.dev/logging/overview/ — **200** | The transparency-log leg of the attestation trust chain; inclusion/consistency proofs. |
| 25 | Sigstore | **Fulcio** — free code-signing CA issuing X.509 certs valid for **10 minutes** from an OIDC email; latest release **v1.10.2 (2026-11-22)** | https://github.com/sigstore/fulcio — **200**; https://github.com/sigstore/fulcio/releases — **200**; https://docs.sigstore.dev/certificate_authority/overview/ — **200** | The certificate-issuance leg; ephemeral certificate binding identity to signing key. |
| 26 | Sigstore | **"Post-Quantum Cryptography for Sigstore"**, blog post dated **Oct 2, 2026**, by *Sigstore TSC & Community Chair* | https://blog.sigstore.dev/pqc-sigstore/ — **200** | The primary source for Sigstore's PQ plan: ML-DSA, keyless log proof, ML-DSA-signed TUF repo, Rekor v2 pause. **The PQ public instance is targeted for mid-2027, not 2026** — see section C. |
| 27 | Sigstore | Earlier timeline post: *"Sigstore & Post-Quantum Cryptography (2025)"* | https://blog.sigstore.dev/post-quantum-2025/ — **200** | Prior art referenced by the Oct 2026 post for the timeline change. |
| 28 | TUF | **TUF specification v1.0.37**, released **2026-10-08T14:30:48Z**; site renders Version: 1.0.37 | https://theupdateframework.io/specification/latest/ — **200** (redirects to theupdateframework.github.io/specification/latest/); https://github.com/theupdateframework/specification/releases/tag/v1.0.37 — **200** | The threshold-update framework used to distribute Sigstore root metadata; the target of Sigstore's proposed ML-DSA-signed PQ repo. |
| 29 | TUF | TUF **top-level roles**: Root, Targets, Snapshot, Timestamp (+ optional Mirrors) | https://raw.githubusercontent.com/theupdateframework/specification/v1.0.37/tuf-spec.md — **200** | Role definitions for the TUF chapter: four fundamental top-level roles and one optional. |

---

## B. SPECIFICATION EXTRACTS

All extracts below were copied from the primary sources named in the annotation, not paraphrased from memory.

### B.1 in-toto Statement v1 — field list
**Source:** in-toto/attestation **v1.2.0**, spec/v1/statement.md (https://raw.githubusercontent.com/in-toto/attestation/v1.2.0/spec/v1/statement.md — **200**)

Schema, verbatim:

    {
      "_type": "https://in-toto.io/Statement/v1",
      "subject": [
        {
          "name": "<NAME>",
          "digest": {"<ALGORITHM>": "<HEX_VALUE>"}
        },
        ...
      ],
      "predicateType": "<URI>",
      "predicate": { ... }
    }

Field list and requiredness, verbatim from the spec's "Fields" section:

| Field | Type | Required? | Spec text (verbatim) |
|---|---|---|---|
| _type | string (TypeURI) | **required** | "Identifier for the schema of the Statement. Always https://in-toto.io/Statement/v1 for this version of the spec." |
| subject | array of ResourceDescriptor objects | **required** | "Set of software artifacts that the attestation applies to. Each element represents a single software artifact. Each element MUST have digest set." Subjects are assumed immutable; if set, name and uri SHOULD be unique within subject. "Subject artifacts are matched purely by digest, regardless of content type." |
| predicateType | string (TypeURI) | **required** | "URI identifying the type of the Predicate." |
| predicate | object | **optional** | "Additional parameters of the Predicate. Unset is treated the same as set-but-empty. MAY be omitted if predicateType fully describes the predicate." |

Parsing rules that apply (from spec/v1/README.md, v1.2.0): unrecognized fields MUST be ignored; each type carries a SemVer2 version and the TypeURI reflects the major version; "NOTE: 0.X versions are considered major versions"; extension fields are permitted; the **monotonic principle** — "ignoring an attestation, or a field within an attestation, will never turn a DENY decision into an ALLOW".

### B.2 DSSE Envelope v1.0.2 — JSON field names and PAE
**Source:** secure-systems-lab/dsse **v1.0.2**, envelope.md and protocol.md (both dated May 10, 2024)

Envelope JSON field names, verbatim:

    {
      "payload": "<Base64(SERIALIZED_BODY)>",
      "payloadType": "<PAYLOAD_TYPE>",
      "signatures": [{
        "keyid": "<KEYID>",
        "sig": "<Base64(SIGNATURE)>"
      }]
    }

Parsing rules, verbatim: "The following fields are REQUIRED and MUST be set, even if empty: payload, payloadType, signature, signature.sig." / "The following fields are OPTIONAL and MAY be unset: signature.keyid. An unset field MUST be treated the same as set-but-empty." / "Consumers MUST ignore unrecognized fields."

Signature definition, verbatim:

    SIGNATURE = Sign(PAE(UTF8(PAYLOAD_TYPE), SERIALIZED_BODY))

**PAE (Pre-Authentication Encoding)**, verbatim from protocol.md:

    PAE(type, body) = "DSSEv1" + SP + LEN(type) + SP + type + SP + LEN(body) + SP + body
                    = concatenation
    SP              = ASCII space [0x20]
    "DSSEv1"        = ASCII [0x44, 0x53, 0x53, 0x45, 0x76, 0x31]
    LEN(s)          = ASCII decimal encoding of the byte length of s, with no leading zeros

Note: KEYID is "an optional, **unauthenticated** hint indicating what key and algorithm was used to sign the message. ... It **MUST NOT** be used for security decisions."

**in-toto-specific envelope constraints** (from in-toto/attestation v1.2.0 spec/v1/envelope.md, which cites DSSE v1.0.2):
- payloadType MUST be application/vnd.in-toto.<predicate>+json or application/vnd.in-toto+json; storage media type application/vnd.in-toto.<predicate>+dsse (examples: application/vnd.in-toto.provenance+dsse, ...spdx+dsse, ...vsa+dsse).
- payload MUST be a base64-encoded JSON Statement.
- payloadType MUST be signed along with the payload.
- signatures REQUIRED, an array; a keyid SHOULD be included per signing key.
- The spec explicitly warns that **COSE_Sign1 is NOT ITE-5 compliant** (single signer only), while COSE_Sign is.

### B.3 JCS (RFC 8785) — the rules that matter for a canonical-encoding chapter
**Source:** RFC 8785, June 2020. Section numbers below are from the RFC.

**§3.1 Creation of Input Data (I-JSON constraints) — what is REJECTED:**
- "JSON objects MUST NOT exhibit duplicate property names."
- "JSON string data MUST be expressible as Unicode."
- "JSON number data MUST be expressible as IEEE 754 double-precision values."
- "parsed JSON string data MUST NOT be altered during subsequent serializations."
- "JCS-compliant string processing does not take [Unicode Normalization] into consideration. That is, all components involved in a scheme depending on JCS MUST preserve Unicode string data 'as is'."

**§3.2.1 Whitespace:** "Whitespace between JSON tokens MUST NOT be emitted."

**§3.2.2.1 Serialization of Literals:** "the literals 'null', 'true', and 'false' MUST be serialized as null, true, and false, respectively."

**§3.2.2.2 Serialization of Strings (escaping rules), verbatim:**
- "If the Unicode value falls within the traditional ASCII control character range (U+0000 through U+001F), it MUST be serialized using lowercase hexadecimal Unicode notation (uhhhh) unless it is in the set of predefined JSON control characters U+0008, U+0009, U+000A, U+000C, or U+000D, which MUST be serialized as \b, \t, \n, \f, and \r, respectively."
- "If the Unicode value is outside of the ASCII control character range, it MUST be serialized 'as is' unless it is equivalent to U+005C (backslash) or U+0022 (double quote), which MUST be serialized as backslash-backslash and backslash-double-quote, respectively."
- "the resulting sequence of Unicode code points MUST be enclosed in double quotes."
- "occurrences of [lone surrogates] MUST cause a compliant JCS implementation to terminate with an appropriate error."

**§3.2.2.3 Serialization of Numbers (number rule), verbatim:**
- "ECMAScript builds on the IEEE 754 double-precision standard for representing JSON number data. Such data MUST be serialized according to Section 7.1.12.1 of [ECMA-262], including the 'Note 2' enhancement."
- "Since Not a Number (NaN) and Infinity are not permitted in JSON, occurrences of NaN or Infinity MUST cause a compliant JCS implementation to terminate with an appropriate error."
- Reference implementations named by the RFC: Google's V8 and the Ryu algorithm; Appendix B holds IEEE 754 sample values and their JSON serializations.

**§3.2.3 Sorting of Object Properties (sorting rule), verbatim:**
- "JSON object properties MUST be sorted recursively, which means that JSON child Objects MUST have their properties sorted as well."
- "JSON array data MUST also be scanned for the presence of JSON objects (if an object is found, then its properties MUST be sorted), but **array element order MUST NOT be changed**."
- "The sorting process is applied to property name strings in their 'raw' (unescaped) form. That is, a newline character is treated as U+000A."
- "Property name strings to be sorted are formatted as arrays of UTF-16 code units. The sorting is based on pure value comparisons, where code units are treated as unsigned integers, independent of locale settings."
- Comparison: "let k be the smallest such index; then, the string whose value at position k has the smaller value ... lexicographically precedes the other string. If there is no index position at which they differ, then the shorter string lexicographically precedes the longer string."
- Worked order given in the RFC: "" < "a" < "aa" < "ab".
- Rationale: the UTF-16 basis "maps directly to the string type in ECMAScript ..., Java, and .NET".

Worked canonical output from RFC 8785 §3.2.3 (verbatim, line-wrapped as in the RFC):

    {"literals":[null,true,false],"numbers":[333333333.3333333,
    1e+30,4.5,0.002,1e-27],"string":"€$\u000f\nA'B\"\\\\\"/"}

and the corresponding input object from §3.2.2:

    "string": "€$\u000f\nA'B\"\\\\\"/","literals":[null,true,false]}

**§3.2.4 UTF-8 Generation** — the canonical form is emitted as UTF-8.

### B.4 HKDF (RFC 5869) — exact equations
**Source:** RFC 5869, May 2010, §2.

**Notation (§2.1):** "HMAC-Hash denotes the HMAC function instantiated with hash function 'Hash'. HMAC always has two arguments: the first is a key and the second an input (or message). (Note that in the extract step, 'IKM' is used as the HMAC input, not as the HMAC key.)"

**Step 1: Extract (§2.2), verbatim:**

    HKDF-Extract(salt, IKM) -> PRK

    Options:
      Hash     a hash function; HashLen denotes the length of the
               hash function output in octets

    Inputs:
      salt     optional salt value (a non-secret random value);
               if not provided, it is set to a string of HashLen zeros.
      IKM      input keying material

    Output:
      PRK      a pseudorandom key (of HashLen octets)

    The output PRK is calculated as follows:

    PRK = HMAC-Hash(salt, IKM)

**Salt-when-absent rule (verbatim, §2.2):** "salt — optional salt value (a non-secret random value); **if not provided, it is set to a string of HashLen zeros.**" (§3.1 adds that salt "is non-secret and can be re-used", that "the use of salt adds significantly to the strength of HKDF", and that "ideally, the salt value is a random (or pseudorandom) string of the length HashLen.")

**Step 2: Expand (§2.3), verbatim:**

    HKDF-Expand(PRK, info, L) -> OKM

    Inputs:
      PRK      a pseudorandom key of at least HashLen octets
               (usually, the output from the extract step)
      info     optional context and application specific information
               (can be a zero-length string)
      L        length of output keying material in octets
               (<= 255*HashLen)

    Output:
      OKM      output keying material (of L octets)

    The output OKM is calculated as follows:

    N = ceil(L/HashLen)
    T = T(1) | T(2) | T(3) | ... | T(N)
    OKM = first L octets of T

    where:
    T(0) = empty string (zero length)
    T(1) = HMAC-Hash(PRK, T(0) | info | 0x01)
    T(2) = HMAC-Hash(PRK, T(1) | info | 0x02)
    T(3) = HMAC-Hash(PRK, T(2) | info | 0x03)
    ...

    (where the constant concatenated to the end of each T(n) is a
    single octet.)

**Output length limit:** L <= 255*HashLen (§2.3). Equivalently N = ceil(L/HashLen) <= 255, since the counter is a single octet.

### B.5 HMAC (RFC 2104) — exact equation
**Source:** RFC 2104, February 1997, §2 "Definition of HMAC", verbatim.

    We define two fixed and different strings ipad and opad as follows
    (the 'i' and 'o' are mnemonics for inner and outer):

                   ipad = the byte 0x36 repeated B times
                  opad = the byte 0x5C repeated B times.

    To compute HMAC over the data 'text' we perform

                    H(K XOR opad, H(K XOR ipad, text))

with the seven-step procedure (zero-pad K to B bytes; XOR with ipad; append text; apply H; XOR the B-byte K with opad; append the H result; apply H and output).

Parameters: B is the hash block length (B=64 for MD5/SHA-1); L is the hash output length (L=16 for MD5, L=20 for SHA-1). "The authentication key K can be of any length up to B... Applications that use keys longer than B bytes will first hash the key using H and then use the resultant L byte string as the actual key."

### B.6 SLSA provenance — exact field names
**Source:** SLSA **v1.2**, docs/spec/v1.2/build-provenance.md + docs/spec/v1.2/schema/provenance.cue (both **200**).

Predicate type, verbatim:

    "predicateType": "https://slsa.dev/provenance/v1"

with the spec's warning: "Always use the above string for predicateType rather than what is in the URL bar. The predicateType URI will always resolve to the latest minor version of this specification."

JSON schema (from the v1.2 CUE schema), verbatim:

    {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [...],

        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": string,
                "externalParameters": object,
                "internalParameters": object,
                "resolvedDependencies": [ ...#ResourceDescriptor ],
            },
            "runDetails": {
                "builder": {
                    "id": string,
                    "builderDependencies": [ ...#ResourceDescriptor ],
                    "version": { ...string },
                },
                "metadata": {
                    "invocationId": string,
                    "startedOn": #Timestamp,
                    "finishedOn": #Timestamp,
                },
                "byproducts": [ ...#ResourceDescriptor ],
            }
        }
    }

    #ResourceDescriptor: {
        "uri": string,
        "digest": { "sha256": string, "sha512": string, "gitCommit": string, [string]: string },
        "name": string,
        "downloadLocation": string,
        "mediaType": string,
        "content": bytes, // base64-encoded
        "annotations": { [string]: _ }
    }

    #Timestamp: string  // <YYYY>-<MM>-<DD>T<hh>:<mm>:<ss>Z

So the three top-level provenance fields are exactly **buildDefinition**, **runDetails**, **subject** — with subject living in the Statement layer, not inside the predicate. Trust semantics, verbatim from v1.2: externalParameters are "untrusted; they MUST be included in the provenance and MUST be verified downstream", while internalParameters "are trusted because the platform is trusted; they are OPTIONAL and need not be verified downstream".

**Build levels (SLSA v1.2 build-track-basics.md, verbatim table):**

| Track/Level | Requirements | Focus |
| ----------- | ------------ | ----- |
| Build L0 | (none) | (n/a) |
| Build L1 | Provenance showing how the package was built | Mistakes, documentation |
| Build L2 | Signed provenance, generated by a hosted build platform | Tampering after the build |
| Build L3 | Hardened build platform | Tampering during the build |

Section headings: "Build L0: No guarantees", "Build L1: Provenance exists", "Build L2: Hosted build platform", "Build L3: Hardened builds".

### B.7 RATS terminology (RFC 9334)
**Source:** RFC 9334, January 2023, §4 "Terminology" (roles in §4.1, artifacts in §4.2), verbatim.

**Roles (§4.1):**
- **Attester:** "A role performed by an entity (typically a device) whose Evidence must be appraised in order to infer the extent to which the Attester is considered trustworthy, such as when deciding whether it is authorized to perform some operation." — *Produces:* Evidence.
- **Relying Party:** "A role performed by an entity that depends on the validity of information about an Attester for purposes of reliably applying application-specific actions." — *Consumes:* Attestation Results, Appraisal Policy for Attestation Results.
- **Verifier:** "A role performed by an entity that appraises the validity of Evidence about an Attester and produces Attestation Results to be used by a Relying Party." — *Consumes:* Evidence, Reference Values, Endorsements, Appraisal Policy for Evidence. *Produces:* Attestation Results.
- **Relying Party Owner:** configures an Appraisal Policy for Attestation Results in a Relying Party.
- **Verifier Owner:** configures an Appraisal Policy for Evidence in a Verifier.
- **Endorser:** "A role performed by an entity (typically a manufacturer) whose Endorsements may help Verifiers appraise the authenticity of Evidence and infer further capabilities of the Attester." — *Produces:* Endorsements.
- **Reference Value Provider:** "A role performed by an entity (typically a manufacturer) whose Reference Values help Verifiers appraise Evidence to determine if acceptable known Claims have been recorded by the Attester." — *Produces:* Reference Values.

**Artifacts (§4.2):**
- **Claim:** "A piece of asserted information, often in the form of a name/value pair. Claims make up the usual structure of Evidence and other RATS conceptual messages. Compare: claim [RFC7519]."
- **Endorsement:** "A secure statement that an Endorser vouches for the integrity of an Attester's various capabilities, such as Claims collection and Evidence signing."
- **Evidence:** "A set of Claims generated by an Attester to be appraised by a Verifier. Evidence may include configuration data, measurements, telemetry, or inferences."
- **Attestation Result:** "The output generated by a Verifier, typically including information about an Attester, where the Verifier vouches for the validity of the results."
- **Appraisal Policy for Evidence** / **Appraisal Policy for Attestation Results:** rule sets configured by the Verifier Owner / Relying Party Owner respectively.
- **Reference Values:** "A set of values against which values of Claims can be compared as part of applying an Appraisal Policy for Evidence. Reference Values are sometimes referred to in other documents as 'known-good values', 'golden measurements', or 'nominal values'."

### B.8 Composite ML-DSA identifiers (RFC 10073)
**Source:** RFC 10073, November 2026, §6 and §8.2. OIDs are in the "SMI Security for PKIX Algorithms" registry, arc 1.3.6.1.5.5.7.6.

| Decimal | Description | Label |
|---|---|---|
| 37 | id-MLDSA44-RSA2048-PSS-SHA256 | COMPSIG-MLDSA44-RSA2048-PSS-SHA256 |
| 38 | id-MLDSA44-RSA2048-PKCS15-SHA256 | COMPSIG-MLDSA44-RSA2048-PKCS15-SHA256 |
| 39 | id-MLDSA44-Ed25519-SHA512 | COMPSIG-MLDSA44-Ed25519-SHA512 |
| 40 | id-MLDSA44-ECDSA-P256-SHA256 | COMPSIG-MLDSA44-ECDSA-P256-SHA256 |
| 41 | id-MLDSA65-RSA3072-PSS-SHA512 | COMPSIG-MLDSA65-RSA3072-PSS-SHA512 |
| 42 | id-MLDSA65-RSA3072-PKCS15-SHA512 | COMPSIG-MLDSA65-RSA3072-PKCS15-SHA512 |
| 43 | id-MLDSA65-RSA4096-PSS-SHA512 | COMPSIG-MLDSA65-RSA4096-PSS-SHA512 |
| 44 | id-MLDSA65-RSA4096-PKCS15-SHA512 | COMPSIG-MLDSA65-RSA4096-PKCS15-SHA512 |
| 45 | id-MLDSA65-ECDSA-P256-SHA512 | COMPSIG-MLDSA65-ECDSA-P256-SHA512 |
| 46 | id-MLDSA65-ECDSA-P384-SHA512 | COMPSIG-MLDSA65-ECDSA-P384-SHA512 |
| 47 | id-MLDSA65-ECDSA-brainpoolP256r1-SHA512 | COMPSIG-MLDSA65-ECDSA-brainpoolP256r1-SHA512 |
| 48 | id-MLDSA65-Ed25519-SHA512 | COMPSIG-MLDSA65-Ed25519-SHA512 |
| 49 | id-MLDSA87-ECDSA-P384-SHA512 | COMPSIG-MLDSA87-ECDSA-P384-SHA512 |
| 50 | id-MLDSA87-ECDSA-brainpoolP384r1-SHA512 | COMPSIG-MLDSA87-ECDSA-brainpoolP384r1-SHA512 |
| 51 | id-MLDSA87-Ed448-SHAKE256 | COMPSIG-MLDSA87-Ed448-SHAKE256 |
| 52 | id-MLDSA87-RSA3072-PSS-SHA512 | COMPSIG-MLDSA87-RSA3072-PSS-SHA512 |
| 53 | id-MLDSA87-RSA4096-PSS-SHA512 | COMPSIG-MLDSA87-RSA4096-PSS-SHA512 |
| 54 | id-MLDSA87-ECDSA-P521-SHA512 | COMPSIG-MLDSA87-ECDSA-P521-SHA512 |

Related NIST ML-DSA OIDs cited by the RFC (§1.2): id-ML-DSA-44 = 2.16.840.1.101.3.4.3.17, id-ML-DSA-65 = ....18, id-ML-DSA-87 = ....19.

### B.9 ML-KEM X.509 identifiers (RFC 9935)
**Source:** RFC 9935, March 2026, §3, verbatim.

    nistAlgorithms OBJECT IDENTIFIER ::= { joint-iso-ccitt(2)
      country(16) us(840) organization(1) gov(101) csor(3)
      nistAlgorithm(4) }

    kems OBJECT IDENTIFIER ::= { nistAlgorithms 4 }

    id-alg-ml-kem-512 OBJECT IDENTIFIER ::= { kems 1 }
    id-alg-ml-kem-768 OBJECT IDENTIFIER ::= { kems 2 }
    id-alg-ml-kem-1024 OBJECT IDENTIFIER ::= { kems 3 }

i.e. 2.16.840.1.101.3.4.4.1 / .2 / .3. "The parameters field of the AlgorithmIdentifier for the ML-KEM public key MUST be absent." Key usage (§5): "keyEncipherement MUST be the only key usage set for certificates that indicate id-alg-ml-kem-* in SubjectPublicKeyInfo."

### B.10 Hybrid key exchange / key agreement
**Source:** RFC 9954 §3.2–3.3 (Informational) and RFC 10024 §4.3 (Standards Track).

RFC 9954 §3.2 — key-share concatenation: "This document takes the relatively simple 'concatenation approach' ... the key_exchange values of the constituent algorithms are concatenated together and transmitted as a single value ... without any additional encoding or length fields."

RFC 9954 §3.3 — shared secret, verbatim:

    concatenated_shared_secret = MyECDH.shared_secret
                                 || MyPQKEM.shared_secret

and "inserted into the TLS 1.3 key schedule in place of the (EC)DHE shared secret", where the key schedule runs PSK -> HKDF-Extract = Early Secret -> ... -> Handshake Secret -> ... -> Main Secret.

RFC 10024 §4.3 — per-group shared secrets, verbatim:

- "For **X25519MLKEM768**, the shared secret is the concatenation of the **ML-KEM** shared secret and the X25519 shared secret. The shared secret is 64 bytes (32 bytes for each part)."
- "For **SecP256r1MLKEM768**, the shared secret is the concatenation of the **ECDHE** and ML-KEM shared secrets. ... The size of the shared secret is 64 bytes (32 bytes for each part)."
- "For **SecP384r1MLKEM1024**, the shared secret is the concatenation of the **ECDHE** and ML-KEM shared secrets. ... The size of the shared secret is 80 bytes (48 bytes for the ECDHE part and 32 bytes for the ML-KEM part)."

RFC 10024 §5 explains why the order differs (NIST SP 800-56Cr2 requires the first secret to come from a FIPS-approved scheme): "the ML-KEM shared secret is placed first in X25519MLKEM768, while the ECDHE shared secret is placed first in SecP256r1MLKEM768 and SecP384r1MLKEM1024."

### B.11 PQ/T hybrid terminology (RFC 9794)
**Source:** RFC 9794, June 2025, §1–2. Use these terms, not invented ones.

- "traditional algorithm" — "at the time of publication, it is widely used in the community, though other terms, including classical, pre-quantum, or quantum-vulnerable, are preferred by some." Traditional algorithms "can also be called 'classical' or 'conventional' algorithms."
- "post-quantum algorithm" — "An asymmetric cryptographic algorithm that is intended to be secure against attacks using quantum computers as well as classical computers." Also called "quantum-resistant" or "quantum-safe".
- "hybrid" — "Schemes that combine post-quantum and traditional algorithms for key establishment or digital signatures are often called 'hybrids'." The RFC notes the term is overloaded (it also describes combining asymmetric and symmetric algorithms, e.g. RFC 9180) but that "this terminology is well-established amongst the Post-Quantum Cryptography (PQC) community".
- "component algorithm" — "Each cryptographic algorithm that forms part of a cryptographic scheme."
- Notes ML-KEM "formerly known as Kyber" and ML-DSA "formerly known as Dilithium".

### B.12 TUF roles (v1.0.37)
**Source:** theupdateframework/specification v1.0.37 tuf-spec.md, verbatim.

    There are four fundamental top-level roles in the framework:
    - Root role
    - Targets role
    - Snapshot role
    - Timestamp role

    There is also one optional top-level role:
    - Mirrors role

    All roles can use one or more keys and require a threshold of signatures of
    the role's keys in order to trust a given metadata file.

---

## C. CORRECTIONS TO COMMONLY-MISTAKEN FACTS

These are the places where the brief's working assumptions, or widely repeated community claims, are **wrong** as of 2026-12-11.

1. **RFC 9711 is NOT TAPS.** RFC 9711 = *The Entity Attestation Token (EAT)*, April 2025, Standards Track. "TAPS — Terminology for Attestation Phrases" has **not** been published as an RFC: a full grep of the complete 13.7 MB RFC Editor index (https://www.rfc-editor.org/rfc-index.xml, HTTP 200) returns **zero** matches for "Attestation Phrases". TAPS remains an Internet-Draft workstream (draft-ietf-taps-terminology-attestation-phrases), and the sibling draft-ietf-taps-arch, -impl and -interface drafts appeared in the RFC Editor publication queue in EDIT state. *(Draft version number: UNVERIFIED — see section D.)*
2. **RFC 9054 is the *Hash Algorithms* RFC, not the algorithms RFC.** The algorithms document is **RFC 9053**, whose full title is *COSE: **Initial Algorithms*** (Informational, not Standards Track — only RFC 9052 is STD 96).
3. **COSE_Sign1 lives in RFC 9052 §4.2**, not in RFC 9053. §4.1 is "Signing with One or More Signers" (COSE_Sign); §4.2 is "Signing with One Signer" (COSE_Sign1).
4. **RFC 9954 is Informational, while RFC 10024 is Standards Track (Proposed Standard).** They are not interchangeable: RFC 9954 gives the generic construction, RFC 10024 standardizes three named groups.
5. **Sigstore's PQ public instance is targeted for mid-2027, not 2026.** The announcement ("Post-Quantum Cryptography for Sigstore", blog.sigstore.dev/pqc-sigstore/, **Oct 2, 2026**) is a 2026 *publication* about a **2027** deployment. Verbatim: "A production-ready PQC public instance is targeted for mid-2027, with major client revisions supporting PQC. The classical public instance will remain fully operational and supported until a future turndown, tentatively scheduled for 2029 or 2030." Also from the same post: a "**Rekor v2 Rollout Pause**", and "PQC Sigstore will launch as an entirely separate infrastructure stack, with trust rooted in a new, ML-DSA-signed TUF repository."
6. **SLSA build levels are L0–L3, not L1–L4.** In SLSA v1.2 (and v1.0/v1.1) "Build L4" exists only inside an HTML comment: "For comparison: a future Build L4's focus might be reproducibility or hermeticity or completeness of provenance." The spec's own note: "The previous version of the specification used a single unnamed track, SLSA 1–4. For version 1.0, the Source aspects were removed to focus on the Build track. In 1.2 the Source Track reintroduces coverage of source code."
7. **The current SLSA spec version is 1.2, not 1.1** — tag v1.2 on slsa-framework/slsa, with https://slsa.dev/spec/v1.2/provenance live (HTTP 200). The v1.2 spec was **restructured**: provenance.md is now an index, the predicate itself moved to build-provenance.md, and levels.md no longer exists (https://slsa.dev/spec/v1.2/levels = **404**). The predicate type URI is **unchanged** at https://slsa.dev/provenance/v1.
8. **The current in-toto attestation release is v1.2.0 (2026-03-18)**, and its spec's internal version string is "Version: v1.2". The repository in-toto/in-toto-spec **does not exist** (404); the classic framework document moved to in-toto/specification (formerly in-toto/docs, GitHub repo id 87951491).
9. **The shared-secret concatenation order is NOT uniform across the three hybrid TLS groups** (RFC 10024 §4.3/§5): ML-KEM secret first in X25519MLKEM768, ECDHE secret first in SecP256r1MLKEM768 and SecP384r1MLKEM1024. An interoperability bug waiting to happen if assumed uniform.
10. **HKDF salt handling:** RFC 5869 says "if not provided, it is set to a string of **HashLen zeros**" — not an empty string. Output bound is L <= 255*HashLen.
11. **JCS sorting is by UTF-16 code unit, case-sensitively, on the raw (unescaped) property name**, and array element order is never changed. "Canonical" here does not mean byte-identical across arbitrary JSON producers unless they follow ECMAScript number serialization.
12. **DSSE keyid is unauthenticated** and "MUST NOT be used for security decisions". Also: the in-toto Envelope spec states COSE_Sign1 is **not** ITE-5 compliant (single signer only).
13. **Fulcio certificates are valid for 10 minutes** (per the Sigstore docs source), and Fulcio's certificate transparency log is separate from Rekor.

---

## D. UNVERIFIED / COULD NOT CONFIRM

| Item | Status | Reason |
|---|---|---|
| draft-ietf-taps-terminology-attestation-phrases current draft version number and date | **UNVERIFIED** | datatracker.ietf.org, www.ietf.org/archive and typesense.ietf.org all return HTTP 403 (Cloudflare challenge) to both curl and the built-in fetcher from this sandbox. The *fact* that no "Attestation Phrases" RFC exists is confirmed via the complete RFC Editor index; the draft's exact version/date is not. |
| IETF Datatracker document metadata for any draft | **UNVERIFIED** | Same Cloudflare block; all RFC-level facts above were therefore taken from rfc-editor.org instead. |
| Exact publication *day* (not just month) of each RFC | **PARTIAL** | RFC headers give month-year only ("July 2026", "August 2022", etc.). Day-level dates were taken from the RFC Editor info pages where shown, and from GitHub release timestamps for repositories. |
| Sigstore "specification version number" | **N/A — no such number** | docs.sigstore.dev publishes continuously with no numeric spec version. Version granularity exists per component instead (Rekor v1.6.5, Fulcio v1.10.2, both 2026-11-22; sigstore/sigstore pushed 2026-12-07). |
| TUF release support window / cadence | not checked | Only v1.0.37 and its roles were in scope. |

---

## E. FULL OBSERVED URL + HTTP STATUS LOG

Every URL below was fetched on 2026-12-11 with curl -s -o /dev/null -w '%{http_code}' -L.

    200  https://www.rfc-editor.org/info/rfc9954      200  https://www.rfc-editor.org/info/rfc10024
    200  https://www.rfc-editor.org/info/rfc9935      200  https://www.rfc-editor.org/info/rfc10073
    200  https://www.rfc-editor.org/info/rfc9794      200  https://www.rfc-editor.org/info/rfc9711
    200  https://www.rfc-editor.org/info/rfc9052      200  https://www.rfc-editor.org/info/rfc9053
    200  https://www.rfc-editor.org/info/rfc9054      200  https://www.rfc-editor.org/info/rfc8949
    200  https://www.rfc-editor.org/info/rfc8785      200  https://www.rfc-editor.org/info/rfc5869
    200  https://www.rfc-editor.org/info/rfc2104      200  https://www.rfc-editor.org/info/rfc8032
    200  https://www.rfc-editor.org/info/rfc8446      200  https://www.rfc-editor.org/info/rfc9334
    200  https://www.rfc-editor.org/rfc/rfc9954.txt   200  https://www.rfc-editor.org/rfc/rfc10024.txt
    200  https://www.rfc-editor.org/rfc/rfc9935.txt   200  https://www.rfc-editor.org/rfc/rfc10073.txt
    200  https://www.rfc-editor.org/rfc/rfc9794.txt   200  https://www.rfc-editor.org/rfc/rfc9711.txt
    200  https://www.rfc-editor.org/rfc/rfc9052.txt   200  https://www.rfc-editor.org/rfc/rfc9053.txt
    200  https://www.rfc-editor.org/rfc/rfc9054.txt   200  https://www.rfc-editor.org/rfc/rfc8949.txt
    200  https://www.rfc-editor.org/rfc/rfc8785.txt   200  https://www.rfc-editor.org/rfc/rfc5869.txt
    200  https://www.rfc-editor.org/rfc/rfc2104.txt   200  https://www.rfc-editor.org/rfc/rfc8032.txt
    200  https://www.rfc-editor.org/rfc/rfc8446.txt   200  https://www.rfc-editor.org/rfc/rfc9334.txt
    200  https://www.rfc-editor.org/rfc-index.xml
    200  https://github.com/in-toto/attestation      200  https://github.com/in-toto/attestation/releases/tag/v1.2.0
    200  https://raw.githubusercontent.com/in-toto/attestation/v1.2.0/spec/v1/statement.md
    200  https://raw.githubusercontent.com/in-toto/attestation/v1.2.0/spec/v1/envelope.md
    200  https://github.com/secure-systems-lab/dsse/blob/v1.0.2/envelope.md
    200  https://raw.githubusercontent.com/secure-systems-lab/dsse/v1.0.2/protocol.md
    200  https://github.com/in-toto/specification
    404  https://github.com/in-toto/in-toto-spec
    200  https://slsa.dev/spec/v1.2/provenance       200  https://slsa.dev/spec/v1.2/build-track-basics
    404  https://slsa.dev/spec/v1.2/levels            200  https://slsa.dev/spec/v1.1/levels
    200  https://slsa.dev/spec/v1.0/levels            200  https://github.com/slsa-framework/slsa/releases/tag/v1.2
    200  https://raw.githubusercontent.com/slsa-framework/slsa/v1.2/docs/spec/v1.2/build-provenance.md
    200  https://raw.githubusercontent.com/slsa-framework/slsa/v1.2/docs/spec/v1.2/schema/provenance.cue
    200  https://raw.githubusercontent.com/slsa-framework/slsa/v1.2/docs/spec/v1.2/build-track-basics.md
    200  https://docs.sigstore.dev/                   200  https://docs.sigstore.dev/about/faq/
    200  https://docs.sigstore.dev/logging/overview/  200  https://docs.sigstore.dev/certificate_authority/overview/
    200  https://github.com/sigstore/rekor             200  https://github.com/sigstore/fulcio
    200  https://github.com/sigstore/rekor/releases    200  https://github.com/sigstore/fulcio/releases
    200  https://blog.sigstore.dev/pqc-sigstore/       200  https://blog.sigstore.dev/post-quantum-2025/
    200  https://theupdateframework.io/specification/latest/
    200  https://github.com/theupdateframework/specification/releases/tag/v1.0.37
    200  https://raw.githubusercontent.com/theupdateframework/specification/v1.0.37/tuf-spec.md
    403  https://datatracker.ietf.org/doc/draft-ietf-taps-terminology-attestation-phrases/
    403  https://datatracker.ietf.org/api/v1/doc/document/?name=draft-ietf-taps-terminology-attestation-phrases
    403  https://www.ietf.org/archive/id/draft-ietf-taps-terminology-attestation-phrases-*.txt
    403  https://typesense.ietf.org/api/v1/documents/search
