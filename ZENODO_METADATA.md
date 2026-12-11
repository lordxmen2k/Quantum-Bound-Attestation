# Zenodo deposit metadata — Quantum-Bound Attestation

## Title

Quantum-Bound Attestation: A Verified Post-Quantum Protocol for Software,
Models, and Encrypted Data

## Description

**Four artefacts have to travel together. This book specifies the protocol
that binds them, attacks it, implements it, and validates the implementation
against an independent one.**

A signed software artefact, a signed model, a transaction origin and an
encrypted payload must be verified as one unit, or a verifier who holds one of
them has learned nothing about the others. The scheme this book specifies
uses ML-KEM-768 for the key establishment, ML-DSA-65 for the signature,
AES-256-GCM for the payload, and RFC 8785 canonical JSON for the encoding.

It also settles the argument the scheme starts with. The natural design binds
the four digests into the key schedule, and that design fails for a reason
that is easy to miss and fatal when understood: the digests are public, and a
key derived from public values is public. The book gives the bound —
H(K) <= H(V) for a key derived deterministically from public values V — and
shows why a secret salt does not repair the scheme, why including the
ciphertext's digest in the key input is circular rather than merely weak, and
why the digests belong in the AEAD's associated data instead, where public
values are authenticated without being treated as secrets.

The protocol is then stated in full: the manifest field by field, the
canonical byte string, the key derivation and what is deliberately excluded
from it, the sealing and verification procedures, and the four-way binding
property with its proof. It is attacked: sixteen findings from an adversarial
review of the reference implementation, three of them serious, with the
corrections that closed them and the regression tests that close them. It is
then interfaced: the in-toto Statement v1 export, the DSSE envelope, SLSA
provenance, and key discovery through X.509.

It says what it does not establish. The protocol binds four things together.
It does not revoke, it does not publish to a transparency log, it does not sign
each component separately, and it says nothing about whether the artefacts it
binds are any good.

39 chapters in seven parts · Apache License 2.0.

## Creators

- **Name:** Nelson Mc Kenzie, Gerald Enrique
- **Affiliation:** Tico Internet LLC

## Fields

| Field | Value |
|---|---|
| Upload type | Publication → Book |
| Publication date | 2026-12-11 |
| Publisher | Tico Internet LLC |
| Language | English |
| Version | v1 |
| Rights | Open access |
| Licence | Apache License 2.0 |

## Keywords

### Ten generic search terms

1. post-quantum cryptography
2. quantum computing
3. cryptanalysis
4. network security
5. cybersecurity
6. public key infrastructure
7. data integrity
8. key management
9. encryption
10. software supply chain

### Ten specific to this book

1. ML-KEM
2. ML-DSA
3. four-way binding
4. AEAD associated data
5. FIPS 203
6. FIPS 204
7. RFC 8785
8. in-toto attestation
9. DSSE
10. SLSA provenance

## Related identifiers

- `github.com/lordxmen2k/Quantum-Bound-Attestation` — the sources of this
  book, the reference implementation it specifies, the build scripts, the
  research ledger and the scripts that compute every figure, as a related
  identifier of type Software with the GitHub scheme.
- The standards and specifications the book cites, as related identifiers of
  type Other with the DOI scheme: `10.6028/NIST.FIPS.203`,
  `10.6028/NIST.FIPS.204`, `10.6028/NIST.FIPS.205`,
  `10.6028/NIST.FIPS.197-upd1`, `10.6028/NIST.IR.8547`,
  `10.6028/NIST.SP.800-38D`, `10.6028/NIST.SP.800-131Ar2`,
  `10.17487/RFC8785`, `10.17487/RFC9334`, `10.17487/RFC9711`,
  `10.17487/RFC10024`.

## Files to upload

| File | What it is |
|---|---|
| `output/Quantum-Bound-Attestation.pdf` | The book, covers included |
| `figures/cover_front.pdf` | The front cover, 6 × 9 in |
| `figures/cover_back.pdf` | The back cover, 6 × 9 in |

## Deposit

The DOI above, `10.5281/zenodo.25076617`, is the one reserved for this title
and the one printed in the book, on both covers and in the source files. As of
the build date it is **reserved and not yet published**: a request to
`https://doi.org/10.5281/zenodo.25076617` returns 404, and the Zenodo
records API returns `"The persistent identifier is not registered"`.

Publishing it is the owner's action, because only the account that holds the
reservation can activate it. Two routes, and they are not equivalent.

### Route A — publish the reserved DOI (recommended)

1. Sign in to Zenodo and open the reserved record for
   `10.5281/zenodo.25076617`.
2. Upload the three files listed above.
3. Keep the title, description, creators, keywords and related identifiers
   exactly as they are written in this file.
4. Publish.

The DOI in the book then resolves to the deposit, and nothing in the book has
to change.

### Route B — the Zenodo GitHub integration

Enabling the GitHub integration in a Zenodo account creates a **new deposit
with a new DOI** for the repository; it does not attach the repository to the
reserved DOI. If that route is used, the minted DOI will not be the one
printed in the book, and the book must be rebuilt with the new value in
`source/identity.tex` (`\bookDOI`), then the covers rebuilt with
`sh build/make_covers.sh`, and the repository re-tagged.

Route A is the one that keeps the DOI the book already states in seven
places.
