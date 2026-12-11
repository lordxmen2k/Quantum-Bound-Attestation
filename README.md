# Quantum-Bound Attestation

**A Verified Post-Quantum Protocol for Software, Models, and Encrypted Data**

Gerald Enrique Nelson Mc Kenzie · Tico Internet LLC · 2026 First Edition ·
Apache License 2.0 · DOI `10.5281/zenodo.25076617`

A signed software artefact, a signed model, a transaction origin and an
encrypted payload have to travel together, or a verifier who holds one of them
has learned nothing about the others. This book specifies the protocol that
binds them, attacks it, implements it, and validates the implementation against
an independent one.

## What is in it

- **Part I — The problem of provenance.** The four things that must travel
  together; what attestation is for; the attester, the verifier and the relying
  party; what a hash proves and what a signature proves; and the entropy
  failure that kills the obvious design.
- **Part II — The cryptographic substrate.** Hash functions and the preimage
  assumption; MACs and the pseudo-random function view; authenticated
  encryption and the role of associated data; GCM in detail; HKDF and the
  discipline of salt and information; canonical encoding.
- **Part III — Post-quantum primitives.** The lattice turn; ML-KEM from its
  parameters upward, including the Fujisaki-Okamoto transform and the number
  theoretic transform; ML-DSA, the signing loop, and Fiat-Shamir with aborts;
  and the five NIST security categories.
- **Part IV — The protocol.** The manifest field by field; the canonical byte
  string; the key derivation and what is deliberately not in it; sealing;
  verification; and the statement and proof of the four-way binding property.
- **Part V — Breaking it.** The adversarial review and its sixteen findings;
  substitution, omission and replay; the signing oracle; nonces, rollback and
  the clock; and the four gaps the protocol does not close.
- **Part VI — Interoperability.** The in-toto Statement v1 export; the DSSE
  envelope and its pre-authentication encoding; SLSA provenance; and key
  discovery through X.509.
- **Part VII — Implementation.** The reference implementation; the cost of
  interpreted post-quantum arithmetic; validating against an independent
  implementation; the command line; and the conclusion.

## The reference implementation

`code/qbap.py` is a single file with no third-party dependencies and no
installation step. It embeds pure-Python ML-KEM-768 and ML-DSA-65, because the
environment it was written in had no installable Python post-quantum library.

```sh
cd code
python3 qbap.py demo        # the tamper cases, and the in-toto export
python3 qbap.py selftest    # the conformance checks, offline
python3 qbap.py --help      # the seven subcommands
```

The implementation is written for auditability, not for speed. Its
post-quantum primitives are written in interpreted Python so that every line of
them can be compared against the standard, and they must be replaced by a
native implementation before they carry anything that matters.

## Sources

The primary documents are in `research/sources/`, and the ledger is
`research/source_ledger.md`: FIPS 203, 204 and 205, and FIPS 197-upd1;
NIST IR 8547, final, October 2026; SP 800-38D and SP 800-131A Rev. 2; the
RFCs, including RFC 8785, RFC 9334, RFC 9711 and RFC 10024; the in-toto
attestation specification; the DSSE envelope specification; SLSA; the
executive order and the Office of Management and Budget memorandum; and the
primary literature.

Every identifier was checked against a primary record, and the HTTP status
observed on each is recorded in the per-domain ledgers in `research/`. The
verification found several things that a book written from memory would have
got wrong: there is no published FIPS 206, RFC 9711 is the Entity Attestation
Token rather than the attestation-phrases document, FIPS 197 is withdrawn in
favour of FIPS 197-upd1, NIST IR 8547 is a final report rather than the 2024
draft, and the printed ML-DSA commitment hash is superseded by an erratum.
Those are listed in `research/corrections.md`.

## Building it

```sh
./build.sh                 # the book
sh build/make_covers.sh    # the covers
python3 build/make_ledger.py   # regenerate the consolidated source ledger
```

XeLaTeX is required. The build converges on the page count: the number in the
colophon is read, injected and re-read until it stops moving, and the build
fails loudly if it will not settle.

## Licence

Apache License 2.0. See `LICENSE`.
