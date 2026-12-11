# Release notes — Quantum-Bound Attestation, v1.0.0

**Gerald Enrique Nelson Mc Kenzie — Tico Internet LLC — 2026 First Edition**
DOI `10.5281/zenodo.25076617` · Apache License 2.0

## What this release contains

- **The book.** `output/Quantum-Bound-Attestation.pdf` — 332 numbered pages
  plus the two cover leaves, 39 chapters in seven parts, 38 computed figures,
  a glossary, a verified reference list, and an index.
- **The sources.** Everything under `source/`, typeset with XeLaTeX.
  `./build.sh` rebuilds the PDF and converges on the page count.
- **The reference implementation.** `code/qbap.py`, one file, no third-party
  dependencies, with pure-Python ML-KEM-768 and ML-DSA-65 inside it, and the
  test suites under `code/tests/`.
- **The research ledger.** `research/`, including the primary documents the
  book cites and the per-domain ledgers recording the HTTP status observed on
  every check.

## The argument the book makes

A signed software artefact, a signed model, a transaction origin and an
encrypted payload have to travel together, or a verifier who holds one of
them has learned nothing about the others. The obvious way to bind them — put
the four digests into the key schedule — fails, because the digests are
public, and a key derived from public values is public. The book gives the
bound, and shows where the four digests belong instead: the AEAD's
associated data, where public values are authenticated without being treated
as secrets.

It then specifies the protocol in the terms of the standards it is built on
(FIPS 203, FIPS 204, SP 800-38D, RFC 5869, RFC 8785), attacks it, implements
it, and validates the implementation against an independent one.

## What was verified

| What | How |
|---|---|
| Every identifier | Checked against a publisher record; HTTP status recorded per domain in `research/` |
| The build | `build/verify.py` — 11 checks against the finished PDF, all passing |
| The figures | Every one computed by `build/make_figures.py`; no screenshots |
| The primitives | 33/33 bit-exact against known-answer vectors and against a live independent implementation |
| The findings | One regression test per adversarial finding |
| The end-to-end path | `code/tests/acceptance.py` |

## Known gaps, stated by the book itself

The protocol binds four things together. It does not revoke, it does not
publish to a transparency log, it does not sign each component separately, and
it says nothing about whether the artefacts it binds are any good. Part V
sets out each of those.

The reference implementation is written for auditability, not for speed or
for constant-time behaviour. Its post-quantum primitives are interpreted
Python and must be replaced by a native implementation before they carry
anything that matters.

## DOI status at the time of this release

`10.5281/zenodo.25076617` is reserved and **not yet published**; it does not
resolve. Publishing it requires the Zenodo account that holds the
reservation. See `ZENODO_METADATA.md` for the two routes and what each one
implies for this repository.

## Citation

> Nelson Mc Kenzie, Gerald Enrique. *Quantum-Bound Attestation: A Verified
> Post-Quantum Protocol for Software, Models, and Encrypted Data*. Tico
> Internet LLC, 2026 First Edition. DOI: 10.5281/zenodo.25076617.

## Licence

Apache License 2.0. See `LICENSE`.
