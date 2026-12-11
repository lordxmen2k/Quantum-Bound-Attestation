# Research log

The chronological decision record for this book. What was looked for, what was
found, and what was decided as a result. Dates are the dates the work was done,
not the dates the sources were published.

## 2026-12-11 --- the design under review

The starting point was a proposal to bind four things into one verifiable unit:
a signed software artefact, a signed model, a transaction origin, and encrypted
data. The proposal took the four digests, combined them with a salt, and derived
the encryption key from the combination. It was described as a "triple hash"
scheme.

The first review found the proposal fatally flawed, and the flaw is that the
four digests are public. A key derived from public values is public. The
entropy bound is the argument: H(K) <= H(V) for K = f(V), with equality for
injective f. The repair is a relocation: the four digests move from the key
schedule into the AEAD's associated data, where public values are
authenticated without being treated as secrets.

The second issue in the proposal was structural rather than analytic: it put
the digest of the ciphertext into the key input, which is circular, because the
ciphertext is produced under the key.

## 2026-12-11 --- the reference implementation

A single-file implementation was written in Python with no third-party
dependencies, because no Python post-quantum library was installable in the
environment available: no package index access, and the installed
cryptography library at version 38.0.4 has no ML-KEM or ML-DSA bindings.
ML-KEM-768 and ML-DSA-65 were therefore implemented from the standards, as were
AES-256-GCM and HKDF-SHA384.

Correctness was established against an independent oracle rather than against
itself: the maintained JavaScript library @noble/post-quantum at version 0.8.0,
which implements the same two standards. Known-answer vectors were generated
from that library and embedded in the implementation, so that the self-test
needs no network and no third-party library.

## 2026-12-11 --- the adversarial review

An independent reviewer was given the protocol and the implementation and
asked to break them. Sixteen findings came back. The review's two verdicts were
that alteration binding was secure and that omission binding was not: the
subjects were optional, so a valid bundle could omit a component. That was the
serious finding, and it is the one that changed the design rather than the
implementation.

The other two serious findings were an unsigned in-toto export and an exporter
that would sign any bundle it was handed. The fix for the second is that the
exporter now verifies a bundle before it signs it, which means it can no longer
be used as an attestation-signing oracle.

Every fix was closed with a regression test, one per finding.

## 2026-12-11 --- the research pass

Three verification passes were run over the source material, one for the NIST
standards, one for the IETF specifications and the attestation standards, and
one for United States policy and the quantum-threat literature. Every
identifier was checked against a primary record and the HTTP status observed
was recorded.

The passes were worth their cost. They found that there is no published
FIPS 206, that RFC 9711 is the Entity Attestation Token rather than the
attestation-phrases document, that NIST IR 8547 is now a final report of
October 2026 rather than the 2024 draft, that FIPS 197 is withdrawn in favour
of FIPS 197-upd1, that the printed ML-DSA commitment hash is superseded by an
erratum, and that the CNSA 2.0 mandates are the larger parameter sets rather
than the defaults the implementation uses. The corrections are listed in
corrections.md.

The passes also established the parameter tables that the manuscript quotes,
which were then checked against the implementation: the ML-KEM-768 parameters
and the ML-DSA-65 parameters in the reference implementation match the
verified tables exactly.

## 2026-12-11 --- the outline

The chapter structure was fixed after the research, not before. Seven parts and
thirty-nine chapters, with the order following the argument: the problem, the
cryptographic substrate, the post-quantum primitives, the protocol, the attacks
on it, the interoperability, and the implementation.

## 2026-12-11 --- the cover

The cover style was drawn at random from the fixed fourteen-item house pool
with a seed derived from the title, and the draw was recorded. The draw was
"vintage NASA poster". The plate was drawn in code, as the house pipeline does
for that style, after a text-to-image service refused the request for
insufficient credit allowance.
