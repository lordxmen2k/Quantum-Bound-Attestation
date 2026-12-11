# Corrections

What had to be corrected, including the writer's own initial assumptions. Each
entry names the error, the correction, and the primary record that establishes
the correction. The point of this file is that a reader who suspects the
manuscript of asserting something convenient can check what was corrected and
why.

## 1. NIST IR 8547 is a final report, not a draft

**The error.** The first working outline treated IR 8547 as the November 2024
initial public draft, which was the correct description of the document when
the outline was written in the first half of 2026.

**The correction.** IR 8547 was finalised. The CSRC publication page gives a
publication date of 27 October 2026 and the document header reads October 2026.
The timeline it sets is unchanged in substance: quantum-vulnerable public-key
cryptography is deprecated after 2030 and disallowed under NIST standards and
guidelines after 2035.

**Why it matters.** The final report also carries the executive order and the
Office of Management and Budget memorandum that the draft did not, so the
migration deadlines in Part III are quoted from the final text rather than from
a draft that was superseded.

## 2. There is no FIPS 206

**The error.** The working outline cited "FIPS 206" for the Fermat-Nyberg-Schoen
signature standard, which is a plausible-looking citation that would have been
wrong.

**The correction.** No such document exists. The CSRC publication pages for
FIPS 206 final, initial public draft and draft all return HTTP 404; there is no
DOI; and the CSRC Selected Algorithms page lists Falcon as "FIPS coming soon".
The additional-signature round three candidates were announced on 14 May 2026,
and the citable status report is NIST IR 8610.

**Why it matters.** The manuscript says nothing about FIPS 206, and where it
discusses the state of the FN-DSA track it cites IR 8610.

## 3. RFC 9711 is the Entity Attestation Token

**The error.** The working outline assumed that RFC 9711 was the attestation
phrases document, TAPS.

**The correction.** RFC 9711 is "The Entity Attestation Token (EAT)", April
2025, Standards Track. A complete search of the RFC Editor index returns no
"Attestation Phrases" RFC; TAPS remains an Internet-Draft, and its version
number could not be verified in the environment used.

**Why it matters.** Part VI cites RFC 9711 for what it is.

## 4. FIPS 197 (2001) is withdrawn

**The error.** The manuscript would have cited FIPS 197.

**The correction.** The 2001 edition is withdrawn. The live standard is
FIPS 197-upd1, published 26 November 2001 and updated 9 May 2023, DOI
10.6028/NIST.FIPS.197-upd1. The update makes no technical change to the
algorithm; it changes the document.

**Why it matters.** The AES parameters in Part II are cited to FIPS 197-upd1.

## 5. The ML-DSA commitment hash is mu first

**The error.** The working outline gave the commitment hash as H(w1 || mu),
which is what the printed FIPS 204 Section 3.3 says.

**The correction.** Algorithm 7 computes it as H(mu || w1Encode(w1), lambda/4).
The erratum of 2 December 2025 corrects Section 3.3 to match, and states that
the correct version will be used. The message representative is itself a hash,
mu := H(BytesToBits(tr) || M', 64), not a concatenation, and the commitment
hash does not cover the second half of the response at all.

**Why it matters.** Chapter 16 states the corrected form and says that the
printed form is superseded.

## 6. The ML-DSA repetitions were corrected

**The error.** The parameter table in FIPS 204 gives the Repetitions row as
4.25, 5.1 and 3.85, and the minimum allowable loop iterations as 814.

**The correction.** The erratum of 31 July 2026 gives 4.36, 5.14 and 3.91, and
821 iterations.

**Why it matters.** These are bounds in the rejection-sampling analysis rather
than algorithm constants, so an implementation that passes the known-answer
vectors is unaffected. The manuscript uses the corrected values and says that
they supersede the printed ones.

## 7. G is SHA3-512, and there is no per-parameter-set variation

**The error.** The working outline stated that the matrix expansion function in
ML-KEM uses SHAKE-128 for one parameter set and SHAKE-256 for another.

**The correction.** FIPS 203 defines G(c) := SHA3-512(c), with no
parameter-set variation anywhere in the standard. SHAKE128 is the extendable
output function used for matrix expansion and rejection sampling; SHAKE256 is
the pseudorandom function and the J function.

**Why it matters.** Chapter 13 states the instantiation correctly.

## 8. ML-DSA-44 is security category 2

**The error.** Secondary sources describe ML-DSA-44 as category 1.

**The correction.** FIPS 204 and NIST IR 8547 Table 3 give category 2, with the
documented footnote that the category drops to 1 if an approved random bit
generator of at least 128 bits but less than 192 bits of security is used.

**Why it matters.** Chapter 18 states the categories with the footnote
attached.

## 9. The quantum-readiness guidance has no phases

**The error.** The working outline described the 2023 CISA, NSA and NIST
quantum-readiness guidance as having three phases, A, B and C.

**The correction.** The document was published on 21 August 2023 and has six
unnumbered sections; the word "phase" does not occur in it. The phased
structures belong to OMB M-26-15, to the United Kingdom's timelines, and to
NIST's own deprecation and disallowance dates.

**Why it matters.** The manuscript does not attribute phases to that document.

## 10. CNSA 2.0 requires the larger parameter sets

**This is not a correction to a prior statement so much as a fact the
manuscript had to accommodate.** The reference implementation defaults to
ML-KEM-768 and ML-DSA-65, which are NIST's recommended defaults. NSA's CNSA 2.0
requires ML-KEM-1024 for key establishment and ML-DSA-87 for signatures.

**How it is handled.** The protocol's algorithm set is a parameter of the
manifest and is checked exactly against the verifier's configuration, so a
deployment subject to CNSA 2.0 changes one constant. The manuscript says so
plainly rather than presenting the defaults as universal.

## 11. The writer's own claim about a quadratic blow-up

**The error.** An early draft of the argument about triple hashing asserted
that the cost of computing a triple hash grows quadratically with the number
of layers.

**The correction.** The cost is one hash evaluation per layer, which is a
constant factor and not a quadratic one. The argument does not rest on the
cost anyway; it rests on the entropy bound of Theorem 5.1, and the correction
removes an argument that was both wrong and unnecessary.

## 12. Two identifiers that could not be verified

The following are cited nowhere in the manuscript and are recorded here so that
their absence is not mistaken for an oversight.

- A standalone normative sentence in FIPS 203 stating that the shared secret
  is 32 bytes. No such sentence exists; the size is fixed by Table 3 together
  with Section 3.2's statement that the key establishment "will never
  explicitly fail" and that each party outputs a 256-bit value. The
  manuscript cites both places.
- The exact glyph of the FIPS 204 Table 1 challenge-entropy formula. The
  values --- 192, 225 and 257 --- are verified and are reproduced exactly by
  floor(log2(binomial(256, tau)) + tau), but the binomial glyph does not
  survive the PDF text layer and could not be recovered. The manuscript
  typesets the formula and cites the values.

## 13. The cover style could not be generated by an image service

The cover plate was to be produced by a text-to-image service. The service
refused the request for insufficient credit allowance. The house pipeline for
the drawn style produces the plate in code, as the prior titles in this series
do, so the plate was drawn in code instead. The draw and the refusal are both
recorded in cover_draw.json.
