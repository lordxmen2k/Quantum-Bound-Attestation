# House style for "Quantum-Bound Attestation"

This file is the brief for every chapter of this book. Read it before writing.

## What the book is

A PhD-level monograph that specifies a post-quantum attestation protocol, states its
security argument, attacks it, implements it, and validates the implementation against an
independent one. The author is Gerald Enrique Nelson Mc Kenzie; the imprint is Tico
Internet LLC; the edition is 2026 First Edition; the licence is Apache License 2.0.

The thesis: four things (a signed software artefact, a signed model, a transaction origin,
and encrypted data) must travel together, and they can be bound together by putting their
four digests into the AEAD associated data, with key material coming only from ML-KEM.

## The register

Real mathematics inline, explained from first principles. The reader is a competent
engineer or a graduate student, not a specialist in lattice cryptography. Every concept is
defined when it is used. Never assume the reader knows what an associated data is, what a
security category is, what a rejection loop is for, or why a hash is not a signature.

Write in the third person, in the present tense, and in the indicative. Prefer the concrete
noun to the abstract one. Prefer the equation to the paraphrase. Where the evidence does not
settle a question, say so in the text and do not smooth it over.

Length: **1,700 to 2,100 words** per chapter, not counting the equations and the tables.
That is roughly seven and a half pages at this trim.

## LaTeX: what is available

The preamble is `source/preamble.tex`. Read it. The macros you may use are defined there.
The important ones:

    \code{...}        text in the code face, breaking anywhere
    \Rring            the ring ZZ_q[X]/(X^256+1)
    \Rringz           ZZ[X]/(X^256+1)
    \AAD              the associated data, as a math symbol
    \enc \dec \sign \vfy \mac \hash \prf \xof \aead
    \kgen \kenc \kdec
    \Prob \Adv \AdvA{...} \negl
    \ZZ \FF \NN \RR \QQ \CC
    \norm{...}        double bars
    \Tr \tr \det    trace, transpose
    \deg \rank \len \coeffs \sgn
    \byt \bytdec \bitdec \bitpack
    \dsse \PAE \JCS
    \CT \IT \SK \PK \ss \ct \m \nonce
    \bytes{32} \bits{256} \hex{...}
    \idx{...}         an index entry
    \figref{...} \tabref{...}
    \qedsym           the end-of-proof square (use it in a proof)

Do NOT use `\square`: the math font does not carry it and it will typeset as a missing
glyph. Do NOT use `\mathbb` for anything other than the letters above. Do NOT use
`amssymb`. Do NOT use `\Re`, `\square`, `\oplus`, `\setminus` or `\boxplus`
in an equation: the math font does not carry them. Use `\operatorname{Tr}`, `\qedsym`,
`\tboxplus`, `\setminusop`, `\mathbf{1}` and `\two`.

Environments available: `takeaway`, `mythbox`, `deeper`, `seamnote`, `notice`,
`theorem`, `proof`, `keytakeaways`, `commonmyths`, `codeblock`, `itemize`,
`enumerate`, `description`, `table`, `figure`.

## Chapter files

One file per chapter: `source/chapters/chNN.tex`, where NN is the two-digit number in the
outline. The file begins with `\chapter{Title}` followed immediately by
`\label{ch:name}`. The `\part{...}` command goes in the FIRST chapter file of each part
and nowhere else.

A chapter ends with either a `keytakeaways` block or a `commonmyths` block. Use
`keytakeaways` for a chapter that teaches something, and `commonmyths` for a chapter
that corrects something. A chapter that both teaches and corrects may carry both.

## Figures and tables

Figures are supplied by the build. To place one, use exactly this form, with the caption
text given to you:

    \begin{figure}[H]
    \centering
    \includegraphics[width=\textwidth]{../figures/fig_NAME.pdf}
    \caption{CAPTION TEXT}
    \label{fig:NAME}
    \end{figure}

Only use figure names that are given to you in your brief. Never invent a figure name.

For a table, use the pattern below and keep the column count small. Use `P` columns
(a ragged-right prose column) so that narrow columns do not break words, and set
`\hyphenpenalty=10000` inside every cell.

    \begin{table}[H]
    \centering
    \caption{CAPTION TEXT}
    \label{tab:NAME}
    \begin{tabularx}{\textwidth}{@{}l P{3.0in}@{}}
    \toprule
    HEAD & HEAD \\
    \midrule
    a & b \\
    \bottomrule
    \end{tabularx}
    \end{table}

If a table has more than four columns, it will not fit. Use two or three.

## Citations

Cite by identifier in the running text, for example "FIPS 203, Table 2" or "RFC 8785,
Section 3.2.3". Never write a citation you have not verified. The verified identifiers are
in `research/source_ledger_nist.md` and, for the IETF and policy material, in the ledger
files given to you. If you need an identifier that is not in a ledger, mark it
**UNVERIFIED** in the text and move on; do not guess a number, a date, or a DOI.

Facts are current as of 11 December 2026. Date-stamp anything that moves.

## The corrections below are verified. Do not write the superseded version.

1. **NIST IR 8547 is a FINAL report dated October 2026** (published 2026-10-27), not the
   November 2024 initial public draft. It states: "NIST will deprecate quantum-vulnerable
   public-key cryptography after 2030 and disallow its use under NIST standards and
   guidelines after 2035." It also carries the EO 14412 and OMB M-26-15 deadlines: key
   establishment by 31 December 2030, digital signatures by 31 December 2031, and TLS 1.3
   no later than 2 January 2030.
2. **FIPS 206 does not exist.** There is no published FN-DSA standard: `/fips/206/final`,
   `/ipd` and `/draft` all return 404, and the CSRC Selected Algorithms page shows
   Falcon as "FIPS coming soon". The citable status report is NIST IR 8610. Never write
   "FIPS 206".
3. **FIPS 197 (2001) is withdrawn.** Cite **FIPS 197-upd1** (updated 9 May 2023),
   DOI 10.6028/NIST.FIPS.197-upd1.
4. **FIPS 204's Repetitions row is 4.36, 5.14, 3.91** for ML-DSA-44/65/87, corrected by
   the erratum of 31 July 2026 (the printed 4.25, 5.1, 3.85 are superseded). The minimum
   allowable `pf` loop iterations is 821, not 814.
5. **The ML-DSA commitment hash is `c-tilde := H(mu || w1Encode(w1), lambda/4)`** — mu
   first, and no w2. The erratum of 2 December 2025 corrects Section 3.3, which printed it
   as `w1 || mu`.
6. **The message representative is `mu := H(BytesToBits(tr) || M', 64)`** — a 64-byte
   hash, not a concatenation.
7. **In FIPS 203, G is SHA3-512**, not a SHAKE function, and there is no per-parameter-set
   variation in G. SHAKE128 is the XOF; SHAKE256 is PRF_eta and J.
8. **ML-DSA-44 is security category 2**, not 1 (it drops to 1 only if an RBG of less than
   192 bits is used).
9. **UseHint's bound is `0 <= r1 <= (q-1)/2*gamma2 - 1`** (erratum of 27 February 2026).
10. **ML-KEM-512 has eta1 = 3**; ML-KEM-768 and 1024 have eta1 = 2. `du/dv` are 10/4,
    10/4 and 11/5.
11. **ML-DSA's eta is 2, 4, 2** for 44/65/87; gamma1 is 2^17, 2^19, 2^19; gamma2 is
    (q-1)/88, (q-1)/32, (q-1)/32; omega is 80, 55, 75.
12. **SLH-DSA's 128f sets are category 1**, and they are the documented exception to the
    message-bound-signature property.
13. **The ML-KEM ring is q = 3329 with zeta = 17**, a primitive 256th root of unity, and
    128 primitive 256th roots and no primitive 512th roots. **The ML-DSA ring is
    q = 8380417 with zeta = 1753**, a primitive 512th root of unity. These are different
    rings in different chapters. Do not mix them.
14. **The ML-KEM shared secret is 32 bytes** for all three parameter sets. It is fixed by
    FIPS 203 Table 3 together with Section 3.2's "each output a 256-bit value"; there is no
    separate normative sentence saying so.
15. **The KEM decryption failure rates are 2^-138.8, 2^-164.8 and 2^-174.8** for
    ML-KEM-512, 768 and 1024.

## Things not to do

- Do not write production notes about how the book was built. The reader is not interested.
- Do not mention any AI system, model, or tool.
- Do not say "obviously", "clearly", or "it is easy to see".
- Do not use the word "hash verified" as if it were a standard term.
- Do not claim the reference implementation is production-ready. It is written in
  interpreted Python so that it can be read against the standard line by line.
- Do not reference another chapter with `\ref` unless the label is given to you in your
  brief. Every `\ref` you write must resolve, or the build fails the undefined-reference
  check.
