# NIST Post-Quantum Cryptography Standards - VERIFIED SOURCE LEDGER

**Scope:** source verification for the PQC-attestation manuscript (Tico Internet LLC / Gerald Enrique Nelson McKenzie).
**Method:** every entry below was loaded from the issuing agency's own primary record (nist.gov, csrc.nist.gov, doi.org resolving to nvlpubs.nist.gov) with a live HTTP client. The status code recorded is the one observed on the retrieval date. Values, parameter tables and equations were extracted from the official PDF text layer and cross-checked positionally (word coordinates) wherever the text layer garbled superscripts; where a glyph could not be recovered, that is flagged UNVERIFIED rather than guessed.

**Retrieval date for every status code below: 2026-12-11 (UTC).**

---

## SECTION 1 - SOURCE LEDGER

| # | Source | Identifier / locator | Verified URL + HTTP status observed | What it supports in the book |
|---|--------|----------------------|--------------------------------------|------------------------------|
| 1 | NIST FIPS 203 - *Module-Lattice-Based Key-Encapsulation Mechanism Standard* | FIPS 203; DOI 10.6028/NIST.FIPS.203; published **2024-08-13** (CSRC meta citation_publication_date 2024/08/13) | https://csrc.nist.gov/pubs/fips/203/final -> **200**; https://doi.org/10.6028/NIST.FIPS.203 -> **200** (redirects to https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf, 1,252,341 bytes) | The ML-KEM chapter's normative source: parameter sets, sizes, security categories, K-PKE and FO algorithms, NTT, CBD, compress/decompress |
| 2 | FIPS 203 Table 2 (Sec. 8) - approved ML-KEM parameter sets | Table 2, "Approved parameter sets for ML-KEM" | same PDF as #1 -> **200** | Exact (n, q, k, eta1, eta2, du, dv) and required RBG strength for ML-KEM-512/768/1024 |
| 3 | FIPS 203 Table 3 - sizes of ML-KEM keys and ciphertexts | Table 3 | same PDF as #1 -> **200** | ek/dk/ct/shared-secret byte lengths; the 32-byte shared-secret restriction |
| 4 | FIPS 203 Sec. 3.3, Sec. 6.3, Sec. 7.3 - approved uses, input checking, implicit rejection | Sec. 3.3, 6.3, 7.3 | same PDF as #1 -> **200** | Decapsulation-failure / CCA-transform discussion and the 32-byte shared-secret requirement |
| 5 | NIST FIPS 204 - *Module-Lattice-Based Digital Signature Standard* | FIPS 204; DOI 10.6028/NIST.FIPS.204; published **2024-08-13** | https://csrc.nist.gov/pubs/fips/204/final -> **200**; https://doi.org/10.6028/NIST.FIPS.204 -> **200** (redirects to https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf, 3,291,746 bytes) | The ML-DSA chapter's normative source: parameter table, sizes, security categories, signing/verification algorithms |
| 6 | FIPS 204 Table 1 - ML-DSA parameter sets | Table 1, "ML-DSA parameter sets" | same PDF as #5 -> **200** | Exact q, zeta, d, tau, lambda, gamma1, gamma2, (k,l), eta, beta, omega, challenge entropy, repetitions, claimed security strength |
| 7 | FIPS 204 Table 2 - sizes of ML-DSA keys and signatures | Table 2 | same PDF as #5 -> **200** | sk/pk/signature byte lengths (2560/1312/2420, 4032/1952/3309, 4896/2592/4627) |
| 8 | FIPS 204 Sec. 6.1-6.3, Algorithms 6/7/8 - keygen, sign, verify | Sec. 6.1, 6.2, 6.3 | same PDF as #5 -> **200** | Key generation, Fiat-Shamir-with-aborts rejection loop, message representative mu, commitment hash c-tilde, hint computation |
| 9 | NIST FIPS 205 - *Stateless Hash-Based Digital Signature Standard* | FIPS 205; DOI 10.6028/NIST.FIPS.205; published **2024-08-13** | https://csrc.nist.gov/pubs/fips/205/final -> **200**; https://doi.org/10.6028/NIST.FIPS.205 -> **200** (redirects to https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf, 1,055,752 bytes) | The SLH-DSA chapter: 12 parameter sets, security categories, SHA2 vs SHAKE instantiations |
| 10 | FIPS 205 Table 2 - SLH-DSA parameter sets | Table 2 | same PDF as #9 -> **200** | n, h, d, h-prime, a, k, lg_w, m, security category, pk bytes, sig bytes for all 12 sets |
| 11 | FIPS 205 Sec. 11.1, 11.2.1, 11.2.2 - hash-function instantiations | Sec. 11.1 (SHAKE), 11.2.1 (SHA2, n=16), 11.2.2 (SHA2, n=24/32) | same PDF as #9 -> **200** | Which hash family backs each parameter set (SHAKE256 for all SHAKE sets; SHA-256 + MGF1-SHA-256 for 128s/128f; SHA-512 + MGF1-SHA-512 + HMAC-SHA-512 for 192s/192f/256s/256f) |
| 12 | **NIST FIPS 206 (FN-DSA) - CURRENT STATUS: NOT PUBLISHED** | No FIPS 206 identifier exists. **UNVERIFIED - there is no published FIPS 206 to cite** | https://csrc.nist.gov/pubs/fips/206/final -> **404**; https://csrc.nist.gov/pubs/fips/206/ipd -> **404**; https://csrc.nist.gov/pubs/fips/206/draft -> **404**; https://doi.org/10.6028/NIST.FIPS.206.ipd -> **404**; https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.206.ipd.pdf -> **404**; https://csrc.nist.gov/publications/draft-pubs -> **200** (zero occurrences of "FIPS 206", "FN-DSA" or "Falcon" on the All-Public-Drafts page) | Proves FIPS 206 remains **unpublished** as of 2026-12-11: no draft FIPS 206 document, no DOI, no CSRC publication page. Positive evidence in #13-#15 |
| 13 | NIST "Selected Algorithms" page (PQC standardization) | Falcon (2022) row reads "**FIPS coming soon**"; HQC (2025) row reads "**FIPS coming soon**"; KYBER -> FIPS 203, DILITHIUM -> FIPS 204, SPHINCS+ -> FIPS 205 | https://csrc.nist.gov/Projects/post-quantum-cryptography/post-quantum-cryptography-standardization/selected-algorithms -> **200** | Primary proof that FN-DSA (Falcon) has **no FIPS number yet**; also the anchor for the 2022 and 2025 selections |
| 14 | NIST CSRC - *Post-Quantum Cryptography: Additional Digital Signature Schemes* | Page states: "The Round 3 candidates were announced **May 14, 2026**"; "The second round continued until May 2026"; page footer "Updated October 13, 2026" | https://csrc.nist.gov/projects/pqc-dig-sig -> **200** (reached via redirect from .../post-quantum-cryptography-standardization/additional-digital-signature-schemes) | The live status of the FN-DSA track: the additional-signature round 3 was only announced in May 2026; standardization still in progress |
| 15 | NIST IR 8610 - *Status Report on the Second Round of the Additional Digital Signature Schemes for the NIST PQC Standardization Process* | NIST IR 8610 | https://csrc.nist.gov/pubs/ir/8610/final -> **200** | The current official status report for the FN-DSA standardization track; cite this instead of a non-existent FIPS 206 |
| 16 | NIST IR 8547 - *Transition to Post-Quantum Cryptography Standards* (**FINAL**) | NIST IR 8547; DOI 10.6028/NIST.IR.8547; CSRC publication date **2026-10-27**; document header "**October 2026**"; authors "Moody D, Perlner R, Regenscheid A, Robinson A, Cooper D (2026)" | https://csrc.nist.gov/pubs/ir/8547/final -> **200**; https://doi.org/10.6028/NIST.IR.8547 -> **200** (redirects to https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf, 739,649 bytes) | The authoritative transition timeline, the five post-quantum security categories, and the algorithm-to-security-category tables for the migration chapter |
| 17 | NIST IR 8547 ipd (initial public draft) | DOI 10.6028/NIST.IR.8547.ipd; draft date **2024-11-12** | https://csrc.nist.gov/pubs/ir/8547/ipd -> **200**; https://doi.org/10.6028/NIST.IR.8547.ipd -> **200** (https://nvlpubs.nist.gov/nistpubs/ir/2024/NIST.IR.8547.ipd.pdf, 887,717 bytes) | Needed only if the book contrasts the 2024 draft timeline with the October 2026 final |
| 18 | NIST News - "NIST Selects HQC as Fifth Algorithm for Post-Quantum Encryption" | **March 11, 2025** | https://www.nist.gov/news-events/news/2025/03/nist-selects-hqc-fifth-algorithm-post-quantum-encryption -> **200** | The HQC backup-KEM selection: exact date, backup rationale, draft-in-a-year / final-in-2027 plan |
| 19 | NIST News - "NIST PQC Standardization Process - HQC Announced as a 4th Round Selection" | March 11, 2025 | https://www.nist.gov/news-events/news/2025/03/nist-pqc-standardization-process-hqc-announced-4th-round-selection -> **200** | The formal "4th round selection" framing of the HQC decision |
| 20 | NIST IR 8545 - *Status Report on the Fourth Round of the NIST PQC Standardization Process* | NIST IR 8545 | https://csrc.nist.gov/pubs/ir/8545/final -> **200** | The full rationale document behind the HQC selection (for the "why a backup" argument) |
| 21 | NIST News - "NIST Asks Public to Help Future-Proof Electronic Information" (Call for Proposals) | **December 20, 2016**; submissions due Nov. 30, 2017 | https://www.nist.gov/news-events/news/2016/12/nist-asks-public-help-future-proof-electronic-information -> **200** | The formal start of the PQC standardization process (the 2016 call for proposals) |
| 22 | NIST News - "Candidate Quantum-Resistant Cryptographic Algorithms Publicly Available" (Round 1) | **December 28, 2017**; 69 submissions | https://www.nist.gov/news-events/news/2017/12/candidate-quantum-resistant-cryptographic-algorithms-publicly-available -> **200** | The 2017 Round 1 candidate announcement |
| 23 | NIST IR 8240 - *Status Report on the First Round of the NIST PQC Standardization Process* | NIST IR 8240; states 82 submissions, 69 accepted as First-Round Candidates on **Dec. 20, 2017** | https://csrc.nist.gov/pubs/ir/8240/final -> **200** | The precise Round 1 acceptance date (Dec 20, 2017) versus public posting (Dec 28, 2017) - cite both if the book gives a date |
| 24 | NIST News - "PQC Standardization Process: Third Round Candidate Announcement" | **July 22, 2020**; 7 finalists + 8 alternates | https://www.nist.gov/news-events/news/2020/07/pqc-standardization-process-third-round-candidate-announcement -> **200** | The 2020 Round 3 selection announcement; names the 7 finalists (Classic McEliece, CRYSTALS-KYBER, NTRU, SABER; CRYSTALS-Dilithium, FALCON, Rainbow) |
| 25 | NIST IR 8309 - *Status Report on the Second Round of the NIST PQC Standardization Process* | NIST IR 8309 | https://csrc.nist.gov/pubs/ir/8309/final -> **200** | The decision-process rationale behind the Round 3 slate |
| 26 | NIST News - "NIST Announces First Four Quantum-Resistant Cryptographic Algorithms" | **July 5, 2022** | https://www.nist.gov/news-events/news/2022/07/nist-announces-first-four-quantum-resistant-cryptographic-algorithms -> **200** | The 2022 announcement of the algorithms selected for standardization (CRYSTALS-Kyber, CRYSTALS-Dilithium, FALCON, SPHINCS+) |
| 27 | NIST IR 8413 - *Status Report on the Third Round of the NIST PQC Standardization Process* | NIST IR 8413 (July 2022) | https://csrc.nist.gov/pubs/ir/8413/final -> **200** | The formal rationale for the 2022 selection |
| 28 | NIST News - "NIST Releases First 3 Finalized Post-Quantum Encryption Standards" | **August 13, 2024** | https://www.nist.gov/news-events/news/2024/08/nist-releases-first-3-finalized-post-quantum-encryption-standards -> **200** | The FIPS 203/204/205 release announcement (matches the CSRC publication dates exactly) |
| 29 | NIST CSRC - PQC project overview page | States FIPS 203/204/205 "were published August 13, 2024"; "HQC was selected for standardization on March 11, 2025"; "NIST IR 8545 ... is now available"; lists only FIPS 203/204/205 under "PQC Standards" | https://csrc.nist.gov/Projects/Post-Quantum-Cryptography -> **200** | One-page corroboration of the standards timeline and of the absence of a published FIPS 206 |
| 30 | **FIPS 203 errata - "Potential Updates (Errata)" spreadsheet** | 2 entries dated **2025-03-31** (Appendix A, zeta array) and **2025-10-17** (Sec. 5.3, Algorithm 15 comment) | https://csrc.nist.gov/files/pubs/fips/203/final/docs/fips-203-potential-updates.xlsx -> **200** | The two known FIPS 203 errata; the book must not repeat the "decode plaintext m from polynomial v" typo |
| 31 | **FIPS 204 errata - "Potential Updates (Errata)" spreadsheet** | 12 entries dated **2024-09-20 to 2026-07-31**; sheet title row reads "Potential Updates (Errata) - Last updated 7/31/2026" | https://csrc.nist.gov/files/pubs/fips/204/final/docs/fips-204-potential-updates.xlsx -> **200** | The known FIPS 204 errata: zeta/NTT double-evaluation, c-tilde ordering (mu then w1), UseHint bound, corrected Repetitions and loop-limit numbers, Appendix A Montgomery rewrite |
| 32 | NIST FIPS 197 / **FIPS 197-upd1** - *Advanced Encryption Standard (AES)* | **FIPS 197 (November 26, 2001) is WITHDRAWN**; superseded by **NIST FIPS 197-upd1**, "Published November 26, 2001; Updated **May 9, 2023**"; DOI 10.6028/NIST.FIPS.197-upd1 | https://csrc.nist.gov/pubs/fips/197/final -> **200** (CSRC citation_doi = https://doi.org/10.6028/NIST.FIPS.197-**upd1**, citation_publication_date 2023/05/09); https://doi.org/10.6028/NIST.FIPS.197-upd1 -> **200** (https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.197-upd1.pdf, 1,184,436 bytes); https://doi.org/10.6028/NIST.FIPS.197 -> **200** but serves the **withdrawn 2001 edition** | AES-256 parameters (Nk = 8, Nb = 4, key 256 bits, block 128 bits, Nr = 14) and the GCM/HMAC building blocks. **Do not cite plain "FIPS 197" as the current standard** |
| 33 | NIST FIPS 180-4 - *Secure Hash Standard (SHS)* | FIPS 180-4 Update 1; DOI 10.6028/NIST.FIPS.180-4; CSRC date **2015-08-04** | https://csrc.nist.gov/pubs/fips/180-4/upd1/final -> **200**; https://doi.org/10.6028/NIST.FIPS.180-4 -> **200** (https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf, 833,315 bytes) | SHA-384 and SHA-2 family parameters: message length < 2^128 bits, block 1024 bits, word 64 bits, digest 384 bits |
| 34 | NIST SP 800-38D - *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC* | SP 800-38D; DOI 10.6028/NIST.SP.800-38D; published **2007-11-28** | https://csrc.nist.gov/pubs/sp/800/38/d/final -> **200**; https://doi.org/10.6028/NIST.SP.800-38D -> **200** (redirects to https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf, 271,960 bytes) | GCM construction: GHASH (Algorithm 2), GCTR (Algorithm 3), encryption/decryption steps, tag computation, tag-length constraints (Tables 1-2) |
| 35 | NIST SP 800-131A Rev. 2 - *Transitioning the Use of Cryptographic Algorithms and Key Lengths* | SP 800-131A Rev. 2; DOI **10.6028/NIST.SP.800-131Ar2** (no dot before "r2"); published **2019-03-21** | https://csrc.nist.gov/pubs/sp/800/131/a/r2/final -> **200**; https://doi.org/10.6028/NIST.SP.800-131Ar2 -> **200** (https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-131Ar2.pdf, 686,214 bytes); the form 10.6028/NIST.SP.800-131A**.r2** -> **404** | The algorithm / key-length to security-strength to approval-status mapping the book's table needs (Tables 1, 2, 4, 8) and the deprecation/disallowance vocabulary used by IR 8547 |
| 36 | NIST IR 8547 Sec. 4.1 Table 1 - post-quantum security categories | Categories 1 to 5 with example primitives | https://csrc.nist.gov/pubs/ir/8547/final -> **200** | The five-category scale used to describe ML-KEM / ML-DSA / SLH-DSA strength in the book's introduction |
| 37 | NIST IR 8547 Sec. 4.1.1-4.1.2 Tables 2-5 | Quantum-vulnerable signature and key-establishment schemes vs post-quantum ones, with transition dates | https://csrc.nist.gov/pubs/ir/8547/final -> **200** | The transition tables and the ML-KEM / ML-DSA security-category rows (including the ML-DSA-44 footnote) |

**Status-code legend:** every code above was observed by an HTTP client against the exact URL shown. doi.org codes are the status after following the redirect to the NIST document server.

---
## SECTION 2 - EQUATION AND PARAMETER NOTES

Every extract below is annotated with the source identifier it came from. Symbols: the PDF text layer renders math in a Latin Modern Math font, so variable names below are transcribed in plain ASCII (a = polynomial, z = zeta, u = mu, e = eta, d = delta, l = lambda, g = gamma, t = tau, r = rho, c-tilde = commitment hash). Where FIPS uses a distinct glyph that the text layer could not recover, that is stated explicitly.

### A. ML-KEM - NIST FIPS 203 (https://doi.org/10.6028/NIST.FIPS.203, HTTP 200)

**A.1 Table 2 - approved parameter sets (verified by word-position extraction, printed page 39)**

| Parameter set | n | q | k | eta1 | eta2 | du | dv | Required RBG strength (bits) | Security category |
|---|---|---|---|---|---|---|---|---|---|
| ML-KEM-512 | 256 | 3329 | 2 | **3** | 2 | 10 | 4 | 128 | 1 |
| ML-KEM-768 | 256 | 3329 | 3 | 2 | 2 | 10 | 4 | 192 | 3 |
| ML-KEM-1024 | 256 | 3329 | 4 | 2 | 2 | **11** | **5** | 256 | 5 |

Column order in the printed table is n, q, k, eta1, eta2, du, dv, required RBG strength. Categories are stated in the Sec. 8 narrative: "Concretely, ML-KEM-512 is claimed to be in security category 1, ML-KEM-768 is claimed to be in security category 3, and ML-KEM-1024 is claimed to be in security category 5." Same section: "NIST recommends using ML-KEM-768 as the default parameter set."

**A.2 Table 3 - sizes in bytes (verified)**

| Parameter set | Encapsulation key | Decapsulation key | Ciphertext | Shared secret key |
|---|---|---|---|---|
| ML-KEM-512 | 800 | 1632 | 768 | **32** |
| ML-KEM-768 | 1184 | 2400 | 1088 | **32** |
| ML-KEM-1024 | 1568 | 3168 | 1568 | **32** |

**A.3 Ring, negacyclic structure and NTT (Sec. 4.3, eq. 4.9 to 4.14)**

- q = 3329 = 2^8 * 13 + 1; n = 256. FIPS 203 Sec. 4.3: "the ring R_q is the ring Z_q[X]/(X^n + 1) of polynomials of the form f = f_0 + f_1 X + ... + f_255 X^255 (where f_j in Z_q for all j), with the ring operations defined by arithmetic modulo X^n + 1."
- Root of unity: "In ML-KEM, q is the prime 3329 = 2^8 * 13 + 1, and n = 256. There are 128 primitive 256-th roots of unity and no primitive 512-th roots of unity in Z_q. Note that **zeta = 17 in Z_q is a primitive 256-th root of unity modulo q**. Thus, zeta^128 = -1."
- BitRev7(r): "if r = r_0 + 2 r_1 + 4 r_2 + ... + 64 r_6 with r_i in {0,1}, then BitRev7(r) = r_6 + 2 r_5 + 4 r_4 + ... + 64 r_0."
- Factorization (4.10): X^256 + 1 = product over i = 0..127 of (X^2 - zeta^(2*BitRev7(i)+1)).
- Target ring (4.11): T_q := direct sum over i = 0..127 of Z_q[X]/(X^2 - zeta^(2*BitRev7(i)+1)).
- NTT representation (4.12) and its coefficient mapping (4.13): f mod (X^2 - zeta^(2*BitRev7(i)+1)) = fhat[2i] + fhat[2i+1] X, for i = 0..127.
- Isomorphism (4.9): f x_{R_q} g = NTT^{-1}( fhat x_{T_q} ghat ).
- Multiplication in T_q (4.14): hhat[2i] + hhat[2i+1] X = (fhat[2i] + fhat[2i+1] X)(ghat[2i] + ghat[2i+1] X) mod (X^2 - zeta^(2*BitRev7(i)+1)).
- Algorithm 12 BaseCaseMultiply(a0, a1, b0, b1, gamma), modulus X^2 - gamma: c0 = a0*b0 + a1*b1*gamma ; c1 = a0*b1 + a1*b0 (all mod q).
- Algorithm 9 NTT(f): fhat <- f ; i <- 1 ; for len = 128, 64, ..., 2 { for start = 0, 2*len, ... { zeta <- zeta^BitRev7(i) mod q ; i <- i+1 ; for j = start .. start+len-1 { t <- zeta * fhat[j+len] ; fhat[j+len] <- fhat[j] - t ; fhat[j] <- fhat[j] + t } } } ; return fhat.
- Algorithm 10 NTT^{-1}(fhat): f <- fhat ; i <- 127 ; for len = 2, 4, ..., 128 { ... zeta <- zeta^BitRev7(i) mod q ; i <- i-1 ; t <- fhat[j] ; fhat[j] <- t + fhat[j+len] ; fhat[j+len] <- zeta*(fhat[j+len] - t) } ; finally **f <- f * 3303 mod q** ("multiply every entry by 3303 = 128^{-1} mod q"); return f.
- Negacyclic convolution (schoolbook): the book should define the product in R_q as (f * g)[i] = sum over j = 0..255 of f[j] * g[(i-j) mod 256] * (-1)^(floor((i-j)/256)) mod q, i.e. the wrap-around term is negated because X^256 = -1 in R_q. **Note:** FIPS 203 Sec. 2.4.5 says "multiplication in R_q will not be used" (for efficiency) and gives the NTT route as normative (eq. 2.8: hhat <- MultiplyNTTs(fhat, ghat)); the negacyclic form above is the algebraic meaning implied by (4.10)/(4.11), not an equation printed in the FIPS. Flagged as a derived definition.
- Notation (Sec. 2.4.1): the circle operation is multiplication in R_q; the hat denotes the T_q (NTT) representation; entry-wise addition and scalar multiplication apply to both rings.

**A.4 Centered binomial sampling - Algorithm 8 SamplePolyCBD_eta(B)**

Input: byte array B in B^(64*eta). Output: array f in Z_q^256.
1: b <- BytesToBits(B)
2: for i = 0 to 255:
3:   x <- sum over j = 0..eta-1 of b[2*i*eta + j]          (0 <= x <= eta)
4:   y <- sum over j = 0..eta-1 of b[2*i*eta + eta + j]      (0 <= y <= eta)
5:   f[i] <- x - y mod q
6: return f

Context (Sec. 4.2): "The distribution is parameterized by an integer eta in {2, 3}. To sample a polynomial from D_eta(R_q), each of its coefficients is independently sampled from a certain centered binomial distribution (CBD) on Z_q."

**A.5 Compression - Sec. 4.2.1, eq. (4.7) and (4.8)**

- Compress_d : Z_q -> Z_(2^d),  x |-> ceil( (2^d / q) * x ) mod 2^d
- Decompress_d : Z_(2^d) -> Z_q,  y |-> ceil( (q / 2^d) * y )
- "Division and rounding in the computation of these functions are performed in the set of rational numbers. Floating-point computations shall not be used."
- Properties: Compress_d(Decompress_d(y)) = y for all y in Z_(2^d) and all d < 12.

**A.6 Hash and XOF instantiation - Sec. 4.1 (IMPORTANT CORRECTION)**

- XOF (eq. 4.1): r := SHAKE128(M, 8*64). The XOF wrapper absorbs str_1..str_m then squeezes b_1..b_l bytes (Algorithm 2).
- PRF_eta (eq. 4.3): PRF_eta(s, b) := SHAKE256(s || b, 8*64*eta).
- (eq. 4.4): H(s) := SHA3-256(s)  and  J(s) := SHAKE256(s, 8*32).
- **G (eq. 4.5): G(c) := SHA3-512(c)**, with "G : B* -> B^32 x B^32 ... The two outputs of G will be denoted by (a, b) <- G(c), where a, b in B^32, and G(c) = a || b."
- **CORRECTION:** G is SHA3-512, **not** a SHAKE XOF, and there is **no per-parameter-set variation** in G. The SHAKE-128 / SHAKE-256 split is structural, not parametric: SHAKE128 is the XOF (matrix expansion and rejection sampling, eq. 4.1), SHAKE256 is PRF_eta (eq. 4.3) and J (eq. 4.4). Any manuscript sentence of the form "G uses SHAKE-128 for one parameter set and SHAKE-256 for another" is WRONG. Also: there is no parameter-set-specific hash instantiation anywhere in FIPS 203.
- ByteEncode_d / ByteDecode_d for 1 <= d <= 12; ByteDecode_12 outputs integers mod q and is explicitly **not** one-to-one (12-bit segments above q-1 = 3328 are reduced mod q).

**A.7 K-PKE (Sec. 5) - Encrypt (Algorithm 14) and Decrypt (Algorithm 15)**

K-PKE.Encrypt(ekPKE, m, r) - operative lines:
- y[i] <- SamplePolyCBD_eta1(PRF_eta1(r, N)) ; N <- N+1   (repeated k times)
- e1[i] <- SamplePolyCBD_eta2(PRF_eta2(r, N)) ; N <- N+1   (repeated k times)
- e2 <- SamplePolyCBD_eta2(PRF_eta2(r, N))
- yhat <- NTT(y)
- u <- NTT^{-1}(Ahat o NTT(y)) + e1hat
- mu <- Decompress_1(ByteDecode_1(m))
- v <- NTT^{-1}(that^T o NTT(yhat)) + e2 + mu
- c1 <- ByteEncode_du(Compress_du(u)) ; c2 <- ByteEncode_dv(Compress_dv(v))
- return c = (c1 || c2)

Algebraic form: the ciphertext is the pair (A^T y + e1, t^T y + e2 + mu) where (A, t = A s + e) is the public key, with the noise vectors drawn from the CBD.

K-PKE.Decrypt(dkPKE, c):
- c1 <- c[0 : 32*du*k] ; c2 <- c[32*du*k : 32*(du*k + dv)]
- u' <- Decompress_du(ByteDecode_du(c1)) ; v' <- Decompress_dv(ByteDecode_dv(c2))
- shat <- ByteDecode_12(dkPKE)
- w <- v' - NTT^{-1}(shat^T o NTT(u'))
- m <- ByteEncode_1(Compress_1(w))   [note: line 7's comment should read "from polynomial w" - see the FIPS 203 erratum]

K-PKE.KeyGen (Algorithm 13) starts with (rho, sigma) <- G(d || k), expands A via XOF from rho, samples s and e from the CBD, sets t = A s + e, and returns ekPKE = ByteEncode_12(t_hat) || rho and dkPKE = ByteEncode_12(s_hat).

**A.8 FO transform, implicit rejection, shared-secret length (Sec. 3.2, 6.1-6.3, 7)**

- Algorithm 16 ML-KEM.KeyGen_internal(d, z): (ekPKE, dkPKE) <- K-PKE.KeyGen(d) ; ek <- ekPKE ; dk <- (dkPKE || ek || H(ek) || z) ; return (ek, dk).
- Algorithm 17 ML-KEM.Encaps_internal(ek, m): **(K, r) <- G(m || H(ek))** ; c <- K-PKE.Encrypt(ek, m, r) ; return (K, c).
- Algorithm 18 ML-KEM.Decaps_internal(dk, c):
  1: dkPKE <- dk[0 : 384k]
  2: ekPKE <- dk[384k : 768k+32]
  3: h <- dk[768k+32 : 768k+64]
  4: z <- dk[768k+64 : 768k+96]      (implicit rejection value)
  5: m' <- K-PKE.Decrypt(dkPKE, c)
  6: (K', r') <- G(m' || h)
  7: Kbar <- J(z || c)
  8: c' <- K-PKE.Encrypt(ekPKE, m', r')
  9: if c != c' then
  10:   K' <- Kbar                   (implicit rejection)
  11: end if
  12: return K'
- FIPS 203's own words: "the algorithm performs an 'implicit rejection': the value of K' is changed to a hash of c together with the random value z stored in the ML-KEM secret key (see the discussion of decapsulation failures in Section 3.2)."
- FIPS 203's own words (Sec. 6.3, mandatory requirement): "The 'implicit reject' flag computed in step 9 (by comparing c and c') is a secret piece of intermediate data. As specified in the requirements in Section 3.3, this flag shall be destroyed prior to ML-KEM.Decaps_internal terminating. In particular, returning the value of the flag as an output in any form is not permitted."
- Sec. 3.2 on shared-secret length: "the key establishment procedure of ML-KEM will never explicitly fail, meaning that both ML-KEM.Encaps and ML-KEM.Decaps will each output a **256-bit value**." Table 3 fixes the shared secret at **32 bytes for all three parameter sets**. There is no separate standalone sentence "the shared secret shall be 32 bytes"; cite Table 3 together with Sec. 3.2.
- Decapsulation failure rates (Sec. 3.2, Table 1): ML-KEM-512 = 2^-138.8 ; ML-KEM-768 = 2^-164.8 ; ML-KEM-1024 = 2^-174.8.
- Sec. 3.3: "The public-key encryption scheme K-PKE described in Section 5 shall not be used as a stand-alone cryptographic scheme ... K-PKE.KeyGen (Algorithm 13), K-PKE.Encrypt (Algorithm 14), and K-PKE.Decrypt (Algorithm 15) are not approved for use as a public-key encryption scheme."
- The FO transform is named in FIPS 203: "the so-called Fujisaki-Okamoto (FO) transform".

### B. ML-DSA - NIST FIPS 204 (https://doi.org/10.6028/NIST.FIPS.204, HTTP 200)

**B.1 Table 1 - ML-DSA parameter sets (verified by word-position extraction, printed page 15)**

| Parameter | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|---|---|---|---|
| q - modulus | 8380417 | 8380417 | 8380417 |
| zeta - 512th root of unity in Z_q | 1753 | 1753 | 1753 |
| d - # dropped bits from t | 13 | 13 | 13 |
| tau - # of +/-1's in c | 39 | 49 | 60 |
| lambda - collision strength of c-tilde | 128 | 192 | 256 |
| gamma1 - coefficient range of y | 2^17 | 2^19 | 2^19 |
| gamma2 - low-order rounding range | (q-1)/88 | (q-1)/32 | (q-1)/32 |
| (k, l) - dimensions of A | (4,4) | (6,5) | (8,7) |
| eta - private key range | 2 | **4** | 2 |
| beta = tau * eta | 78 | 196 | 120 |
| omega - max # of 1's in hint h | 80 | 55 | 75 |
| Challenge entropy log2(C(256, tau)) + tau | 192 | 225 | 257 |
| Repetitions (as printed in FIPS 204) | 4.25 | 5.1 | 3.85 |
| Claimed security strength | **Category 2** | Category 3 | Category 5 |

- The "Challenge entropy" label: the text layer recovers "log2( (256, tau) ) + tau" with a math-font binomial glyph that does not extract, and OCR renders it as "log2( ("..") ) + tau". The VALUES 192 / 225 / 257 are verified and are reproduced exactly by floor(log2(C(256, tau)) + tau) = 192.7603 -> 192, 225.3450 -> 225, 257.0147 -> 257. The manuscript may typeset it as log2(binom(256, tau)) + tau; confirm against the printed page before final typesetting. (Glyph rendering itself: **UNVERIFIED**.)
- Repetitions are **superseded by the FIPS 204 erratum of 2026-07-31**: the correct values are **4.36, 5.14, 3.91**, and the minimum allowable pf loop iterations in Table 3 become **821** (not 814).
- Sec. 4 narrative: "Concretely, the parameter set ML-DSA-44 is claimed to be in security strength category 2, ML-DSA-65 is claimed to be in category 3, and ML-DSA-87 is claimed to be in category 5."

**B.2 Table 2 - sizes in bytes (verified)**

| Parameter set | Private key | Public key | Signature size |
|---|---|---|---|
| ML-DSA-44 | 2560 | 1312 | 2420 |
| ML-DSA-65 | 4032 | 1952 | 3309 |
| ML-DSA-87 | 4896 | 2592 | 4627 |

**B.3 Key generation - Algorithm 6 ML-DSA.KeyGen_internal(xi)**

1: (rho, rho', K) in B^32 x B^64 x B^32 <- H(xi || IntegerToBytes(k, 1) || IntegerToBytes(l, 1), 128)
3: Ahat <- ExpandA(rho)                       (A is generated and stored in NTT representation as Ahat)
4: (s1, s2) <- ExpandS(rho')
5: t <- NTT^{-1}(Ahat o NTT(s1)) + s2          (compute t = A s1 + s2)
6: (t1, t0) <- Power2Round(t)                  (compress t)
8: pk <- pkEncode(rho, t1)
9: tr <- H(pk, 64)
10: sk <- skEncode(rho, K, tr, s1, s2, t0)

**B.4 Signing - Algorithm 7 ML-DSA.Sign_internal(sk, M', rnd)** (rejection sampling loop, printed page 25)

1: (rho, K, tr, s1, s2, t0) <- skDecode(sk)
2-4: shat1 <- NTT(s1) ; shat2 <- NTT(s2) ; that0 <- NTT(t0)
5: Ahat <- ExpandA(rho)
**6: mu <- H(BytesToBits(tr) || M', 64)**      (64-byte message representative)
**7: rho'' <- H(K || rnd || mu, 64)**
8: kappa <- 0
9: (z, h) <- bottom
10: while (z, h) = bottom do
11:   y in R_q^l <- ExpandMask(rho'', kappa)
12:   w <- NTT^{-1}(Ahat o NTT(y))
13:   w1 <- HighBits(w)
**15: c-tilde <- H(mu || w1Encode(w1), lambda/4)**   (commitment hash)
16:   c in R_q <- SampleInBall(c-tilde)
17:   chat <- NTT(c)
18:   <<cs1>> <- NTT^{-1}(chat o shat1)
19:   <<cs2>> <- NTT^{-1}(chat o shat2)
20:   z <- y + <<cs1>>
21:   r0 <- LowBits(w - <<cs2>>)
23:   if ||z||_inf >= gamma1 - beta or ||r0||_inf >= gamma2 - beta then (z,h) <- bottom
24-30: else <<ct0>> <- NTT^{-1}(chat o that0) ; h <- MakeHint(-<<ct0>>, w - <<cs2>> + <<ct0>>)
       ; if ||<<ct0>>||_inf >= gamma2 or the number of 1's in h > omega then (z,h) <- bottom
31:   kappa <- kappa + l
32: end while
33: sigma <- sigEncode(c-tilde, z mod+/- q, h)

**CORRECTION TO THE WORKING BRIEF - the brief's "message representative mu = H(mu || w1Encode(w1) || w2Encode(w2))" is wrong on three counts:**
1. **mu is a hash, not a concatenation.** FIPS 204 Alg. 7 line 6 and Alg. 8 line 7 both give mu := H(BytesToBits(tr) || M', 64) - a 64-byte (512-bit) hash of the public-key hash tr concatenated with the message representative. The brief's formula is circular (mu on both sides).
2. **The order is mu FIRST, then w1.** Alg. 7 line 15: c-tilde := H(mu || w1Encode(w1), lambda/4). The FIPS 204 erratum of 2025-12-02 explicitly corrects Sec. 3.3, where c-tilde had been defined as w1 || mu: "the correct version of c-tilde will be used, i.e. mu || w1".
3. **w2Encode(w2) does not appear in the commitment hash at all.** The commitment hash covers only w1.
4. Length unit: lambda/4 is in **bytes** (the hash is 2*lambda bits = lambda/4 bytes) - FIPS 204 footnote 11: "a length of lambda/4 bytes or equivalently 2 lambda bits is required for lambda bits of classical security."

**B.5 Verification - Algorithm 8 ML-DSA.Verify_internal(pk, M', sigma)**
5: Ahat <- ExpandA(rho) ; 7: mu <- H(BytesToBits(tr) || M', 64) ; 8: c <- SampleInBall(c-tilde') ; 10: w1' <- UseHint(h, wApprox) ; 12: c-tilde' := H(mu || w1Encode(w1'), lambda/4) must equal the received c-tilde.

**B.6 Fiat-Shamir with aborts** - FIPS 204 Sec. 6.2: "The rejection sampling loop follows the **Fiat-Shamir With Aborts** paradigm [10] and (aside from the rejection step) is similar in structure to Schnorr signatures [30] (e.g., EdDSA [31])." The loop "consists of a rejection sampling loop in which each iteration of the loop either produces a valid signature or an invalid signature whose release would leak information about the private key."

**B.7 Bit packing and hints**
ByteEncode_d / ByteDecode_d (d in 1..12); pkEncode, skEncode, sigEncode; w1Encode (Alg. 28), w2Encode, hint encoding. Power2Round (Alg. 35) splits t into t1 (high bits) and t0 (d low bits); MakeHint (Alg. 39); UseHint (Alg. 40).
**ERRATUM (2026-02-27, Sec. 7.4):** the printed Algorithm 40 states UseHint outputs 0 <= r1 <= (q-1)/2*gamma2; the corrected bound is **0 <= r1 <= (q-1)/2*gamma2 - 1**.

**B.8 RBG requirement and the category-2 caveat - Sec. 3.6.1 (verbatim)**
"the RBG used shall have a security strength of at least 192 bits for ML-DSA-65 and 256 bits for ML-DSA-87. For ML-DSA-44, the RBG should have a security strength of at least 192 bits and shall have a security strength of at least 128 bits. If an approved RBG with at least 128 bits of security but less than 192 bits of security is used, then the claimed security strength of ML-DSA-44 is **reduced from category 2 to category 1**."
Also Sec. 3.6.2: length checks on sigma and pk are mandatory ("it shall return false whenever the lengths of either of these inputs differ from their lengths specified in this standard").

### C. SLH-DSA - NIST FIPS 205 (https://doi.org/10.6028/NIST.FIPS.205, HTTP 200)

**C.1 Table 2 - the 12 parameter sets (verified by word-position extraction, printed page 43)**

| Sets | n | h | d | h-prime | a | k | lg_w | m | security category | pk bytes | sig bytes |
|---|---|---|---|---|---|---|---|---|---|---|---|
| SLH-DSA-SHA2-128s / SLH-DSA-SHAKE-128s | 16 | 63 | 7 | 9 | 12 | 14 | 4 | 30 | 1 | 32 | 7856 |
| SLH-DSA-SHA2-128f / SLH-DSA-SHAKE-128f | 16 | 66 | 22 | 3 | 6 | 33 | 4 | 34 | 1 | 32 | 17088 |
| SLH-DSA-SHA2-192s / SLH-DSA-SHAKE-192s | 24 | 63 | 7 | 9 | 14 | 17 | 4 | 39 | 3 | 48 | 16224 |
| SLH-DSA-SHA2-192f / SLH-DSA-SHAKE-192f | 24 | 66 | 22 | 3 | 8 | 33 | 4 | 42 | 3 | 48 | 35664 |
| SLH-DSA-SHA2-256s / SLH-DSA-SHAKE-256s | 32 | 64 | 8 | 8 | 14 | 22 | 4 | 47 | 5 | 64 | 29792 |
| SLH-DSA-SHA2-256f / SLH-DSA-SHAKE-256f | 32 | 68 | 17 | 4 | 9 | 35 | 4 | 49 | 5 | 64 | 49856 |

- Category narrative: "the parameter sets with n = 16 are claimed to be in security category 1, the parameter sets with n = 24 are claimed to be in security category 3, and the parameter sets with n = 32 are claimed to be in security category 5."
- **Note for the manuscript:** FIPS 205 assigns security category **1** to the 128f sets (SPHINCS+ secondary literature and the original submission sometimes quote level 2 for 128f). Follow FIPS 205 Table 2.
- **Message-bound caveat (verbatim):** "finding such a collision would be expected to require fewer computational resources than specified for the parameter sets' claimed security categories **in all cases except SLH-DSA-SHA2-128f and SLH-DSA-SHAKE-128f**." The 128f sets therefore do not deliver the message-bound-signature property at their claimed category (the manuscript may need the BUFF transformation).

**C.2 Hash function families (Sec. 11.1, 11.2.1, 11.2.2)**
- SHAKE sets (SHAKE-128s/128f/192s/192f/256s/256f): every function uses **SHAKE256** -
  H_msg(R, PK.seed, PK.root, M) = SHAKE256(R || PK.seed || PK.root || M, 8m) ;
  PRF(PK.seed, SK.seed, ADRS) = SHAKE256(PK.seed || ADRS || SK.seed, 8n) ;
  PRF_msg(SK.prf, opt_rand, M) = SHAKE256(SK.prf || opt_rand || M, 8n) ;
  F(PK.seed, ADRS, M1) = SHAKE256(PK.seed || ADRS || M1, 8n) ;
  H(PK.seed, ADRS, M2) = SHAKE256(PK.seed || ADRS || M2, 8n) ;
  T_l(PK.seed, ADRS, M_l) = SHAKE256(PK.seed || ADRS || M_l, 8n).
- SHA2 sets with n = 16 (128s, 128f): **MGF1-SHA-256** and **SHA-256** (truncated to n bits) with a 22-byte compressed address ADRS_c ;
  H_msg = MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M), m) ;
  PRF = Trunc_n(SHA-256(PK.seed || toByte(0, 64-n) || ADRS_c || SK.seed)) ;
  PRF_msg = Trunc_n(HMAC-SHA-256(SK.prf, opt_rand || M)) ; F, H, T_l analogous with SHA-256.
- SHA2 sets with n = 24 and n = 32 (192s, 192f, 256s, 256f): **MGF1-SHA-512**, **HMAC-SHA-512** and **SHA-512** (truncated), same compressed-address structure.
- Compressed address: ADRS_c = ADRS[3] || ADRS[8:16] || ADRS[19] || ADRS[20:32] (22 bytes).
- SLH-DSA signing wraps the message as M' = toByte(0,1) || toByte(|ctx|,1) || ctx || M; the pre-hash (HashSLH-DSA) variant prepends a one-byte domain separator plus a DER-encoded OID.

### D. Transition timeline - NIST IR 8547 FINAL, October 2026 (https://doi.org/10.6028/NIST.IR.8547, HTTP 200)

Exact sentences from Sec. 4:
- "**NIST will deprecate quantum-vulnerable public-key cryptography after 2030 and disallow its use under NIST standards and guidelines after 2035.**"
- "The 2030-2035 deprecation window accommodates lower-risk systems and applications with legacy constraints while full migration concludes. Crucially, this window does not alter the earlier deadlines that apply to high value assets, high impact systems, and other high-sensitivity federal systems under EO 14412 and OMB M-26-15."
- "National Security Memorandum 10 [NSM10] established 2035 as the target for completing the federal migration to post-quantum cryptography. That overall goal remains in place."
- "Executive Order 14412 [EO14412] established the policy framework to accelerate the protection of federal systems against quantum threats. This policy is operationalized by OMB Memorandum M-26-15 [OMB2615] ... which directs agencies to execute a risk-prioritized migration with the objective of mitigating as much quantum risk as feasible by **December 31, 2030**. ... These systems must adopt post-quantum cryptography for **key establishment by December 31, 2030**, and for **digital signatures by December 31, 2031**."
- "agencies are also required by Executive Order 14306 [EO14306] and OMB Memorandum M-26-15 to support **TLS version 1.3 no later than January 2, 2030**."
- "NIST will work to ensure that these varying timelines are acknowledged and supported while maintaining the overall goal of completing the migration to post-quantum cryptography by 2035."
- Sec. 4.1.1 on the old projection: "NIST's long-term cryptographic algorithm transition plans are outlined in SP 800-57pt1 (Part 1). These guidelines had projected that NIST would disallow public-key schemes that provide 112 bits of security on January 1, 2031. However, based on the need to migrate to quantum-resistant algorithms during this time frame, NIST will instead deprecate all quantum-vulnerable digital signature algorithms after 2030 and disallow their use under NIST standards and guidelines after 2035."
- Sec. 4.1.2: "NIST will deprecate all quantum-vulnerable cryptography after 2030 and disallow its use under NIST standards and guidelines after 2035." plus "NIST does not anticipate standardizing any further key-establishment schemes that are not quantum-resistant."

Tables:
- **Table 1 - post-quantum security categories:** 1 = key search on a block cipher with a 128-bit key (AES-128); 2 = collision search on a 256-bit hash function (SHA-256); 3 = key search on a 192-bit key (AES-192); 4 = collision search on a 384-bit hash function (SHA3-384); 5 = key search on a 256-bit key (AES-256).
- **Table 2 - quantum-vulnerable digital signature algorithms:** ECDSA (>= 112-bit classical strength), EdDSA (>= 128-bit), RSA (>= 112-bit) - all "Deprecated after 2030 / Disallowed after 2035".
- **Table 3 - post-quantum digital signature algorithms:** ML-DSA-44 = 128 bits, "**2 (see note 2)**"; ML-DSA-65 = 192 bits, 3; ML-DSA-87 = 256 bits, 5. Footnote 2: "The security category for ML-DSA-44 is reduced to category 1 if an approved RBG with less than 192 bits of security is used."
- **Table 4 - quantum-vulnerable key-establishment schemes:** Finite field DH and MQV, elliptic curve DH and MQV, RSA - all "Deprecated after 2030 / Disallowed after 2035".
- **Table 5 - post-quantum key-establishment schemes:** ML-KEM-512 = 128 bits / category 1; ML-KEM-768 = 192 bits / category 3; ML-KEM-1024 = 256 bits / category 5.
- Sec. 4.1.3 symmetric: "all NIST-approved symmetric primitives that provide at least 128 bits of classical security are believed to meet the requirements of at least Category 1 ... NIST has a few symmetric cryptography standards at the 112-bit security level, which will be disallowed in 2030."
- Terminology used by IR 8547 and inherited from SP 800-131A: **acceptable / deprecated / disallowed / legacy use** (definitions quoted in Sec. 4.1).

### E. HQC backup KEM - NIST news release, March 11, 2025 (HTTP 200)

Verbatim from https://www.nist.gov/news-events/news/2025/03/nist-selects-hqc-fifth-algorithm-post-quantum-encryption:
- "NIST has chosen a new algorithm for post-quantum encryption called HQC, which will serve as a backup for ML-KEM, the main algorithm for general encryption."
- "HQC is based on different math than ML-KEM, which could be important if a weakness were discovered in ML-KEM."
- "NIST plans to issue a draft standard incorporating the HQC algorithm in about a year, with a finalized standard expected in 2027."
- "HQC is not intended to take the place of ML-KEM, which will remain the recommended choice for general encryption, said Dustin Moody, a mathematician who heads NIST's Post-Quantum Cryptography project."
- "Organizations should continue to migrate their encryption systems to the standards we finalized in 2024."
- "We are announcing the selection of HQC because we want to have a backup standard that is based on a different math approach than ML-KEM. As we advance our understanding of future quantum computers and adapt to emerging cryptanalysis techniques, it's essential to have a fallback in case ML-KEM proves to be vulnerable."
- From the CSRC PQC project page: "HQC was selected for standardization on March 11, 2025. NIST IR 8545, Status Report on the Fourth Round of the NIST Post-Quantum Cryptography Standardization Process is now available."
- **Caveat for the manuscript:** the March 2025 news release does **not** itself tie the HQC decision to the 2035 deadline. The 2035 link is the author's own inference and is supported indirectly by IR 8547 Sec. 4.1.2 ("NIST does not anticipate standardizing any further key-establishment schemes that are not quantum-resistant" and the 2035 disallowance of quantum-vulnerable KEMs). Attribute the "different math / fallback" rationale to the NIST release and the deadline reasoning to IR 8547, and do not present a single quotation as if NIST made the 2035 argument in the HQC announcement.

### F. GCM - NIST SP 800-38D (2007-11-28, https://doi.org/10.6028/NIST.SP.800-38D, HTTP 200)

- **GHASH (Algorithm 2), Sec. 6.4:** Y_0 = 0_128 ; for i = 1..m, Y_i = (Y_{i-1} XOR X_i) . H ; return Y_m. In the source, "." denotes multiplication in GF(2^128) with the reduction polynomial of degree 128 corresponding to R || 1, where R = 11100001 || 0^120. Equivalently, GHASH_H(X_1 || ... || X_m) = X_1 . H^m XOR X_2 . H^(m-1) XOR ... XOR X_m . H (the source renders the powers with a superscript that the text layer flattens).
- **Hash subkey:** H = CIPH_K(0_128).
- **GCTR (Algorithm 3), Sec. 6.5:** n = ceil(len(X)/128) ; X_1..X_n are the blocks (X_n possibly partial) ; CB_1 = ICB ; CB_i = inc32(CB_{i-1}) for i = 2..n ; Y_i = X_i XOR CIPH_K(CB_i) for i = 1..n-1 ; Y_n* = X_n* XOR MSB_{len(X_n*)}(CIPH_K(CB_n)) ; Y = Y_1 || ... || Y_n*.
- **GCM encryption (Algorithm 1):**
  1. H = CIPH_K(0_128)
  2. J_0 = IV || 0^31 || 1 if len(IV) = 96; otherwise s = 128*ceil(len(IV)/128) - len(IV) and J_0 = GHASH_H(IV || 0^(s+64) || [len(IV)]_64)
  3. C = GCTR_K(inc32(J_0), P)
  4. u = 128*ceil(len(C)/128) - len(C) ; v = 128*ceil(len(A)/128) - len(A)
  5. S = GHASH_H(A || 0^v || C || 0^u || [len(A)]_64 || [len(C)]_64)
  6. T = MSB_t(GCTR_K(J_0, S))
  7. return (C, T)
- **GCM decryption (Algorithm 2):** same J_0 construction; P = GCTR_K(inc32(J_0), C) XOR tag, with the tag computed and compared; the source's decryption steps are 1-6 plus the tag check.
- **Tag-length constraints:** SP 800-38D Tables 1 (32-bit tags) and 2 (64-bit tags) bound the IV length, the AAD length and the plaintext length for each permitted tag length - cite these in any attestation chapter that fixes a tag size.

### G. AES and SHA-2 building blocks

- **FIPS 197-upd1** (https://doi.org/10.6028/NIST.FIPS.197-upd1, HTTP 200): the printed parameter table gives "AES-256 | 8 | 256 | 4 | 128 | 14" i.e. **Nk = 8, key length 256 bits, Nb = 4, block length 128 bits, Nr = 14 rounds**. The plain FIPS 197 (2001) document is WITHDRAWN (withdrawal date May 9, 2023) and the update "makes no technical changes to the algorithm specified in the original (2001) release of this standard".
- **FIPS 180-4** (https://doi.org/10.6028/NIST.FIPS.180-4, HTTP 200), Figure 1: **SHA-384** - message size < 2^128 bits, block size 1024 bits, word size 64 bits, message digest size 384 bits. (SHA-256: < 2^64 bits, 512, 32, 256. SHA-512: < 2^128, 1024, 64, 512.)

### H. SP 800-131A Rev. 2 - algorithm to security-strength mapping (HTTP 200, DOI 10.6028/NIST.SP.800-131Ar2)

- **Table 2 (digital signature generation and verification):** ">= 112 bits of security strength: DSA: (L, N) = (2048, 224), (2048, 256) or (3072, 256) - Acceptable; ECDSA or EdDSA: len(n) >= 224; RSA: len(n) >= 2048." Footnotes: DSA (2048,224)/(2048,256) give 112-bit security strength, (3072,256) gives 128-bit; "the security strength provided by an elliptic-curve-based signature algorithm is no greater than 1/2 of the length of the domain parameter n"; RSA strength is estimated per IG 7.5.
- **Table 4 (SP 800-56A DH and MQV):** finite field (len(p), len(q)) = (2048, 224) or (2048, 256) acceptable (112-bit strength only); (1024, 160) disallowed; elliptic curve len(n) < 224 disallowed, len(n) >= 224 acceptable; non-compliant finite-field schemes disallowed.
- **Table 8 (hash functions):** SHA-1 - digital signature generation "Disallowed, except where specifically allowed by NIST protocol-specific guidance", digital signature verification "Legacy use", non-digital-signature applications "Acceptable"; SHA-2 family and SHA-3 family "Acceptable for all hash function applications".
- **Important scope limit:** SP 800-131A Rev. 2 (March 2019) predates the PQC standards and contains **no** post-quantum security-category mapping. The algorithm-to-category table the book needs is IR 8547 Table 1/3/5, and the classical bit-strength definition lives in **SP 800-57 Part 1**, which FIPS 203/204/205 each cite as the origin of the category definitions. SP 800-57 itself was not retrieved in this pass.

### I. ERRATA CHECKLIST - statements the manuscript must not contradict

**FIPS 203 - "Potential Updates (Errata)" spreadsheet (2 entries):**
1. **2025-03-31, Appendix A** - "Algorithms 9 and 10 use the zeta values for i = 1, ..., 127, however Appendix A also includes the value 1 (corresponding to i = 0)." NIST's proposed correction adds the sentence: "The value 1, corresponding to i = 0, has been included so that i-th entry of the array would then equal zeta^BitRev_7(i)."
2. **2025-10-17, Section 5.3** - "In Algorithm 15, line 7, the comment reads 'decode plaintext m from polynomial v.' However, v is not used in the algorithm." Correction: the comment reads "decode plaintext m from polynomial w."

**FIPS 204 - "Potential Updates (Errata)" spreadsheet (12 entries, 2024-09-20 to 2026-07-31; sheet header: "Last updated 7/31/2026"):**
1. **2024-09-20, Sec. 2.5 and Sec. 7.5** - the NTT explanation evaluates w twice; should read "where zeta_j = zeta^(2*BitRev_8(i)+1) mod q", with the polynomial evaluated once.
2. **2024-10-17, Sec. 6.2 and Sec. 6.3** - the message variable must be M', not M.
3. **2025-12-02, Sec. 3.3** - c-tilde is defined as w1 || mu; the correct definition is **mu || w1** (as in Algorithm 7).
4. **2025-12-02, Sec. 2** - AES is defined but never used in FIPS 204; remove it from the acronym list.
5. **2025-12-02, Sec. 5** - Algorithms 1, 2 and 4 use "NULL" for randomness failure; change to the failure symbol.
6. **2025-12-02, Sec. 6** - "PowerTwoRound" must be "Power2Round"; "polynomial" must be "polynomial vectors".
7. **2025-12-02, Sec. 7** - w1Encode is used in ML-DSA.Sign_internal and ML-DSA.Verify_internal, not in ML-DSA.Sign.
8. **2025-12-02, Appendix A** - the Montgomery reduction description differs from the reference implementation (upper bound should be exclusive, t must use the signed representative mod 2^32 and be sign-extended, and the output is less than q in absolute value, not 2q).
9. **2026-02-23, Sec. 5.3** - Algorithm 3 step 2 should return "false" rather than the failure symbol.
10. **2026-02-27, Sec. 7.4** - Algorithm 40 (UseHint) bound corrected to **0 <= r1 <= (q-1)/2*gamma2 - 1**.
11. **2026-07-31, Sec. 4 and Appendix C** - Repetitions corrected to **4.36, 5.14, 3.91** (not 4.25, 5.1, 3.85) and the minimum allowable pf loop iterations to **821** (not 814).
12. **2025-12-02, Sec. 3** - the vector b must be bolded (cosmetic).

### J. EXPLICITLY UNVERIFIED / NOT ESTABLISHED

1. **FIPS 206 / FN-DSA: no published document exists.** No CSRC publication page (404 on /final, /ipd, /draft), no DOI, no PDF on nvlpubs, zero hits on the All-Public-Drafts page. Any statement such as "FIPS 206 (2025)" or "FIPS 206, published August 2025" is UNVERIFIED and contradicted by the primary record. The citable status is: Falcon/FN-DSA selected 2022-07-05, additional-signature Round 3 candidates announced 2026-05-14, NIST IR 8610 (200) is the current status report, and the CSRC Selected Algorithms page shows "FIPS coming soon".
2. **The exact glyph of the FIPS 204 Table 1 "Challenge entropy" formula** (binomial coefficient in a math font): values 192 / 225 / 257 are VERIFIED and arithmetically pinned to floor(log2(C(256, tau)) + tau); the glyph rendering is UNVERIFIED (not recoverable from the text layer, OCR renders it as "log2( ("..") ) + tau").
3. **FIPS 206 draft identifier, date, parameter sets and equations**: UNVERIFIED - none exist to verify.
4. **A standalone normative sentence in FIPS 203 stating "the shared secret is 32 bytes"**: no such sentence exists; the 32-byte size is fixed by Table 3 and Sec. 3.2 ("each output a 256-bit value").
5. **NIST IR 8305**: https://csrc.nist.gov/pubs/ir/8305/final returns 404 and its identity was not confirmed. The correct round-2 status report for the main process is **NIST IR 8309** (200) and the round-3 status report is **NIST IR 8413** (200); the round-1 status report is **NIST IR 8240** (200). IR 8305's identity: UNVERIFIED.
6. **SP 800-57 Part 1** (the origin of the security-category definitions, cited by FIPS 203/204/205 and by IR 8547) was not retrieved in this pass: UNVERIFIED here.
7. **NIST IR 8105** resolves (200) but its title and scope were not confirmed: UNVERIFIED.
8. **The exact RSA security-strength formula** referenced by SP 800-131A Rev. 2 lives in NIST IG 7.5, which was not retrieved: UNVERIFIED.
9. **FIPS 205 Table 1** (member functions for addresses) and Table 3 (compressed addresses) were verified only as needed for the hash instantiations; the full WOTS+/XMSS/FORS algorithm bodies of FIPS 205 were not transcribed in this pass.

---
*Ledger compiled by source verification pass against nist.gov / csrc.nist.gov / doi.org primary records on 2026-12-11 (UTC). No identifier in Section 1 is stated without an observed HTTP status.*
