# VERIFIED SOURCE LEDGER — US Quantum-Migration Policy & Quantum-Threat / AI-Attestation Literature

Prepared for: *Post-Quantum Attestation Protocol* (Tico Internet LLC; Gerald Enrique Nelson Mc Kenzie)
Verification date: 2026-12-11 (UTC)

Method: every identifier below was resolved against a primary record. `web_fetch` was non-functional in this sandbox
(PTC_TOOL_FAILED / "file load failed", 3 attempts), so retrieval was done with (a) direct `curl` (HTTP status recorded) and
(b) `web_search`, whose result objects return the **full extracted page/PDF text** — the latter was used where the
host blocks scripted clients. Where a PDF could only be read through the search index, that is stated in the status cell.
Typographic quotes in Federal Register PDFs are transcribed with straight quotes.

**Status legend:** `200/202` = fetched by me. `403` = host blocks scripted clients; document text confirmed through
the search-index rendering of the same URL. `UNVERIFIED` = identifier could not be confirmed against any primary record (never guessed).

---

## PART A — US GOVERNMENT QUANTUM-MIGRATION POLICY

| # | Source | Identifier / locator | Verified URL + HTTP status | What it supports in the book |
|---|---|---|---|---|
| A1 | Executive Order 14412, *Securing the Nation Against Advanced Cryptographic Attacks* — signed **22 June 2026**; published **25 June 2026**; **91 FR 38483–38486** (Vol. 91, No. 121); FR Doc. **2026-12909**; filed 24 June 2026 11:15 am | EO 14412; govinfo DCPD-202600417 | `https://www.whitehouse.gov/wp-content/uploads/2026/06/eo-14412.pdf` — **200** (PDF, 4 pp., text extracted locally) · `https://www.govinfo.gov/content/pkg/DCPD-202600417/html/DCPD-202600417.htm` — **200** · `https://www.federalregister.gov/documents/2026/06/25/2026-12909/securing-the-nation-against-advanced-cryptographic-attacks` — listing confirms "91 FR 38483" and "EO 14412 of June 22, 2026" (direct curl redirects to `unblock.federalregister.gov`, 200 bot-wall) | Chapter on *why a bound attestation protocol needs a PQC deadline*; primary law for the book's deadline table. **The EO number, signing date and FR citation in the brief are all correct.** |
| A2 | EO 14412 Sec. 4(b) deadlines — **key establishment by 31 Dec 2030**, **digital signatures by 31 Dec 2031** (verbatim in VERBATIM QUOTES) | EO 14412 §4(b)(ii)–(iii) | same PDF as A1 — **200** | The two-deadline structure (KEM vs. signature). The signature deadline is **one year later** (2031, not 2030) — the book must not collapse them into one date. |
| A3 | EO 14412 report/guidance deadlines: PQC migration lead **30 days**; OMB guidance **90 days**; NIST pilot **180 days** (complete by 31 Dec 2027); NSA status report to the President **180 days + annually**; CISA+NIST **cryptographic-bill-of-materials** guidance **270 days**; FAR rule (contractor PQC compliance by **31 Dec 2030**) **180 days**; FAR VDP rule **270 days** | EO 14412 §§4–6 | same PDF as A1 — **200** | The **CBOM mandate (§5(d))** is the policy hook for the provenance/CBOM chapter; §6(d)'s "reports of cryptographic vulnerabilities, including testing for lack of encryption and the use of non-FIPS approved algorithms" is the hook for attestation-of-configuration. |
| A4 | EO 14412 §2 named NIST standards: **FIPS 203** (key establishment), **FIPS 186-5** (digital signature), **FIPS 140-3** (CMVP), **FIPS 199** (impact values); **OMB M-19-03** (HVA definition) | EO 14412 §2(d), (g)–(k) | same PDF as A1 — **200** | **Nuance for the book:** the EO does **not** name ML-KEM/ML-DSA. It names *FIPS 203* for key establishment and *FIPS 186-5* for signatures; the algorithm mandate flows through the FIPS, not the EO. |
| A5 | OMB Memorandum **M-26-15**, *Execution of the Migration to Post-Quantum Cryptography*, **24 June 2026**, from Director Russell T. Vought, to the Heads of Executive Departments and Agencies (11 pp.: 5 pp. body + Appendix A + Appendix B) | OMB M-26-15 | `https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf` — **200** (text extracted locally) · `https://csrc.nist.gov/Topics/Laws-and-Regulations/executive-documents/OMB-M-26-15` — index page confirming title/date | **Brief check: the number M-26-15 is CORRECT — no discrepancy.** The title is *"Execution of the Migration to Post-Quantum Cryptography"*; the brief's "migrating federal agencies to PQC" is a paraphrase, not the title. |
| A6 | OMB M-26-15 deadlines: risk-mitigation objective **31 Dec 2030** (Action One); PQC Migration Plan to OMB+ONCD **no later than 120 days** from the memo (= 22 Oct 2026) (Action Two / §D); GSA FICAM working group **within 60 days**; **TLS 1.3 support not later than 2 Jan 2030** (App. A §4); phases **1 (2026–2027)**, **2 (2027–2028)**, **3 (2028–2030, key establishment)**, **4 (2031, signatures)**, **5 (2035, full migration)** | OMB M-26-15 §§3, 3.D, App. A §4 | same PDF as A5 — **200** | The book's 5-phase plan and the **crypto-agility** requirement (App. A §5: configuration-driven cryptography, no hardcoded algorithm names, agile KMS/HSM) — the policy basis for *agile attestation binding*. |
| A7 | OMB M-26-15 Appendix A algorithm guidance (**FIPS 203 ML-KEM**, **FIPS 204 ML-DSA**, **FIPS 205 SLH-DSA**); App. A §2 quantum-vulnerable list (ECDH, MQV, ECDSA, DH, RSA); App. A §3 hybrid architecture; App. A §6 **CBOM built from SBOM via SCA**; Appendix B plan requirements | OMB M-26-15 App. A–B | same PDF as A5 — **200** | Two citable hooks: **hybrid** classical+PQC envelopes (App. A §3) and **CBOM from SBOM** (App. A §6) — the exact bridge between software provenance and attestation. **Tension to flag:** App. A §4's hybrid TLS 1.3 example uses **ML-KEM-768**, while CNSA 2.0 mandates **ML-KEM-1024** for NSS. |
| A8 | NSA Cybersecurity Advisory, *Announcing the Commercial National Security Algorithm Suite 2.0*, **PP-22-1338, SEP 2022 Ver. 1.0**, released **7 Sept 2022** | CSA PP-22-1338 | `https://media.defense.gov/2025/May/30/2003728741/-1/1/0/CSA_CNSA_2.0_ALGORITHMS.PDF` — **403** to scripted clients; PDF text confirmed via the search index of the same URL (title, advisory number, tables) · announcement confirmed at `https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/3148990/…` — "Press Release \| Sept. 7, 2022" · `https://www.hsdl.org/document/871234` — "Published 2022-09" | The origin document for the NSS algorithm mandate; the CNSA 1.0 → 2.0 update; NSA's statement that NSS transition to QR is expected complete **by 2035**. |
| A9 | NSA Cybersecurity Information Sheet, *The Commercial National Security Algorithm Suite 2.0 and Quantum Computing FAQ* — **Ver. 1.0**: U/OO/194427-22 \| PP-24-4014 \| **December 2024**; **Ver. 2.2**: U/OO/6072712-26 \| PP-26-3194 \| **October 2026** | NSA CSI CNSA 2.0 FAQ | `https://www.nsa.gov/Portals/75/documents/CNSA Suite documents 09-2026/CSI_CNSA_2.0_FAQ_.pdf` — **403** to scripted clients; PDF text confirmed via search index · `https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CNSA-2.0-FACT-SHEET.PDF` — **403**; serves the **Ver. 2.2 (Oct 2026)** text | **Mandated algorithms:** ML-KEM-1024 (FIPS 203) key establishment; ML-DSA-87 (FIPS 204) digital signatures in any use case, including signing firmware and software; AES-256 (FIPS 197); SHA-384 or SHA-512 (FIPS 180-4); LMS or XMSS (NIST SP 800-208) for software/firmware signing only. **The brief's open question is answered: the CNSA 2.0 KEM parameter set is ML-KEM-1024, not 768.** |
| A10 | CNSA 2.0 timeline (FAQ "Timeframe" / CNSSP 15): **1 Jan 2027** CNSA 2.0 required in all new NSS acquisitions; **31 Dec 2030** equipment/services that cannot support CNSA 2.0 phased out unless excepted; **31 Dec 2031** CNSA 2.0 algorithms mandated for use unless otherwise noted; NSM-10 goal **2035** | NSA CSI CNSA 2.0 FAQ | as A9 — **403** scripted / text confirmed via search index | The **NSS-side** timeline to set beside the EO's 2030/2031 dates; NSA "intends that all NSS will be quantum-resistant well ahead of the 2035 goal outlined in NSM-10". |
| A11 | National Security Memorandum **NSM-10**, *Promoting United States Leadership in Quantum Computing While Mitigating Risks to Vulnerable Cryptographic Systems*, **4 May 2022** — "mitigating as much of the quantum risk as is feasible **by 2035**"; NSA guidance on NSS migration "within 1 year of the date of this memorandum, and annually thereafter" | NSM-10 | `https://www.govinfo.gov/content/pkg/DCPD-202200355/html/DCPD-202200355.htm` — **200** | The 2035 anchor that EO 14412 and M-26-15 both accelerate; source of the "CRQC" terminology used throughout. |
| A12 | **NIST IR 8547**, *Transition to Post-Quantum Cryptography Standards* — initial public draft **12 Nov 2024**, **final October 2026** (ipd withdrawn 27 Oct 2026) | NIST IR 8547 | `https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf` — **200** (34 pp., text extracted locally) · `https://csrc.nist.gov/pubs/ir/8547/final` — **200** | **Policy-vs-NIST cross-check (item 4).** NIST deprecates 112-bit-strength quantum-vulnerable algorithms **after 2030** and disallows **after 2035**; ≥128-bit-strength algorithms **deprecated after 2030, disallowed after 2035**; 112-bit symmetric primitives disallowed in 2030. IR 8547 itself states EO 14412/M-26-15 "require the Government's most sensitive systems to adopt PQC for key establishment by December 31, 2030, and for digital signatures by December 31, 2031", and that for prioritized systems "the continued use of these deprecated algorithms is constrained by the earlier migration deadlines established under EO 14412". **Tension to state: NIST's general disallowance horizon (2035) is LATER than EO 14412's system-specific deadlines (2030/2031) and OMB Phase 5 (2035) — policy front-loads prioritized systems; NIST's standards lag.** (Another agent covers IR 8547 itself.) |
| A13 | **CISA / NSA / NIST**, *Quantum-Readiness: Migration to Post-Quantum Cryptography* (joint Cybersecurity Information Sheet) — **Publish date 21 Aug 2023**; PDF footline "**As of August 17, 2023**"; 4 pp. | Joint CSI | `https://www.cisa.gov/resources-tools/resources/quantum-readiness-migration-post-quantum-cryptography` — page confirms "Publish Date August 21, 2023" · `https://www.cisa.gov/sites/default/files/2023-08/Quantum-Readiness%20-%20Migration%20to%20Post-Quantum%20Cryptography_508c.pdf` — **403** to scripted clients; full text confirmed via the search index of that PDF | **Finding — the brief's "three migration roadmap phases (A/B/C)" is NOT in this factsheet.** Its verified sections: BACKGROUND; WHY PREPARE NOW?; ESTABLISH A QUANTUM-READINESS ROADMAP; DISCUSS POST-QUANTUM ROADMAPS WITH TECHNOLOGY VENDORS; SUPPLY CHAIN QUANTUM-READINESS; TECHNOLOGY VENDOR RESPONSIBILITIES. The word "Phase" does not occur in it. Phased structure exists only in **OMB M-26-15 Phases 1–5** (A6), the **UK NCSC 2028/2031/2035 milestones** (A15), and **NIST IR 8547's 2030/2035 window** (A12). Cite M-26-15 for phases, not this factsheet. |
| A14 | NIST SP 1800-38B (preliminary draft, Dec 2023), *Migration to Post-Quantum Cryptography: Quantum Readiness — Cryptographic Discovery, Volume B: Approach, Architecture, and Security Characteristics of Public Key Application Discovery Tools* (Newhouse & Souppaya), 68 pp. | NIST SP 1800-38B | `https://www.nccoe.nist.gov/sites/default/files/2023-12/pqc-migration-nist-sp-1800-38b-preliminary-draft.pdf` — **200** | The **cryptographic discovery** machinery that EO 14412 §5(d) and OMB M-26-15 App. A §6 point at — the "how you actually find the crypto" reference beside the CBOM mandate. |
| A15 | **UK NCSC**, *Timelines for migration to post-quantum cryptography* — **published 20 Mar 2025**, last modified **3 Aug 2026**; milestones **by 2028** (discovery + initial plan), **by 2031** (highest-priority migration), **by 2035** (complete migration) | NCSC guidance | `https://www.ncsc.gov.uk/guidance/pqc-migration-timelines` — **200** (HTML retrieved and parsed; JSON-LD datePublished/dateModified confirmed) | The **non-US comparator** for a "three jurisdictions, one deadline" framing: NCSC's 2035 endpoint matches NSM-10 and M-26-15 Phase 5, but its 2031 high-priority milestone aligns with the EO's *signature* deadline, not the KEM deadline. |
| A16 | **UK NCSC**, *Next steps in preparing for post-quantum cryptography* (white paper, **Nov 2023**, small updates Aug 2024 to reflect NIST's three algorithm standards) | NCSC white paper | `https://www.ncsc.gov.uk/paper/next-steps-in-preparing-for-post-quantum-cryptography` — **200** | Early-stage planning guidance; the predecessor document NCSC's "timelines" guidance references. |
| A17 | **ETSI ISG QKD**, *ETSI GS QKD 016 V1.1.1 (2023-04)* — *Quantum Key Distribution (QKD); Common Criteria Protection Profile — Pair of Prepare and Measure Quantum Key Distribution Modules*; superseded by **V2.1.1 (2024-01)**; ETSI press release **27 Apr 2023** ("world first protection profile for QKD") | ETSI GS QKD 016 | `https://www.etsi.org/deliver/etsi_gs/QKD/001_099/016/01.01.01_60/gs_QKD016v010101p.pdf` — **200** (22 pp., text extracted locally) · `https://www.etsi.org/newsroom/press-releases/2222-etsi-releases-world-first-protection-profile-for-quantum-key-distribution/` — date confirmed | The **QKD** side of the migration (ETSI's certification track) for the book's "PQC vs QKD" section; the only ETSI document carrying a certifiable assurance claim. |
| A18 | **ETSI TR 103 949 V1.1.1 (2023-05)**, *Quantum-Safe Cryptography (QSC) Migration; ITS and C-ITS migration study* (Reference DTR/CYBER-QSC-0018) | ETSI TR 103 949 | `https://www.etsi.org/deliver/etsi_tr/103900_103999/103949/01.01.01_60/tr_103949v010101p.pdf` — **200** | ETSI's own sector migration-study deliverable — the standards-body precedent for a scoped roadmap. |
| A19 | **European Commission**, *Commission Recommendation (EU) 2024/1101 of 11 April 2024 on a Coordinated Implementation Roadmap for the transition to Post-Quantum Cryptography* — OJ **L 2024/1101, 12.4.2024**; ELI `http://data.europa.eu/eli/reco/2024/1101/oj`; roadmap "available after a period of two years" | Commission Recommendation (EU) 2024/1101 | `https://eur-lex.europa.eu/eli/reco/2024/1101` — **200** | The **EU** comparator: a *Recommendation* (non-binding) whose coordinated roadmap is due two years after publication — the book's contrast between binding EO deadlines and soft-law EU/UK milestones. |
| A20 | NIST, *Report on Post-Quantum Cryptography*, **NISTIR 8105**, April 2016, 15 pp. (Chen, Jordan, Liu, Moody, Peralta, Perlner, Smith-Tone), DOI 10.6028/NIST.IR.8105 — TOC: 1 Introduction · 2 An Overview of Quantum-Resistant Cryptography · 3 Progress in Quantum Computing Hardware · 4 The Path Forward · Appendix A References | NISTIR 8105 | `https://nvlpubs.nist.gov/nistpubs/ir/2016/NIST.IR.8105.pdf` — **200** (text extracted locally) · `https://doi.org/10.6028/NIST.IR.8105` — **200** | The citable source for (a) "doubling the key size compensates for Grover's quadratic speedup", (b) post-quantum vs. quantum cryptography distinction, (c) the "no consensus on key lengths" caveat, (d) crypto-agility as the near-term action. |

---

## PART B — ACADEMIC / QUANTUM-THREAT LITERATURE

| # | Source | Identifier / locator | Verified URL + HTTP status | What it supports in the book |
|---|---|---|---|---|
| B1 | P. W. Shor, *Algorithms for quantum computation: discrete logarithms and factoring*, Proc. 35th Annual Symposium on Foundations of Computer Science (SFCS '94), **pp. 124–134**, published **20 Nov 1994**, IEEE Comput. Soc. Press, **DOI 10.1109/SFCS.1994.365700** | DOI 10.1109/SFCS.1994.365700 | `https://doi.org/10.1109/SFCS.1994.365700` — **202** (resolves) · `https://api.crossref.org/works/10.1109/SFCS.1994.365700` — **200**, title/authors/pages confirmed ("page":"124-134") · `https://dl.acm.org/doi/abs/10.1109/SFCS.1994.365700` — "Pages 124 - 134" | The reference under the book's "public-key breaks" claim. **Verified**: citation and page range. Abstract: "Las Vegas algorithms for finding discrete logarithms and factoring integers … polynomial in the input size". |
| B2 | Lov K. Grover, *A fast quantum mechanical algorithm for database search*, Proc. 28th Annual ACM Symposium on Theory of Computing (STOC '96), **pp. 212–219**, published **1 July 1996**, **DOI 10.1145/237814.237866**; preprint **arXiv:quant-ph/9605043** | DOI 10.1145/237814.237866 | `https://doi.org/10.1145/237814.237866` — **403** to scripted clients (ACM bot-wall); DOI, title, author and pages confirmed via the ACM DL record and dblp `conf/stoc/Grover96` · `https://arxiv.org/abs/quant-ph/9605043` — preprint record | The **symmetric** side of the threat (quadratic speedup ⇒ hash/key-length considerations) and the source of the "double the key size" rule applied to symmetric attestation digests. |
| B3 | **Mosca's inequality — primary source**: Michele Mosca, *Cybersecurity in an era with quantum computers: will we be ready?*, **IACR Cryptology ePrint Archive 2015/1075** | ePrint 2015/1075 | `https://eprint.iacr.org/2015/1075` — **200**; document title confirmed from the fetched page | The book's "cost of the transition" argument. The inequality as stated in the literature and used in the book: **X + Y > Z**, where X = years the data must stay confidential, Y = years to migrate to PQC, Z = years until a CRQC can break current encryption; **action is required when X + Y > Z**. |
| B4 | **Brief error — "Mosca & Hasan, *Quantum Computing as a Service*" is NOT a Mosca/Hasan paper.** That title belongs to *Quantum Computing as a Service — a Software Engineering Perspective*, **arXiv:2510.04982** (Oct 2025), by Aakash Ahmad, Muhammad Waseem, Bakheet Aljedaani, Mahdi Fahmideh, Peng Liang, Feras Awaysheh. **"After Quantum, Security Will Be"** is a 2017 Mosca blog/op-ed, not a peer-reviewed paper → **UNVERIFIED** as a citable primary source | — | `https://arxiv.org/abs/2510.04982` — **200** | **Do not cite either as given.** Cite ePrint 2015/1075 (B3) for the inequality; cite Barzen & Leymann (B5) for a formal statement with named variables. |
| B5 | Johanna Barzen & Frank Leymann, *Post-Quantum Security: Origin, Fundamentals, and Adoption*, **arXiv:2405.11885** — §6.2 "**Mosca's Inequality**" (T_Migrate + T_Confi > T_CRQC), citing [MP23]; also cites Scholten, William, Moody, Mosca, Hurley, Zeng, Troyer, Gambetta, *Assessing the Benefits and Risks of Quantum Computers*, **arXiv:2401.16317** | arXiv:2405.11885 | `https://arxiv.org/abs/2405.11885` — **200**; §6.2 text confirmed | The **preprint-form statement of the inequality with named variables** — best for a book figure. |
| B6 | Animesh Shaw, *Cost of Delay for Post-Quantum Migration: Putting Classical and Harvest-Now-Decrypt-Later Risk on One Ordered List*, **arXiv:2610.09029** (6 Oct 2026), cs.CR | arXiv:2610.09029 | `https://arxiv.org/abs/2610.09029` — **200** | Frames migration sequencing as an **ordered-list optimisation problem** (dominance threshold λ*, "ranking by cost of delay is optimal for sequencing work under constant loss rates"); restates Mosca's inequality as X+Y>Z. Supports the book's "what to attest first" methodology. |
| B7 | **Bernstein–Lange–Peters "How to Protect Against Quantum Attacks on RSA, ECC and AES"** (NIST-hosted version) → **UNVERIFIED**: no primary locator found. Checked and failed: `www.nist.gov/publications/how-protect-against-quantum-attacks-rsa-ecc-and-aes` (**404**), the `…-0` variant (**404**), NIST's own publication-search endpoint (**200**, no matching record), `csrc.nist.gov/projects/post-quantum-cryptography` plus `/publications` plus `/faqs` (**200**, phrase absent), `www.nist.gov/pqcrypto` (**200**, phrase absent), and an exact-phrase web search (no matching document). The BLP IACR ePrint could not be pinned either: ePrint **2015/314 is a different paper** ("Certificate-Based Encryption Resilient to Key Leakage" — verified by fetching that page) | — | as listed | **Report this discrepancy explicitly.** Cite the Nature survey (B8) for the survey; cite verified BLP primary papers (B9) where BLP authorship is required. |
| B8 | Daniel J. Bernstein & Tanja Lange, *Post-quantum cryptography*, **Nature 549(7671):188–194**, published **14 Sept 2017** (PubMed: 2017 Sep 13; received 28 Feb 2017, accepted 30 Jun 2017), **DOI 10.1038/nature23461** | DOI 10.1038/nature23461 | `https://doi.org/10.1038/nature23461` — **200** · `https://www.nature.com/articles/nature23461` — "Published: 14 September 2017", "volume 549, pages 188–194 (2017)" · PubMed 28905891 | **The verified survey.** Note: **two authors (Bernstein & Lange) — Peters is NOT an author**, which is why the brief's two candidate titles are genuinely different works. |
| B9 | Daniel J. Bernstein, Tanja Lange, Christiane Peters, *Smaller decoding exponents: ball-collision decoding*, **IACR ePrint 2010/585** (authors confirmed via `citation_author` meta tags) | ePrint 2010/585 | `https://eprint.iacr.org/2010/585` — **200** | A **verified Bernstein–Lange–Peters** primary paper to cite where BLP authorship is required. (Also verified: Bernstein, Lange & Peters, *Attacking and defending the McEliece cryptosystem*, PQCrypto 2008, LNCS 5299, pp. 31–46.) |
| B10 | **Harvest-now-decrypt-later — primary academic sources (2):** (i) Jillian Mascelli & Megan Rodden, *"'Harvest Now Decrypt Later': Examining Post-Quantum Cryptography and the Data Privacy Risks for Distributed Ledger Networks"*, Federal Reserve **FEDS 2025-093**, DOI **10.17016/FEDS.2025.093**; (ii) S. Baradziej, *Harvest Now, Decrypt Later as a Cross-sector Threat: A Scoping Review of Data-confidentiality Lifetimes Against Post-quantum Migration Readiness*, **Int. J. Computational Intelligence Systems**, **DOI 10.1007/s44196-026-01526-2** | FEDS 2025-093 / 10.1007/s44196-026-01526-2 | `https://www.federalreserve.gov/econres/feds/files/2025093pap.pdf` — **200** (PDF text confirmed) · Springer record — title, journal, DOI confirmed | The **rigorous, non-blog** statement of HNDL plus the formal risk model linking data-confidentiality lifetime, migration readiness and Mosca's inequality. Use (ii) for the peer-reviewed scoping review, (i) for the banking/blockchain case study. |
| B11 | **arXiv:2608.00801 — VERIFIED, and the claim MATCHES.** *Hardware-rooted attestation for AI-agent evidence: composing IETF RATS with action evidence packages* — **Anton Sokolov** (Researcher, Tyche Institute, Tallinn, Estonia; ORCID 0000-0003-2452-7096); cs.CR; **[Submitted on 1 Aug 2026]**; 9 pages, 1 figure, 1 table; also deposited at Zenodo **DOI 10.5281/zenodo.20818671** | arXiv:2608.00801 | `https://arxiv.org/abs/2608.00801` — **200**; page title and abstract confirmed · `https://arxiv.org/list/cs.CR/recent` — listing confirms "[212] arXiv:2608.00801 … Anton Sokolov" | Confirmed as a **hardware-root-of-trust attestation paper for AI agents**: the abstract states that when the verifier's question shifts to "did the specific model version the operator claims to have deployed actually produce this output, on unmodified hardware?", a software action-evidence package alone cannot answer, and it proposes a **composite attestation** (RATS Evidence appraised by a Verifier, bound to a software AEP) demonstrated on an emulated TPM. **Inconsistency to note:** the paper's own front matter says "First deposited June 2026; this version July 2026" while arXiv metadata says "[Submitted on 1 Aug 2026]". |
| B12 | *Atlas: A Framework for ML Lifecycle Provenance & Transparency* — **arXiv:2502.19567** (26 Feb 2025), cs.CR | arXiv:2502.19567 | `https://arxiv.org/abs/2502.19567` — **200** | **Model provenance + attestation**: TEE (Intel TDX / AMD SEV-SNP) attestation client, hash-chained **provenance chain** over the ML pipeline, model artefacts cryptographically bound to measured runtime state, plus a **transparency log**. The closest match to the book's "model binding" chapter. |
| B13 | *Attestable Audits: Verifiable AI Safety Benchmarks Using Trusted Execution Environments* — **arXiv:2506.23706** (30 Jun 2025), cs.AI | arXiv:2506.23706 | `https://arxiv.org/abs/2506.23706` — **200** | Attested **benchmarks**: audit code and data run in a TEE, result R and attestation A_{Mq,AC}+AD→R published to a **transparency log L**, user verifies provenance and compliance remotely. Parallels the book's attestation-verification flow. |
| B14 | Jie Li, Chenxu Niu, Tongyang Wang, Yong Chen, *Attestation is All You Need: Toward a Zero-Trust Architecture for HPC AI Agents* (AEGIS) — **arXiv:2611.32958** (24 Nov 2026), cs.CR | arXiv:2611.32958 | `https://arxiv.org/abs/2611.32958` — **200** | **Behavioural attestation** for agents: task-derived constraints, eBPF syscall interception, evidence checked against constraint profiles, Slurm-level containment. The book's "policy-bound action attestation" precedent. |
| B15 | **IETF RATS Architecture** — **RFC 9334**, *Remote ATtestation procedureS (RATS) Architecture*, **January 2023**, Informational; authors H. Birkholz (Fraunhofer SIT), D. Thaler (Microsoft), M. Richardson (Sandelman Software Works), N. Smith (Intel), W. Pan (Huawei) | RFC 9334 | `https://www.rfc-editor.org/rfc/rfc9334.txt` — **200** · `https://www.rfc-editor.org/rfc/rfc9334.html` — **200** | The **vocabulary the book must interoperate with** (Attester, Verifier, Evidence, Attestation Result, Appraisal) — and the standard arXiv:2608.00801 (B11) composes with. |
| B16 | **Software provenance / SBOM-based attestation (4):** (i) **SLSA** specification **v1.1** (Provenance + Verification Summary / VSA attestation formats, in-toto based) — `https://slsa.dev/spec/v1.1` — **200**; (ii) Santiago Torres-Arias, Hammad Afzali, Trishank Karthik Kuppusamy, Reza Curtmola, Justin Cappos, ***in-toto: Providing Farm-to-Table Guarantees for Bits and Bytes***, **USENIX Security Symposium 19 (2019), pp. 1393–1410** — `https://www.usenix.org/conference/usenixsecurity19/presentation/torres-arias` — **200**; (iii) Zachary Newman, John Speed Meyers, Santiago Torres-Arias, ***Sigstore: Software Signing for Everybody***, **ACM CCS 2022, pp. 2353–2367, DOI 10.1145/3548606.3560596** — `https://doi.org/10.1145/3548606.3560596` — **403** scripted (ACM bot-wall); verified via dblp `conf/ccs/2022` and the ACM DL record; (iv) **NIST SP 1800-38B** (A14) for **cryptographic discovery** (CBOM from SBOM via SCA) | see cells | as listed | The **provenance substrate** for the book's attestation claims. SLSA's own text is quotable for the distinction the book needs: "SLSA Provenance more coarsely describes parameters of a build which are external to the build platform … SBOMs … describes the components present in a produced artifact" — i.e. an SBOM is *not* a provenance attestation. |
| B17 | **Transparency logs / certificate transparency (4):** (i) **RFC 6962**, *Certificate Transparency*, B. Laurie, A. Langley, E. Kasper (Google), **June 2013**, Category: Experimental, ISSN 2070-1721 — `https://www.rfc-editor.org/rfc/rfc6962.txt` — **200** (header verified from the fetched text); (ii) *SoK: SCT Auditing in Certificate Transparency* — **arXiv:2203.01661** (3 Mar 2022), cs.CR — `https://arxiv.org/abs/2203.01661` — **200**; (iii) **RFC 6962-bis** (v2.0 of the CT protocol — an IETF **draft**, not an RFC) as documented in (ii); (iv) **EO 14412 §5(d) + OMB M-26-15 App. A §6** (A3, A7) — the **policy** hooks for a CBOM-backed, log-published attestation | as listed | as listed | The book's "publicly verifiable, append-only, privacy-preserving" architecture: SCTs, inclusion proofs, STHs and consistency proofs from RFC 6962; the SoK for the **privacy cost of inclusion proofs** ("requesting a proof of inclusion directly reveals the certificate") and for malicious-log attacks; and the *policy* demand (CISA+NIST CBOM guidance) the book must satisfy. |
| B18 | **Double-hashing / "hash the hashes" / length extension / salting — citable primary sources (5):** (i) John Kelsey & Bruce Schneier, ***Second Preimages on n-Bit Hash Functions for Much Less than 2^n Work***, **EUROCRYPT 2005, LNCS 3494, pp. 474–490, DOI 10.1007/11426639_28** (IACR PDF: `https://www.iacr.org/archive/eurocrypt2005/34940474/34940474.pdf`) — DOI **200**, Crossref confirms title/authors/pages/container; (ii) **NIST SP 800-107 Rev. 1**, *Recommendation for Applications Using Approved Hash Algorithms* (Quynh Dang, **Aug 2012**, DOI 10.6028/NIST.SP.107r1) — `https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-107r1.pdf` — **200** (25 pp., text extracted locally): §5.1 truncated digests, §5.2 digital signatures, §5.2.3 randomized hashing, §5.3 HMAC (incl. "Security of the HMAC Values"), §5.4 KDFs, **Appendix A "Actual Second Preimage Resistance Strengths"** with the `[Second Preimage Attack]` Kelsey–Schneier reference; (iii) **NIST SP 800-106**, *Randomized Hashing for Digital Signatures* — **WITHDRAWN**, last updated **15 Dec 2022** (archived) — `https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-106.pdf` — **200** (18 pp.); (iv) Guido Bertoni, Joan Daemen, Michael Peeters, Gilles Van Assche, ***On the Indifferentiability of the Sponge Construction***, **EUROCRYPT 2008, LNCS 4960, pp. 181–197, DOI 10.1007/978-3-540-78967-3_11** — DOI **200**, Crossref confirms; (v) **RFC 8018** (PKCS #5: PBKDF2) — the salt is *required* by the KDF, not optional — `https://www.rfc-editor.org/rfc/rfc8018.txt` — **200** | see cells | as listed | The technical core of the book's "naive *hash the hashes* provides no binding" argument: (i)+(ii)+(iv) give the **length-extension / second-preimage** mechanism that makes a second wrapping of an MD-style digest **extendable** rather than binding (an attacker appends data to the *inner* message and the outer hash still verifies); (ii) §5.3 supplies the **HMAC** requirement and (v) the **salt** requirement that actually fix it. **State plainly:** no primary source uses the phrase "triple hash fallacy" — the argument must be *constructed* from (i)–(iv), not quoted. |
| B19 | **Stevens & Burson, *A New Hash Function From SHA-256*** (NIST SHA-3 competition submission, 2010) → **UNVERIFIED**: the NIST SHA-3 round-1 submissions page returned **404** at both `csrc.nist.gov/projects/hash-functions/sha-3-round-1/submissions` and `csrc.nist.gov/CSRC/Projects/hash-functions/sha-3-round-1/submissions`; no live primary URL located | — | — | **Do not cite without a live locator.** B18(i)–(iv) already carry the length-extension argument with verified identifiers. |
| B20 | Cross-cutting policy anchors already verified above: **NIST SP 1800-38B** (A14), **OMB M-26-15 App. A §5–§7** (A7: crypto-agility, CBOM-from-SBOM, zero-trust integration with TPM-rooted attestation), **EO 14412 §5(d)** (A3) | — | as above | Together these are the strongest *policy-grade* anchor for the thesis that attestation must be agile, CBOM-driven and TPM-rooted. |

---

## VERBATIM QUOTES

### 1. Executive Order 14412 — the two PQC migration deadlines
Source: **EO 14412 §4(b)**, *Securing the Nation Against Advanced Cryptographic Attacks*, 91 FR 38483 (25 June 2026),
`https://www.whitehouse.gov/wp-content/uploads/2026/06/eo-14412.pdf` (HTTP **200**; FR PDF pages 38483–38486).

> (b) Within 90 days of the date of this order, the Director of OMB shall, in consultation with the Secretary of
> Homeland Security through the Director of CISA and the National Cyber Director, and consistent with 6 U.S.C.
> 1526(c), issue guidance requiring each agency to:
> (i) review their inventory of HVAs and high impact systems, excluding National Security Systems;
> (ii) transition all HVAs and high impact systems to use PQC for key establishment by December 31, 2030;
> (iii) transition all HVAs and high impact systems to use PQC for digital signatures by December 31, 2031; and
> (iv) develop and submit to the Director of OMB and the National Cyber Director a plan to accomplish this directive.

Supporting definitions (same PDF, §2):

> (k) the term "key establishment" has the same meaning as it has in FIPS 203, "Module-Lattice-Based Key-Encapsulation
> Mechanism Standard," or any successor policy.

> (j) the term "digital signature" has the same meaning as it has in FIPS 186-5, "Digital Signature Standard (DSS),"
> or any successor policy;

Report deadlines (same PDF, §§5–6) — selected:

> (c) Within 180 days of the date of this order and annually thereafter until PQC migration is complete, the Director
> of the NSA, in his capacity as the National Manager for National Security Systems, shall submit a report to the
> President, through the Committee on National Security Systems, on the status of PQC migration for agencies that
> own or operate National Security Systems.

> (d) Within 270 days of the date of this order, the Secretary of Homeland Security, through the Director of CISA,
> and in coordination with the Director of NIST, shall release public guidance describing the agencies' considered
> view as to the minimum elements for a cryptographic bill of materials. These elements shall enable the automated
> assessment of the cryptographic assets utilized by a hardware or software element.

> (c) Within 180 days of the date of this order, the Federal Acquisition Regulatory Council (FAR Council), in
> consultation with the Secretary of Homeland Security through the Director of CISA and the Director of NIST, shall
> publish a proposed rule amending the Federal Acquisition Regulation (FAR) to require covered contractors to comply
> by December 31, 2030, with NIST's FIPS, including all applicable FIPS incorporating PQC compliant algorithms.

### 2. OMB Memorandum M-26-15 — deadlines and phases
Source: **OMB M-26-15**, *Execution of the Migration to Post-Quantum Cryptography*, 24 June 2026,
`https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf`
(HTTP **200**).

> A. Action One: Agencies must execute a prioritized migration of cryptographic systems used in information systems
> that they own or operate with the objective of mitigating as much quantum risk as feasible by December 31, 2030.

> B. Action Two: Agencies must develop and submit a PQC Migration Plan to OMB and the Office of the National Cyber
> Director (ONCD), no later than 120 days from the date of this memorandum.

> D. Plan Submission — Each agency must develop and submit a PQC Migration Plan to OMB and ONCD no later than 120 days
> from the date of this memorandum. The plan should be treated as a dynamic document that will mature over time. The
> plan should treat migration as a multi-year effort executed in phases:

> • Phase 3 (Prioritized Migration – 2028 - 2030): The prioritized migration phase should migrate to the use of PQC
> for key establishment all HVAs, high impact systems, systems with highly sensitive data, and systems that an agency
> determines are likely to be particularly vulnerable to CRQC-based attacks. Ensure all systems are cryptographically
> agile.

> • Phase 4 (Signature Migration – 2031): The signature migration phase should migrate to the use of PQC for digital
> signatures all HVAs, high impact systems, systems with highly sensitive data, and systems that an agency determines
> are likely to be particularly vulnerable to CRQC-based attacks. Ensure that all systems are cryptographically agile.

> • Phase 5 (Full Migration – 2035): The final phase should focus on completing the migration of remaining systems
> with consideration based on risk assessment and the availability of commercial offerings by 2035.

TLS 1.3 deadline (Appendix A §4):

> Consistent with Executive Order 14306, agencies must support Transport Layer Security (TLS) protocol version 1.3 or
> a successor version as soon as practicable, but not later than January 2, 2030. TLS 1.3 is foundational for deploying
> PQC at the network level.

Hybrid architecture (Appendix A §3) — the construction the book should cite for hybrid attestation envelopes:

> A hybrid architecture is an implementation model that combines a traditional cryptographic algorithm, such as ECDH
> or ECDSA, with a PQC algorithm, such as FIPS 203 ML-KEM or FIPS 204 ML-DSA. Compromising the security of the
> operation requires an attacker to break both the classical and the PQC schemes if properly implemented.

CBOM from SBOM (Appendix A §6) — the bridge from software provenance to attestation:

> This inventory should be created and maintained through automated tools wherever possible, including by use of
> Software Composition Analysis (SCA) to analyze Software Bills of Materials (SBOMs), Static/Dynamic Application
> Security Testing (SAST/DAST) to find cryptographic functions in code, and network scanners to detect protocols and
> cipher suites. This data should populate a central Cryptographic Bill of Materials (CBOM) to provide a real-time view
> of the agency's cryptographic posture.

### 3. NSA CNSA 2.0 — mandated algorithms and transition timeline
Source: NSA Cybersecurity Information Sheet, ***The Commercial National Security Algorithm Suite 2.0 and Quantum Computing FAQ***
(Ver. 1.0: U/OO/194427-22 | PP-24-4014 | December 2024; **Ver. 2.2: U/OO/6072712-26 | PP-26-3194 | October 2026**),
`https://www.nsa.gov/Portals/75/documents/CNSA Suite documents 09-2026/CSI_CNSA_2.0_FAQ_.pdf` (**403** to scripted
clients; PDF text confirmed via the search index of the same URL) and
`https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CNSA-2.0-FACT-SHEET.PDF` (**403**; serves the Ver. 2.2 text).
The algorithm mandate originates in NSA CSA **PP-22-1338, SEP 2022 Ver. 1.0**, *"Announcing the Commercial National
Security Algorithm Suite 2.0"*, released 7 September 2022.

Mandated algorithms (FAQ "Background" table, verbatim):

> | Algorithm | Function | Specification | Parameters |
> | ML-KEM (previously CRYSTALS-Kyber) | Asymmetric algorithm for key establishment | FIPS PUB 203 | **ML-KEM-1024 for all classification levels.** |
> | ML-DSA (previously CRYSTALS-Dilithium) | Asymmetric algorithm for digital signatures in any use case, including signing firmware and software | FIPS PUB 204 | **ML-DSA-87 for all classification levels.** |
> | Advanced Encryption Standard (AES) | Symmetric block cipher for information protection | FIPS PUB 197 | Use 256-bit keys for all classification levels. |
> | Secure Hash Algorithm (SHA) | Algorithm for computing a condensed representation of information | FIPS PUB 180-4 | Use SHA-384 or SHA-512 for all classification levels. |

Timeline (FAQ "Timeframe" / "CNSSP 15 and NSM-10", verbatim):

> CNSSP 15 states that by January 1, 2027, CNSA 2.0 algorithms will be required in all new acquisitions for NSS and
> NIAP Protection Profiles are being updated to enable QR certification before this date.

> By December 31, 2030, all NSS equipment and services that cannot support CNSA 2.0 must be phased out unless
> otherwise granted an exception.

> By December 31, 2031, CNSA 2.0 algorithms are mandated for use, unless otherwise noted, to achieve full QR for NSS.

> NSA intends that all NSS will be quantum-resistant well ahead of the 2035 goal outlined in NSM-10.

> NSA recognizes that some protocols may require using hybrid-like constructions to accommodate the larger sizes of
> ML-KEM-1024 or ML-DSA-87 and will work with industry and SDOs to identify the best options for implementation.

---

## FINDINGS, DISCREPANCIES AND TENSIONS (for the author)

1. **EO 14412 deadlines: 2030 for key establishment, 2031 for digital signatures** — not one date, and not
   "2030/2033". A sentence pairing a single "EO deadline" with signature migration is wrong by two years.
2. **The EO does not name ML-KEM or ML-DSA.** It names FIPS 203 (key establishment) and FIPS 186-5 (digital
   signature). "EO 14412 mandates ML-KEM-1024" is unsupported — that mandate comes from NSA CNSA 2.0 (NSS only) and,
   without parameter-set levels, from OMB M-26-15 Appendix A.
3. **OMB M-26-15's number is correct**, but the title is *Execution of the Migration to Post-Quantum Cryptography*,
   the date is **24 June 2026** (two days after the EO), it **does not apply to National Security Systems**, and the
   plan-submission deadline is **120 days (≈22 October 2026)**.
4. **OMB M-26-15 contains an internal inconsistency**: Appendix B requires "Timelines and milestones to achieve all
   **three** migration phases" while the body defines **five** phases (1–5). Do not propagate "three phases" for M-26-15.
5. **Parameter-set mismatch across the policy stack**: CNSA 2.0 mandates **ML-KEM-1024** for NSS, while OMB M-26-15
   Appendix A §4's hybrid TLS 1.3 worked example uses **ML-KEM-768**. Say which regime a chapter is in.
6. **Policy vs NIST timeline tension**: NIST IR 8547 disallows quantum-vulnerable algorithms **after 2035**, while
   EO 14412 requires the highest-priority systems off them by **2030/2031** and OMB M-26-15 Phase 5 finishes the rest
   in **2035**. IR 8547 acknowledges the overlap ("the continued use of these deprecated algorithms is constrained by
   the earlier migration deadlines established under EO 14412"). Use this honestly: the deadlines are *policy-driven
   priority*, not a change to NIST's own standards schedule.
7. **The CISA/NSA/NIST "Quantum-Readiness" factsheet (21 Aug 2023) has NO Phase A/B/C** — six unnumbered sections,
   and the word "Phase" does not occur. Phase-structured material exists only in **OMB M-26-15 (Phases 1–5)**, the
   **NCSC (2028/2031/2035)** and **NIST IR 8547 (2030/2035)**.
8. **arXiv:2608.00801 checks out and matches the claim** (hardware-rooted attestation for AI agents; RATS + action
   evidence packages; Anton Sokolov; 1 Aug 2026; cs.CR). Cite the arXiv metadata date (the paper's own front matter
   says "First deposited June 2026; this version July 2026").
9. **The Mosca citation in the brief is wrong.** There is no "Mosca & Hasan, *Quantum Computing as a Service*" — that
   title is a 2025 software-engineering survey (arXiv:2510.04982) by other authors; "After Quantum, Security Will Be"
   is a blog op-ed, not a paper. Primary source: **Mosca, ePrint 2015/1075**; cleanest inequality statement:
   **Barzen & Leymann, arXiv:2405.11885 §6.2**.
10. **The Bernstein–Lange–Peters attribution in the brief is wrong for the Nature survey.** *Post-quantum cryptography*,
    Nature 549(7671):188–194 (2017) is by **Bernstein & Lange** — two authors, no Peters. Peters is on the NIST-hosted
    "How to Protect Against Quantum Attacks on RSA, ECC and AES" version, whose **primary locator could not be located
    (UNVERIFIED)**. (ePrint **2015/314** is a different paper — "Certificate-Based Encryption Resilient to Key Leakage"
    — a trap avoided.)
11. **Kelsey–Schneier's title in the brief is wrong**: "Second Preimages on n-bit Hash Functions for **Much Less than
    2^n Work**", EUROCRYPT 2005, LNCS 3494, pp. 474–490, DOI 10.1007/11426639_28.
12. **No primary source uses the phrase "triple hash fallacy"**, and the Stevens–Burson SHA-3 submission could not be
    located at a live primary URL (both NIST SHA-3 round-1 submission URLs returned 404). Build the argument from verified
    sources: length extension / second preimage (Kelsey–Schneier; NIST SP 800-107 App. A), the HMAC requirement
    (SP 800-107 §5.3), the salt requirement (RFC 8018; NIST SP 800-106 — **withdrawn**, last updated 15 Dec 2022), and
    the sponge construction (Bertoni–Daemen–Peeters–Van Assche, EUROCRYPT 2008).
13. **NIST SP 800-106 is withdrawn** — cite it as withdrawn/archived, not as current guidance.
