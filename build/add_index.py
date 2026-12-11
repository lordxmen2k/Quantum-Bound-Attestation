#!/usr/bin/env python3
"""Insert index marks into the chapter sources.

One mark per term per chapter: the first occurrence of the term in each
chapter file gets an \\idx{entry} immediately after it.

The script is idempotent and safe to re-run: it removes every mark it has
placed before it places any, so a mark can never end up nested inside
another one. A nested \\index is a runaway recursion, and the build dies
with a TeX capacity error that explains nothing.

Marks are not placed inside a \\label, a heading, a \\caption or an \\item
argument, because those are written to an auxiliary file and read back,
where an \\index expands again. Nor inside a verbatim region, where the
mark would be printed as literal text.
"""
import glob
import os
import re
import sys

TERMS = [
    ("Agility", r"crypto-agilit|agility"),
    ("Algorithm identifier", r"algorithm identifier"),
    ("Attack, chosen-ciphertext", r"chosen-ciphertext"),
    ("Certificate transparency", r"Certificate Transparency"),
    ("Composite signature", r"composite"),
    ("Confidentiality window", r"confidentiality window"),
    ("Cost curve", r"cost curve"),
    ("CRQC", r"CRQC|cryptographically relevant quantum computer"),
    ("Census", r"census"),
    ("Deprecated, NIST sense", r"deprecated"),
    ("Disallowed, NIST sense", r"disallowed"),
    ("Edge migration", r"perimeter"),
    ("Exposure fraction", r"exposed fraction"),
    ("FIPS 203", r"FIPS 203"),
    ("FIPS 204", r"FIPS 204"),
    ("FIPS 205", r"FIPS 205"),
    ("Forward secrecy", r"forward secrecy"),
    ("Galactic", r"galactic"),
    ("Gidney, Craig", r"Gidney"),
    ("Harvest now, decrypt later", r"harvest.now"),
    ("HQC", r"HQC"),
    ("Hybrid key exchange", r"hybrid"),
    ("Implicit rejection", r"implicit rejection"),
    ("Inventory, cryptographic", r"inventory"),
    ("Key establishment", r"key establishment"),
    ("Key management", r"key management"),
    ("Legacy use", r"legacy use"),
    ("Lattice, module", r"module lattice"),
    ("Legacy verifier", r"legacy verifier|verifier"),
    ("Logical qubit", r"logical qubit"),
    ("Migration duration", r"migration duration|migration time"),
    ("ML-DSA", r"ML-DSA"),
    ("ML-KEM", r"ML-KEM"),
    ("Physical qubit", r"physical qubit"),
    ("Quantum computer, cryptographically relevant", r"quantum computer"),
    ("RFC 10024", r"RFC 10024"),
    ("RFC 9881", r"RFC 9881"),
    ("RFC 10073", r"RFC 10073"),
    ("Revocation", r"revocation|revoke"),
    ("Root certificate", r"root certificate|the root\b"),
    ("SIKE", r"SIKE"),
    ("SLH-DSA", r"SLH-DSA"),
    ("Threshold", r"threshold"),
    ("Trust anchor", r"trust anchor"),
    ("Weis, Stephen", r"Weis"),
    ("X.509", r"X\.509"),
]

BLOCKED = re.compile(
    r"\\(label|caption|texttt|code|chapter|section|subsection|part|title|item)\["
    r"|\\(label|caption|texttt|code|chapter|section|subsection|part|title|"
    r"ref|eqref|pageref)\{")
MARK = re.compile(r"\\idx\{[^{}]*\}")
VERB_START = re.compile(r"\\begin\{(codeblock|verbatim|leanquote)\}")
VERB_END = re.compile(r"\\end\{(codeblock|verbatim|leanquote)\}")


def bounded(pattern):
    out = []
    for part in pattern.split("|"):
        if part.startswith("\\b") or part.endswith("\\b"):
            out.append(part)
        else:
            out.append(r"\b%s\b" % part)
    return "|".join(out)


def strip_marks(text):
    previous = None
    while previous != text:
        previous = text
        text = MARK.sub("", text)
    return text


def main():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    files = sorted(glob.glob(os.path.join(root, "source", "chapters", "ch*.tex")))
    total = 0
    for path in files:
        with open(path, "r", encoding="utf-8") as handle:
            text = handle.read()
        text = strip_marks(text)
        lines = text.split("\n")
        verbatim = False
        for entry, pattern in TERMS:
            placed = False
            for n, line in enumerate(lines):
                if verbatim:
                    if VERB_END.search(line):
                        verbatim = False
                    continue
                if VERB_START.search(line):
                    verbatim = True
                    continue
                if line.lstrip().startswith("%"):
                    continue
                if BLOCKED.search(line):
                    continue
                spans = [m.span() for m in MARK.finditer(line)]
                match = None
                for candidate in re.finditer(bounded(pattern), line):
                    if any(a <= candidate.start() < b for a, b in spans):
                        continue
                    match = candidate
                    break
                if not match:
                    continue
                lines[n] = (line[:match.end()] + ("\\idx{%s}" % entry)
                            + line[match.end():])
                placed = True
                break
            if placed:
                total += 1
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines))
    print("marks inserted:", total)
    return 0


if __name__ == "__main__":
    sys.exit(main())
