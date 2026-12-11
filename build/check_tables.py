#!/usr/bin/env python3
"""
Check every table in the manuscript: the number of columns declared by
the column specification must match the number of cells in every row.

A row with too many cells produces the LaTeX errors Extra alignment tab has
been changed to cr and Misplaced noalign, which LaTeX reports without the
file or the line they came from. This finds them instead.

Usage:  python3 build/check_tables.py
"""
import pathlib
import re
import sys

B = chr(92)
ROWEND = B + B
CH = pathlib.Path(__file__).resolve().parent.parent / "source" / "chapters"

ENV = re.compile(B + B + r"begin\{(tabularx|tabular|longtable)\}(.*?)" + B + B
                 + r"end\{\1\}", re.S)
RULES = re.compile(B + B + r"(toprule|midrule|bottomrule|hline|cline\{[^}]*\})")
MCOL = re.compile(B + B + r"multicolumn\{\d+\}")


def last_group(s):
    depth = 0
    start = None
    last = None
    for i, ch in enumerate(s):
        if ch == "{":
            if depth == 0:
                start = i
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0 and start is not None:
                last = (start, i + 1)
    if last is None:
        return None
    return s[last[0]:last[1]]


def spec_columns(spec):
    body = last_group(spec)
    if body is None:
        return None
    body = body[1:-1].replace("@{", " ").replace("@}", " ")
    n = 0
    i = 0
    while i < len(body):
        c = body[i]
        if c in "lrcXYPC":
            n += 1
        elif c in "pmb":
            pass
        i += 1
    return n


def split_rows(body):
    body = RULES.sub("", body)
    body = MCOL.sub("MC", body)
    rows = []
    cur = []
    depth = 0
    i = 0
    while i < len(body):
        if body.startswith(ROWEND, i) and depth == 0:
            rows.append("".join(cur))
            cur = []
            i += 2
            continue
        ch = body[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
        cur.append(ch)
        i += 1
    if cur:
        rows.append("".join(cur))
    return rows


def cells(row):
    depth = 0
    n = 1
    for ch in row:
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
        elif ch == "&" and depth == 0:
            n += 1
    return n


bad = 0
for path in sorted(CH.glob("ch*.tex")):
    text = path.read_text(encoding="utf-8")
    for m in ENV.finditer(text):
        kind = m.group(1)
        whole = m.group(0)
        head_end = whole.find(B + B + "end{" + kind)
        head = whole[:head_end]
        cols = spec_columns(head)
        if cols is None:
            continue
        g = last_group(head)
        body = whole[whole.find(g) + len(g):head_end]
        for r, row in enumerate(split_rows(body)):
            if not row.strip():
                continue
            n = cells(row)
            if n != cols:
                line = text.count(chr(10), 0, m.start()) + 1
                print("%s line %d: %d columns declared, row %d has %d"
                      % (path.name, line, cols, r + 1, n))
                bad += 1
print("mismatched rows: %d" % bad)
sys.exit(1 if bad else 0)
