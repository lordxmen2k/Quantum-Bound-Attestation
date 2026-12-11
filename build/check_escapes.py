#!/usr/bin/env python3
"""Find underscores used outside math mode.

An underscore in text mode is a math subscript and produces Missing dollar
inserted. In the code face it must be written as a backslash underscore,
because the code face is a text face.

Usage:  python3 build/check_escapes.py [--fix]
"""
import pathlib
import re
import sys

B = chr(92)
CH = pathlib.Path(__file__).resolve().parent.parent / "source" / "chapters"
MATH_ENVS = ("equation", "equation*", "align", "align*", "displaymath",
              "verbatim", "codeblock", "Verbatim",
              "gather", "gather*", "multline", "multline*", "math")


def math_depth(text, upto):
    depth = 0
    i = 0
    while i < upto:
        c = text[i]
        if c == B:
            i += 2
            continue
        if c == "$":
            j = i + 1
            if j < len(text) and text[j] == "$":
                i = j + 1
                continue
            depth ^= 1
            i += 1
            continue
        if text.startswith(B + "[", i):
            depth ^= 1
            i += 2
            continue
        if text.startswith(B + "]", i):
            depth ^= 1
            i += 2
            continue
        m = re.match(B + B + r"begin\{([^}]*)\}", text[i:])
        if m:
            if m.group(1) in MATH_ENVS:
                depth += 1
            i += m.end()
            continue
        m = re.match(B + B + r"end\{([^}]*)\}", text[i:])
        if m:
            if m.group(1) in MATH_ENVS:
                depth -= 1
            i += m.end()
            continue
        i += 1
    return depth


def fix(text):
    out = []
    last = 0
    n = 0
    for i, ch in enumerate(text):
        if ch != "_":
            continue
        if i and text[i-1] == B:
            continue
        if math_depth(text, i):
            continue
        out.append(text[last:i])
        out.append(B + "_")
        last = i + 1
        n += 1
    out.append(text[last:])
    return "".join(out), n


do_fix = "--fix" in sys.argv
total = 0
for path in sorted(CH.glob("ch*.tex")):
    src = path.read_text(encoding="utf-8")
    new, n = fix(src)
    if not n:
        continue
    total += n
    line = src.count(chr(10), 0, src.find("_", src.find("_") + 1)) + 1
    print("%-12s %3d underscore(s)" % (path.name, n))
    if do_fix:
        path.write_text(new, encoding="utf-8")
print("total: %d" % total)
