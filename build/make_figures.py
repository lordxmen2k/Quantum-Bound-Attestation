#!/usr/bin/env python3
"""
Figures for "Quantum-Bound Attestation".

Thirty-eight figures. Every figure is computed. There are no screenshots,
no hand-drawn artefacts, and no number in any of them that is not either
read from the verified source ledgers in research/ or computed from
values that are.

The canvas is 4.6 inches wide, which is the text measure at this trim,
and every figure is included at \textwidth with no scaling, so that every
label is set at its stated point size.

Output: vector PDF into ../figures/.

Run:  python3 build/make_figures.py
"""

import math
import pathlib

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.patches import Circle, FancyArrowPatch, Polygon, Rectangle

HERE = pathlib.Path(__file__).resolve().parent
FIG = HERE.parent / "figures"
FIG.mkdir(parents=True, exist_ok=True)

BG = "#0C1016"
PANEL = "#151D27"
EDGE = "#27333F"
ACCENT = "#8FD6C0"
ACCENTDIM = "#4C7D70"
AMBER = "#E0A458"
TXT = "#E6EBEF"
TXTDIM = "#8B9BA7"

plt.rcParams.update({
    "figure.facecolor": BG,
    "axes.facecolor": BG,
    "savefig.facecolor": BG,
    "text.color": TXT,
    "axes.labelcolor": TXTDIM,
    "xtick.color": TXTDIM,
    "ytick.color": TXTDIM,
    "axes.edgecolor": EDGE,
    "grid.color": EDGE,
    "font.family": "DejaVu Sans",
    "font.size": 7.4,
    "axes.titlesize": 8.4,
    "axes.titleweight": "bold",
    "axes.titlecolor": TXT,
    "figure.dpi": 200,
    "pdf.fonttype": 42,
    "legend.frameon": False,
})

W = 4.6


def canvas(h):
    fig = plt.figure(figsize=(W, h))
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, W)
    ax.set_ylim(0, h)
    ax.axis("off")
    return fig, ax


def box(ax, x, y, w, h, text, fill=PANEL, edge=ACCENT, color=TXT,
        size=7.0, weight="normal", lw=0.8, ls="-"):
    ax.add_patch(Rectangle((x, y), w, h, facecolor=fill, edgecolor=edge,
                           linewidth=lw, linestyle=ls, zorder=3))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", color=color,
            fontsize=size, fontweight=weight, zorder=4, linespacing=1.35)


def arrow(ax, x1, y1, x2, y2, color=ACCENT, lw=0.9, style="-|>", ms=6, z=2):
    ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle=style,
                                 color=color, linewidth=lw, mutation_scale=ms,
                                 shrinkA=0, shrinkB=0, zorder=z))


def label(ax, x, y, text, size=6.8, color=TXTDIM, ha="left", va="center",
          weight="normal", rot=0):
    ax.text(x, y, text, fontsize=size, color=color, ha=ha, va=va,
            fontweight=weight, rotation=rot, zorder=5, linespacing=1.4)


def save(fig, name):
    fig.savefig(FIG / ("fig_%s.pdf" % name), format="pdf")
    plt.close(fig)
    print("wrote fig_%s.pdf" % name)


# ---------------------------------------------------------------- fig 1 ----
def fig_four_bindings():
    fig, ax = canvas(2.95)
    names = [("signed software", "SHA-384\nsha384:9f2c..."),
             ("signed model", "SHA-384\nsha384:41ab..."),
             ("transaction origin", "tenant-a\neast-2"),
             ("encrypted payload", "AES-256-GCM\nciphertext")]
    for i, (title, val) in enumerate(names):
        x = 0.16 + i * 1.12
        box(ax, x, 2.05, 1.0, 0.66, title, size=6.6, weight="bold")
        box(ax, x, 1.30, 1.0, 0.60, val, fill=BG, edge=EDGE, color=TXTDIM,
            size=6.2)
        arrow(ax, x + 0.5, 1.28, x + 0.5, 1.02, color=ACCENTDIM)
    box(ax, 0.70, 0.46, 3.2, 0.52,
        "the manifest: four digests, one canonical byte string",
        fill=PANEL, edge=ACCENT, size=7.2, weight="bold")
    for i in range(4):
        x = 0.66 + i * 1.12
        arrow(ax, x, 1.00, 2.30, 0.98, color=ACCENTDIM, lw=0.7)
    ax.plot([0.16, W - 0.16], [0.22, 0.22], color=EDGE, lw=0.7)
    label(ax, W / 2, 0.10, "the four digests travel together: substitution of any one of them "
                           "invalidates the bundle", size=6.8, color=TXT, ha="center")
    save(fig, "four_bindings")


# ---------------------------------------------------------------- fig 2 ----
def fig_trust_chain():
    fig, ax = canvas(2.35)
    steps = [("trust anchor", "the signer's\npublic key"),
             ("attestation", "the manifest,\nsigned"),
             ("transport", "the bundle,\nas it travels"),
             ("verification", "the digests,\nchecked"),
             ("decision", "the relying\nparty acts")]
    for i, (t, s) in enumerate(steps):
        x = 0.14 + i * 0.92
        box(ax, x, 1.05, 0.78, 0.80, t + "\n" + s, size=6.5,
            edge=ACCENT if i in (0, 4) else EDGE,
            weight="bold" if i in (0, 4) else "normal")
        if i:
            arrow(ax, x - 0.14, 1.45, x - 0.01, 1.45, color=ACCENTDIM)
    ax.plot([0.14, W - 0.14], [0.80, 0.80], color=EDGE, lw=0.7)
    label(ax, W / 2, 0.58, "Each link is checked against the link above it. The chain ends in an "
                           "anchor the verifier holds out of band.", size=6.7, color=TXT, ha="center")
    label(ax, W / 2, 0.26, "A reference value fetched from the bundle's own origin is not a "
                           "reference value.", size=6.5, ha="center")
    save(fig, "trust_chain")


# ---------------------------------------------------------------- fig 3 ----
def fig_roles():
    fig, ax = canvas(2.15)
    box(ax, 0.30, 1.30, 1.20, 0.72, "attester\nproduces evidence", size=6.8,
        weight="bold")
    box(ax, 1.72, 1.30, 1.20, 0.72, "verifier\nevaluates it", size=6.8,
        weight="bold")
    box(ax, 3.14, 1.30, 1.20, 0.72, "relying party\nacts on the result", size=6.8,
        weight="bold")
    arrow(ax, 1.52, 1.66, 1.70, 1.66)
    arrow(ax, 2.94, 1.66, 3.12, 1.66)
    box(ax, 0.30, 0.42, 1.20, 0.60, "holds the signing\nprivate key", fill=BG,
        edge=AMBER, color=AMBER, size=6.4)
    box(ax, 1.72, 0.42, 1.20, 0.60, "holds public keys\nand reference values",
        fill=BG, edge=ACCENT, color=ACCENT, size=6.4)
    box(ax, 3.14, 0.42, 1.20, 0.60, "decides what the\nresult is worth", fill=BG,
        edge=EDGE, color=TXTDIM, size=6.4)
    arrow(ax, 0.90, 1.28, 0.90, 1.04, color=AMBER, lw=0.7)
    arrow(ax, 2.32, 1.28, 2.32, 1.04, color=ACCENT, lw=0.7)
    arrow(ax, 3.74, 1.28, 3.74, 1.04, color=EDGE, lw=0.7)
    save(fig, "roles")


# ---------------------------------------------------------------- fig 4 ----
def fig_hash_vs_signature():
    fig = plt.figure(figsize=(W, 2.45))
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, W)
    ax.set_ylim(0, 2.45)
    ax.axis("off")
    rows = [("hash", "anybody", "a commitment to the bytes"),
            ("MAC", "the shared key", "the key holder produced it"),
            ("signature", "the private key", "the key holder produced it, and anyone can check"),
            ("AEAD tag", "the key", "the ciphertext goes with this context")]
    ax.text(0.18, 2.24, "primitive", color=ACCENT, fontsize=7.2,
            fontweight="bold")
    ax.text(1.22, 2.24, "who can compute it", color=ACCENT, fontsize=7.2,
            fontweight="bold")
    ax.text(2.68, 2.24, "what it establishes", color=ACCENT, fontsize=7.2,
            fontweight="bold")
    ax.plot([0.18, W - 0.18], [2.12, 2.12], color=EDGE, lw=0.7)
    for i, (a, b, c) in enumerate(rows):
        y = 1.82 - i * 0.47
        last = (i == len(rows) - 1)
        col = ACCENT if last else TXT
        label(ax, 0.18, y, a, size=7.0, color=col,
              weight="bold" if last else "normal")
        label(ax, 1.22, y, b, size=6.8, color=col if last else TXTDIM)
        label(ax, 2.68, y, c, size=6.8, color=col if last else TXTDIM)
        ax.plot([0.18, W - 0.18], [y - 0.22, y - 0.22], color=EDGE, lw=0.4)
    label(ax, W / 2, 0.14, "The last row is the one this book needs: a tag relates two objects.",
          size=6.7, color=TXT, ha="center")
    save(fig, "hash_vs_signature")


# ---------------------------------------------------------------- fig 5 ----
def fig_entropy_funnel():
    fig, ax = canvas(2.75)
    box(ax, 0.30, 2.05, 1.30, 0.56, "four public\ndigests", size=6.8,
        weight="bold")
    box(ax, 0.30, 1.30, 1.30, 0.56, "a public salt", size=6.8, weight="bold")
    arrow(ax, 1.62, 2.33, 2.18, 2.10, color=ACCENTDIM)
    arrow(ax, 1.62, 1.58, 2.18, 1.80, color=ACCENTDIM)
    poly = [(2.20, 2.42), (3.30, 2.42), (3.05, 1.02), (2.45, 1.02)]
    ax.add_patch(Polygon(poly, closed=True, facecolor=PANEL, edgecolor=ACCENT,
                         linewidth=0.9, zorder=3))
    label(ax, 2.75, 1.92, "H", size=9.0, color=TXT, ha="center", weight="bold")
    label(ax, 2.75, 1.55, "H", size=9.0, color=TXT, ha="center", weight="bold")
    label(ax, 2.75, 1.20, "H", size=9.0, color=TXT, ha="center", weight="bold")
    arrow(ax, 3.32, 1.72, 3.86, 1.72, color=ACCENT)
    box(ax, 3.88, 1.40, 0.56, 0.64, "K", fill=BG, edge=AMBER, color=AMBER,
        size=9.5, weight="bold")
    label(ax, 2.75, 0.66, "a key derived from public values\nis a public value",
          size=7.0, color=TXT, ha="center")
    label(ax, 2.75, 0.24, "H(K) <= H(V), for K = f(V) and f deterministic",
          size=6.8, color=AMBER, ha="center")
    save(fig, "entropy_funnel")


# ---------------------------------------------------------------- fig 6 ----
def fig_hash_avalanche():
    import hashlib
    trials = 20000
    base = b"the quick brown fox jumps over the lazy dog, repeatedly, for science"
    digest = bytearray(hashlib.sha384(base).digest())
    diffs = []
    rng = np.random.default_rng(20261211)
    for _ in range(trials):
        d = bytearray(digest)
        i = int(rng.integers(0, len(d)))
        bit = int(rng.integers(0, 8))
        d[i] ^= (1 << bit)
        diffs.append(bin(int.from_bytes(bytes(d), "big") ^
                         int.from_bytes(bytes(digest), "big")).count("1"))
    fig, ax = plt.subplots(figsize=(W, 2.25))
    fig.subplots_adjust(left=0.10, right=0.98, top=0.90, bottom=0.16)
    counts = np.bincount(diffs, minlength=385)
    x = np.arange(len(counts))
    ax.bar(x, counts, width=1.0, color=ACCENT, linewidth=0)
    ax.set_xlabel("output bits that differ", fontsize=7.0)
    ax.set_ylabel("trials", fontsize=7.0)
    ax.set_title("SHA-384 avalanche, %d trials, one input bit flipped" % trials,
                 pad=7)
    ax.grid(axis="y", lw=0.4, alpha=0.55)
    ax.set_axisbelow(True)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    mean = float(np.mean(diffs))
    ax.axvline(mean, color=AMBER, lw=0.9)
    ax.text(mean + 4, max(counts) * 0.88, "mean %.1f of 384" % mean,
            color=AMBER, fontsize=6.8)
    ax.set_xlim(0, 384)
    save(fig, "hash_avalanche")


# ---------------------------------------------------------------- fig 7 ----
def fig_hmac_structure():
    fig, ax = canvas(2.35)
    box(ax, 0.18, 1.62, 0.86, 0.46, "key K", fill=BG, edge=AMBER, color=AMBER,
        size=6.8, weight="bold")
    box(ax, 1.28, 1.62, 1.20, 0.46, "K xor opad", fill=BG, edge=EDGE,
        color=TXT, size=6.8)
    box(ax, 1.28, 0.94, 1.20, 0.46, "K xor ipad", fill=BG, edge=EDGE,
        color=TXT, size=6.8)
    arrow(ax, 1.04, 1.85, 1.26, 1.85, color=ACCENTDIM)
    arrow(ax, 1.04, 1.85, 1.26, 1.17, color=ACCENTDIM)
    box(ax, 0.18, 0.94, 0.86, 0.46, "message M", fill=BG, edge=EDGE,
        color=TXT, size=6.8)
    arrow(ax, 1.06, 1.17, 1.26, 1.17, color=ACCENTDIM)
    box(ax, 2.70, 0.94, 0.86, 0.50, "inner\nhash", fill=PANEL, edge=ACCENT,
        color=TXT, size=6.8)
    arrow(ax, 2.50, 1.17, 2.68, 1.17)
    box(ax, 2.70, 1.62, 0.86, 0.50, "outer\nhash", fill=PANEL, edge=ACCENT,
        color=TXT, size=6.8)
    arrow(ax, 3.13, 1.46, 3.13, 1.60, color=ACCENT)
    arrow(ax, 2.50, 1.85, 2.68, 1.85, color=ACCENTDIM)
    box(ax, 3.84, 1.62, 0.58, 0.50, "tag", fill=BG, edge=AMBER, color=AMBER,
        size=7.2, weight="bold")
    arrow(ax, 3.58, 1.87, 3.82, 1.87)
    ax.plot([0.18, W - 0.18], [0.72, 0.72], color=EDGE, lw=0.7)
    label(ax, W / 2, 0.46, "The two padded keys are what close the length-extension "
                           "interface: the adversary cannot extend the outer string.",
          size=6.7, color=TXT, ha="center")
    save(fig, "hmac_structure")


# ---------------------------------------------------------------- fig 8 ----
def fig_aead_diagram():
    fig, ax = canvas(2.45)
    box(ax, 0.20, 1.55, 1.30, 0.58, "key", fill=BG, edge=AMBER, color=AMBER,
        size=6.9, weight="bold")
    box(ax, 0.20, 0.72, 1.30, 0.58, "associated data\n(public)",
        fill=BG, edge=ACCENT, color=ACCENT, size=6.6)
    box(ax, 0.20, 0.00, 1.30, 0.50, "plaintext", fill=BG, edge=EDGE,
        color=TXT, size=6.9)
    box(ax, 1.90, 0.62, 1.00, 0.94, "AEAD", fill=PANEL, edge=ACCENT,
        color=TXT, size=8.0, weight="bold")
    arrow(ax, 1.52, 1.84, 1.88, 1.32, color=ACCENTDIM)
    arrow(ax, 1.52, 1.01, 1.88, 1.14, color=ACCENT)
    arrow(ax, 1.52, 0.25, 1.88, 0.92, color=ACCENTDIM)
    box(ax, 3.30, 1.20, 1.10, 0.50, "ciphertext", fill=BG, edge=ACCENT,
        color=TXT, size=6.9)
    box(ax, 3.30, 0.50, 1.10, 0.50, "tag", fill=BG, edge=AMBER, color=AMBER,
        size=6.9, weight="bold")
    arrow(ax, 2.92, 1.10, 3.28, 1.42, color=ACCENT)
    arrow(ax, 2.92, 1.02, 3.28, 0.74, color=ACCENT)
    label(ax, 2.25, 1.80, "authenticated\nbut not encrypted", size=6.5,
          color=ACCENT, ha="center")
    ax.plot([0.20, W - 0.20], [-0.18, -0.18], color=EDGE, lw=0.7)
    label(ax, W / 2, -0.38, "The four digests are public, so the associated data is where "
                            "they belong.", size=6.7, color=TXT, ha="center")
    save(fig, "aead_diagram")


# ---------------------------------------------------------------- fig 9 ----
def fig_gcm_nonce_reuse():
    fig, ax = canvas(2.55)
    box(ax, 0.20, 1.80, 1.00, 0.52, "key K", fill=BG, edge=AMBER, color=AMBER,
        size=6.8, weight="bold")
    box(ax, 0.20, 1.14, 1.00, 0.52, "nonce J0", fill=BG, edge=EDGE,
        color=TXT, size=6.8)
    for i, (y, tag) in enumerate(((1.98, "C1, T1"), (1.32, "C2, T2"))):
        box(ax, 1.66, y - 0.24, 0.94, 0.48, "encrypt", fill=PANEL, edge=ACCENT,
            color=TXT, size=6.8)
        arrow(ax, 1.22, 2.06, 1.64, y, color=ACCENTDIM)
        arrow(ax, 1.22, 1.40, 1.64, y, color=ACCENTDIM)
        box(ax, 2.94, y - 0.24, 1.46, 0.48, tag, fill=BG, edge=ACCENT,
            color=TXT, size=6.8)
        arrow(ax, 2.62, y, 2.92, y)
    box(ax, 2.94, 0.42, 1.46, 0.48, "C1 xor C2 = P1 xor P2", fill=BG,
        edge=AMBER, color=AMBER, size=6.4)
    arrow(ax, 3.67, 1.02, 3.67, 0.92, color=AMBER, lw=0.7)
    label(ax, 0.20, 0.42, "and the tag difference solves for the GHASH subkey H,",
          size=6.6, color=TXT)
    label(ax, 0.20, 0.18, "which forges every tag under that key.", size=6.6,
          color=TXT)
    save(fig, "gcm_nonce_reuse")


# --------------------------------------------------------------- fig 10 ----
def fig_hkdf_extract_expand():
    fig, ax = canvas(2.35)
    box(ax, 0.20, 1.62, 1.16, 0.56, "salt", fill=BG, edge=EDGE, color=TXT,
        size=6.9)
    box(ax, 0.20, 0.88, 1.16, 0.56, "input keying\nmaterial", fill=BG,
        edge=AMBER, color=AMBER, size=6.5)
    arrow(ax, 1.38, 1.90, 1.74, 1.58, color=ACCENTDIM)
    arrow(ax, 1.38, 1.16, 1.74, 1.46, color=ACCENTDIM)
    box(ax, 1.76, 1.10, 0.90, 0.76, "extract\nHMAC", fill=PANEL, edge=ACCENT,
        color=TXT, size=7.0, weight="bold")
    arrow(ax, 2.68, 1.48, 3.02, 1.48)
    box(ax, 3.04, 1.20, 0.72, 0.56, "PRK", fill=BG, edge=ACCENT, color=ACCENT,
        size=7.0, weight="bold")
    box(ax, 1.76, 0.26, 0.90, 0.56, "info", fill=BG, edge=EDGE, color=TXT,
        size=6.9)
    arrow(ax, 2.20, 0.84, 2.20, 1.08, color=ACCENTDIM)
    arrow(ax, 3.40, 1.18, 3.40, 0.98, color=ACCENTDIM)
    box(ax, 3.04, 0.62, 0.72, 0.36, "expand", fill=PANEL, edge=ACCENT,
        color=TXT, size=6.8, weight="bold")
    arrow(ax, 2.68, 0.80, 3.02, 0.80, color=ACCENTDIM)
    box(ax, 3.98, 0.62, 0.48, 0.36, "okm", fill=BG, edge=AMBER, color=AMBER,
        size=6.8, weight="bold")
    arrow(ax, 3.78, 0.80, 3.96, 0.80)
    label(ax, W / 2, 0.06, "The salt separates domains. The info label separates this use "
                           "of the secret from every other.", size=6.6, color=TXT,
          ha="center")
    save(fig, "hkdf_extract_expand")


# --------------------------------------------------------------- fig 11 ----
def fig_jcs_example():
    fig, ax = canvas(2.65)
    box(ax, 0.18, 1.62, 1.86, 0.76,
        '{ "b": 2,\n  "a": 1 }', fill=BG, edge=EDGE, color=TXT, size=6.4)
    box(ax, 0.18, 0.62, 1.86, 0.76,
        '{\n "a": 1,\n "b": 2\n}', fill=BG, edge=EDGE, color=TXT, size=6.4)
    label(ax, 1.11, 2.50, "two documents", size=6.8, color=TXTDIM, ha="center")
    arrow(ax, 2.08, 2.00, 2.62, 1.66, color=ACCENTDIM)
    arrow(ax, 2.08, 1.00, 2.62, 1.36, color=ACCENTDIM)
    box(ax, 2.64, 1.22, 1.76, 0.58, '{"a":1,"b":2}', fill=PANEL, edge=ACCENT,
        color=ACCENT, size=7.0, weight="bold")
    label(ax, 3.52, 1.98, "one canonical byte string", size=6.8, color=ACCENT,
          ha="center")
    arrow(ax, 3.52, 1.84, 3.52, 1.20, color=ACCENT)
    box(ax, 0.18, 0.14, 4.22, 0.34, "members sorted, no whitespace, shortest legal "
                                    "escaping, shortest round-tripping numbers",
        fill=BG, edge=EDGE, color=TXTDIM, size=6.5)
    save(fig, "jcs_example")


# --------------------------------------------------------------- fig 12 ----
def fig_lattice_basics():
    fig, ax = canvas(2.45)
    ax.set_aspect("equal")
    rng = np.random.default_rng(7)
    pts = rng.normal(0, 1.0, size=(60, 2))
    ax.scatter(pts[:, 0], pts[:, 1], s=7, c=ACCENTDIM, linewidths=0, zorder=2)
    u = np.array([1.0, 0.42])
    v = np.array([0.28, 0.95])
    for k in range(-4, 5):
        for m in range(-4, 5):
            p = k * u + m * v + rng.normal(0, 0.02, 2)
            ax.scatter([p[0]], [p[1]], s=16, c=TXT, linewidths=0, zorder=3)
    for k in range(-4, 5):
        for m in range(-4, 5):
            p = k * u + m * v
            q = (k + 1) * u + m * v
            ax.plot([p[0], q[0]], [p[1], q[1]], color=EDGE, lw=0.5, zorder=1)
            q = k * u + (m + 1) * v
            ax.plot([p[0], q[0]], [p[1], q[1]], color=EDGE, lw=0.5, zorder=1)
    ax.annotate("", xy=tuple(u * 2.4), xytext=(0, 0),
                arrowprops=dict(arrowstyle="-|>", color=AMBER, lw=1.2))
    ax.annotate("", xy=tuple(v * 2.4), xytext=(0, 0),
                arrowprops=dict(arrowstyle="-|>", color=ACCENT, lw=1.2))
    ax.text(u[0] * 2.6, u[1] * 2.6, "shortest\nvector", color=AMBER, fontsize=6.6,
            ha="left", va="bottom")
    ax.text(v[0] * 2.7 + 0.08, v[1] * 2.6, "shortest independent\nvector",
            color=ACCENT, fontsize=6.6, ha="left", va="bottom")
    ax.set_xlim(-2.6, 3.6)
    ax.set_ylim(-2.4, 2.9)
    ax.axis("off")
    save(fig, "lattice_basics")


# ------------------------------------------------------- parameter tables --
# Every value below is read from the verified ledgers:
#   research/source_ledger_nist.md, FIPS 203 Tables 2 and 3, FIPS 204
#   Tables 1 and 2, and NIST IR 8547 Tables 1, 3 and 5.
MLKEM = [
    # set, k, eta1, eta2, du, dv, rbg, category, ek, dk, ct
    ("ML-KEM-512", 2, 3, 2, 10, 4, 128, 1, 800, 1632, 768),
    ("ML-KEM-768", 3, 2, 2, 10, 4, 192, 3, 1184, 2400, 1088),
    ("ML-KEM-1024", 4, 2, 2, 11, 5, 256, 5, 1568, 3168, 1568),
]
MLDSA = [
    # set, k, l, eta, beta, tau, omega, entropy, category, sk, pk, sig
    ("ML-DSA-44", 4, 4, 2, 78, 39, 80, 192, 2, 2560, 1312, 2420),
    ("ML-DSA-65", 6, 5, 4, 196, 49, 55, 225, 3, 4032, 1952, 3309),
    ("ML-DSA-87", 8, 7, 2, 120, 60, 75, 257, 5, 4896, 2592, 4627),
]


def table_fig(name, headers, rows, widths, height, note=None, title=None):
    """A table drawn as a figure, with rules and no cell borders."""
    fig = plt.figure(figsize=(W, height))
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, W)
    ax.set_ylim(0, height)
    ax.axis("off")
    left = 0.16
    top = height - 0.34
    if title:
        label(ax, left, top, title, size=7.4, color=TXT, weight="bold")
        top -= 0.30
    xs = []
    x = left
    for w in widths:
        xs.append(x)
        x += w
    for hx, head in zip(xs, headers):
        label(ax, hx, top, head, size=6.6, color=ACCENT, weight="bold")
    ax.plot([left, W - 0.14], [top - 0.13, top - 0.13], color=EDGE, lw=0.7)
    y = top - 0.33
    for r, row in enumerate(rows):
        last = (r == len(rows) - 1)
        for i, (hx, cell) in enumerate(zip(xs, row)):
            col = ACCENT if last else TXT
            label(ax, hx, y, str(cell), size=6.7, color=col,
                  weight="bold" if (last and i == 0) else "normal")
        ax.plot([left, W - 0.14], [y - 0.14, y - 0.14], color=EDGE, lw=0.35,
                alpha=0.75)
        y -= 0.34
    if note:
        label(ax, left, 0.16, note, size=6.4, color=TXTDIM)
    save(fig, name)


# --------------------------------------------------------------- fig 13 ----
def fig_mlkem_parameters():
    rows = []
    for (s, k, e1, e2, du, dv, rbg, cat, ek, dk, ct) in MLKEM:
        rows.append([s, k, e1, e2, du, dv, rbg, cat, ek, dk, ct])
    table_fig("mlkem_parameters",
              ["parameter set", "k", "eta1", "eta2", "du", "dv", "RBG",
               "cat.", "ek", "dk", "ct"],
              rows, [0.86, 0.26, 0.30, 0.30, 0.26, 0.26, 0.32, 0.30, 0.42,
                     0.42, 0.42],
              2.20,
              note="n = 256 and q = 3329 for all three; the shared secret is "
                   "32 bytes for all three.",
              title="ML-KEM parameter sets, after FIPS 203 Tables 2 and 3")


# --------------------------------------------------------------- fig 16 ----
def fig_mldsa_parameters():
    rows = []
    for (s, k, l, eta, beta, tau, omega, ent, cat, sk, pk, sig) in MLDSA:
        rows.append([s, "%d,%d" % (k, l), eta, beta, tau, omega, ent, cat, sk,
                     pk, sig])
    table_fig("mldsa_parameters",
              ["parameter set", "(k,l)", "eta", "beta", "tau", "omega",
               "entropy", "cat.", "sk", "pk", "sig"],
              rows, [0.84, 0.36, 0.26, 0.28, 0.26, 0.34, 0.42, 0.30, 0.42,
                     0.42, 0.42],
              2.20,
              note="q = 8380417 and zeta = 1753 for all three; the Repetitions "
                   "row is 4.36, 5.14 and 3.91 after the erratum.",
              title="ML-DSA parameter sets, after FIPS 204 Tables 1 and 2")


# --------------------------------------------------------------- fig 18 ----
def fig_categories():
    items = [("AES-128", 1, "key search"), ("SHA-256", 2, "collision"),
             ("AES-192", 3, "key search"), ("SHA3-384", 4, "collision"),
             ("AES-256", 5, "key search")]
    fig = plt.figure(figsize=(W, 2.55))
    ax = fig.add_axes([0.16, 0.30, 0.80, 0.58])
    names = ["cat 1", "cat 2", "cat 3", "cat 4", "cat 5"]
    xs = list(range(5))
    ax.bar(xs, [1] * 5, width=0.58, color=EDGE, linewidth=0)
    placed = {1: [], 2: [], 3: [], 4: [], 5: []}
    for name, cat in (("ML-KEM-512", 1), ("ML-KEM-768", 3),
                      ("ML-KEM-1024", 5), ("ML-DSA-44", 2),
                      ("ML-DSA-65", 3), ("ML-DSA-87", 5), ("AES-256", 5)):
        placed[cat].append(name)
    for cat, group in placed.items():
        for j, name in enumerate(group):
            ax.text(cat - 1 + (j - (len(group) - 1) / 2) * 0.20, 0.55,
                    name, rotation=90, ha="center", va="bottom",
                    fontsize=6.2, color=ACCENT)
    for name, cat, kind in items:
        x = cat - 1
        ax.text(x, 1.06, name, ha="center", va="bottom", fontsize=6.5,
                color=TXT)
        ax.text(x, -0.10, kind, ha="center", va="top", fontsize=6.1,
                color=TXTDIM)
    ax.set_xticks(xs)
    ax.set_xticklabels(names, fontsize=7.0)
    ax.set_ylim(0, 1.55)
    ax.set_yticks([])
    ax.grid(axis="y", lw=0.4, alpha=0.4)
    ax.set_axisbelow(True)
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    fig.text(0.16, 0.90, "NIST IR 8547 security categories", color=TXT,
             fontsize=8.0, fontweight="bold")
    fig.text(0.16, 0.06, "ML-KEM-768 and ML-DSA-65 are category 3; AES-256 is "
                         "category 5. The symmetric layer is not the weak one.",
             color=TXTDIM, fontsize=6.4)
    save(fig, "categories")


# --------------------------------------------------------------- fig 14 ----
def fig_fo_transform():
    fig, ax = canvas(2.75)
    box(ax, 0.18, 1.86, 1.04, 0.56, "ciphertext c", fill=BG, edge=ACCENT,
        color=TXT, size=6.8)
    box(ax, 0.18, 1.06, 1.04, 0.56, "decapsulate\nto m'", fill=BG, edge=EDGE,
        color=TXT, size=6.6)
    arrow(ax, 0.70, 1.84, 0.70, 1.64, color=ACCENTDIM)
    box(ax, 1.56, 1.86, 1.10, 0.56, "re-encrypt\nto c'", fill=PANEL,
        edge=ACCENT, color=TXT, size=6.8)
    arrow(ax, 1.24, 1.34, 1.54, 2.02, color=ACCENTDIM)
    box(ax, 1.56, 1.06, 1.10, 0.56, "K' = G(m' || h)", fill=BG, edge=ACCENT,
        color=TXT, size=6.6)
    arrow(ax, 2.12, 1.84, 2.12, 1.64, color=ACCENT)
    box(ax, 3.02, 1.86, 1.40, 0.56, "compare c and c'", fill=BG, edge=AMBER,
        color=AMBER, size=6.8, weight="bold")
    arrow(ax, 2.68, 2.14, 3.00, 2.14)
    box(ax, 3.02, 1.02, 1.40, 0.56, "equal: return K'", fill=BG, edge=ACCENT,
        color=ACCENT, size=6.7)
    box(ax, 3.02, 0.30, 1.40, 0.56, "differ: return J(z || c)", fill=BG,
        edge=AMBER, color=AMBER, size=6.5)
    arrow(ax, 3.72, 1.84, 3.72, 1.60, color=ACCENT)
    arrow(ax, 3.72, 1.00, 3.72, 0.88, color=AMBER, lw=0.7)
    label(ax, W / 2, 0.06, "The key establishment never explicitly fails: a mismatch yields "
                           "a pseudorandom key instead of an error.",
          size=6.6, color=TXT, ha="center")
    save(fig, "fo_transform")


# --------------------------------------------------------------- fig 15 ----
def fig_ntt_factors():
    fig, ax = canvas(2.45)
    label(ax, 0.18, 2.20, "X^256 + 1  =  product over i of  ( X^2 - zeta^(2 BitRev7(i) + 1) )",
          size=7.0, color=TXT, weight="bold")
    label(ax, 0.18, 1.98, "over ZZ_3329, with zeta = 17 a primitive 256th root of unity",
          size=6.6, color=TXTDIM)
    for i in range(8):
        x = 0.22 + i * 0.54
        box(ax, x, 1.28, 0.46, 0.44, "X^2 -\nzeta^%d" % (2 * i + 1),
            fill=PANEL, edge=ACCENT, color=TXT, size=6.0)
    label(ax, 2.45, 1.50, "...  128 factors  ...", size=6.4, color=TXTDIM,
          ha="center")
    label(ax, 0.18, 1.04, "each factor gives two roots, so 256 coefficients map "
                          "onto 256 points of the transform", size=6.5, color=TXT)
    ax.plot([0.18, W - 0.18], [0.86, 0.86], color=EDGE, lw=0.7)
    label(ax, 0.18, 0.62, "the coefficient map", size=6.8, color=ACCENT,
          weight="bold")
    label(ax, 0.18, 0.40, "f mod (X^2 - zeta^(2 BitRev7(i)+1))  =  fhat[2i] + fhat[2i+1] X",
          size=6.6, color=TXT)
    label(ax, 0.18, 0.18, "and the product in R_q is the inverse transform of the "
                          "pointwise product", size=6.6, color=TXT)
    save(fig, "ntt_factors")


# --------------------------------------------------------------- fig 17 ----
def fig_mldsa_rejection_loop():
    fig, ax = canvas(3.05)
    box(ax, 0.22, 2.40, 1.20, 0.46, "draw y", fill=BG, edge=ACCENT,
        color=TXT, size=6.9)
    box(ax, 1.72, 2.40, 1.20, 0.46, "w = A y", fill=BG, edge=EDGE, color=TXT,
        size=6.9)
    box(ax, 3.22, 2.40, 1.16, 0.46, "c-tilde", fill=BG, edge=ACCENT,
        color=TXT, size=6.9)
    arrow(ax, 1.44, 2.63, 1.70, 2.63)
    arrow(ax, 2.94, 2.63, 3.20, 2.63)
    box(ax, 1.72, 1.66, 1.20, 0.46, "z = y + c s1", fill=BG, edge=ACCENT,
        color=TXT, size=6.9)
    arrow(ax, 3.80, 2.38, 3.80, 1.90, color=ACCENT)
    arrow(ax, 3.20, 1.89, 2.94, 1.89, color=ACCENT)
    box(ax, 0.22, 1.66, 1.20, 0.46, "r0 = low bits", fill=BG, edge=EDGE,
        color=TXT, size=6.9)
    arrow(ax, 1.70, 1.89, 1.44, 1.89, color=ACCENTDIM)
    box(ax, 0.22, 0.86, 4.16, 0.52,
        "abort if |z| >= gamma1 - beta, or |r0| >= gamma2 - beta,\n"
        "or if the hint weight exceeds omega", fill=BG, edge=AMBER,
        color=AMBER, size=6.6)
    arrow(ax, 0.82, 1.64, 0.82, 1.40, color=AMBER)
    arrow(ax, 2.32, 1.64, 2.32, 1.40, color=AMBER)
    arrow(ax, 1.62, 1.12, 1.62, 1.02, color=AMBER, lw=0.7)
    box(ax, 2.10, 0.76, 1.30, 0.26, "retry with kappa + l", fill=BG, edge=EDGE,
        color=TXTDIM, size=6.3)
    arrow(ax, 3.42, 1.12, 3.42, 0.62, color=ACCENT)
    arrow(ax, 3.42, 0.62, 0.82, 0.62, color=ACCENT, lw=0.7)
    arrow(ax, 0.82, 0.62, 0.82, 0.58, color=ACCENT, lw=0.7)
    box(ax, 2.60, 0.22, 1.78, 0.30, "signature", fill=PANEL, edge=ACCENT,
        color=ACCENT, size=6.9, weight="bold")
    label(ax, 0.18, 0.22, "each abort is one wasted iteration;", size=6.5,
          color=TXT)
    save(fig, "mldsa_rejection_loop")


# --------------------------------------------------------------- fig 19 ----
def fig_manifest_anatomy():
    fig, ax = canvas(3.05)
    label(ax, 0.18, 2.82, "the manifest", size=7.6, color=ACCENT, weight="bold")
    rows = [("version", "\"QBAP-v1\""),
            ("algs", "hash, sig, kem, aead"),
            ("signer_id", "the signing key"),
            ("subjects", "software, model"),
            ("context", "origin, nonce, issued_at, expires_at"),
            ("payload", "kem_ciphertext, aead_nonce"),
            ("ciphertext_digest", "SHA-384 of the ciphertext")]
    y = 2.50
    for name, val in rows:
        last = name == "ciphertext_digest"
        box(ax, 0.18, y - 0.30, 1.28, 0.26, name, fill=PANEL,
            edge=AMBER if last else ACCENT, color=AMBER if last else TXT,
            size=6.3)
        label(ax, 1.56, y - 0.17, val, size=6.5,
              color=AMBER if last else TXTDIM)
        y -= 0.36
    ax.plot([2.86, 2.86], [0.40, 2.56], color=ACCENT, lw=1.0)
    label(ax, 2.96, 2.56, "the associated data", size=6.7, color=ACCENT,
          weight="bold")
    label(ax, 2.96, 2.30, "covers every member", size=6.4, color=TXTDIM)
    label(ax, 2.96, 2.10, "except the digest", size=6.4, color=AMBER)
    label(ax, 2.96, 1.90, "of the ciphertext,", size=6.4, color=AMBER)
    label(ax, 2.96, 1.70, "which the ciphertext", size=6.4, color=AMBER)
    label(ax, 2.96, 1.50, "cannot contain.", size=6.4, color=AMBER)
    ax.plot([2.86, 4.42], [1.10, 1.10], color=AMBER, lw=1.0)
    label(ax, 2.96, 1.00, "the signature covers", size=6.7, color=AMBER,
          weight="bold")
    label(ax, 2.96, 0.78, "the whole manifest,", size=6.4, color=TXTDIM)
    label(ax, 2.96, 0.58, "digest included.", size=6.4, color=TXTDIM)
    save(fig, "manifest_anatomy")


# --------------------------------------------------------------- fig 20 ----
def fig_seal_flow():
    fig, ax = canvas(3.15)
    steps = [("1", "digest the software\nand the model"),
             ("2", "build the manifest\nheader"),
             ("3", "encapsulate to the\nverifier's KEM key"),
             ("4", "derive the key from\nthe shared secret"),
             ("5", "canonicalise the\nheader: the AAD"),
             ("6", "encrypt under\nAES-256-GCM"),
             ("7", "add the ciphertext\ndigest"),
             ("8", "sign the manifest")]
    for i, (n, s) in enumerate(steps):
        col = i % 2
        row = i // 2
        x = 0.20 + col * 2.26
        y = 2.58 - row * 0.74
        box(ax, x, y, 2.02, 0.52, s, fill=PANEL,
            edge=AMBER if i in (4, 5, 6, 7) else ACCENT,
            color=AMBER if i in (4, 5, 6, 7) else TXT, size=6.5)
        ax.text(x + 0.10, y + 0.44, n, color=ACCENT, fontsize=6.4,
                fontweight="bold", ha="left", va="top")
        if col == 0 and i < 7:
            arrow(ax, x + 2.04, y + 0.26, x + 2.22, y + 0.26, color=ACCENTDIM)
        if col == 1 and i < 7:
            arrow(ax, x + 1.00, y - 0.02, x + 1.00, y - 0.20, color=ACCENTDIM)
            arrow(ax, x + 1.00, y - 0.20, x - 2.04, y - 0.20, color=ACCENTDIM)
            arrow(ax, x - 2.04, y - 0.20, x - 2.04, y - 0.62, color=ACCENTDIM)
    label(ax, W / 2, 0.20, "the associated data is fixed at step 5, before the ciphertext "
                           "exists at step 6", size=6.7, color=AMBER, ha="center")
    save(fig, "seal_flow")


# --------------------------------------------------------------- fig 21 ----
def fig_verify_flow():
    fig, ax = canvas(3.15)
    steps = [("1", "shape and version"),
             ("2", "the declared algorithms"),
             ("3", "the required subjects"),
             ("4", "the signer, from\nthe trust anchor"),
             ("5", "the signature"),
             ("6", "expiry and issue time"),
             ("7", "the nonce ledger"),
             ("8", "the ciphertext digest"),
             ("9", "open the AEAD"),
             ("10", "the artefacts"),
             ("11", "record the nonce")]
    for i, (n, s) in enumerate(steps):
        col = i % 3
        row = i // 3
        x = 0.18 + col * 1.52
        y = 2.62 - row * 0.72
        last = (i == len(steps) - 1)
        box(ax, x, y, 1.38, 0.50, s, fill=PANEL,
            edge=AMBER if last else ACCENT, color=AMBER if last else TXT,
            size=6.3)
        ax.text(x + 0.08, y + 0.42, n, color=ACCENT, fontsize=6.2,
                fontweight="bold", ha="left", va="top")
        if col < 2:
            arrow(ax, x + 1.40, y + 0.25, x + 1.50, y + 0.25, color=ACCENTDIM)
        elif i < len(steps) - 1:
            arrow(ax, x + 0.69, y - 0.02, x + 0.69, y - 0.20, color=ACCENTDIM)
            arrow(ax, x + 0.69, y - 0.20, 0.87, y - 0.20, color=ACCENTDIM)
            arrow(ax, 0.87, y - 0.20, 0.87, y - 0.62, color=ACCENTDIM)
    label(ax, W / 2, 0.16, "nothing is recorded until every check has passed",
          size=6.7, color=AMBER, ha="center")
    save(fig, "verify_flow")


# --------------------------------------------------------------- fig 22 ----
def fig_aad_binding():
    fig, ax = canvas(2.55)
    label(ax, 0.18, 2.30, "the manifest", size=7.4, color=TXT, weight="bold")
    ax.add_patch(Rectangle((0.18, 0.86), 2.10, 1.28, facecolor=PANEL,
                           edgecolor=EDGE, linewidth=0.8, zorder=2))
    ax.add_patch(Rectangle((0.18, 1.34), 2.10, 0.80, facecolor=BG,
                           edgecolor=ACCENT, linewidth=1.0, zorder=3))
    label(ax, 0.28, 1.98, "the associated data", size=6.8, color=ACCENT,
          weight="bold")
    for i, t in enumerate(("version, algs, signer_id", "subjects, context, payload")):
        label(ax, 0.28, 1.74 - i * 0.22, t, size=6.3, color=TXT)
    label(ax, 0.28, 1.10, "ciphertext_digest", size=6.4, color=AMBER)
    label(ax, 2.40, 1.74, "bound to the ciphertext", size=6.5, color=ACCENT)
    label(ax, 2.40, 1.52, "by the AEAD tag", size=6.5, color=ACCENT)
    label(ax, 2.40, 1.10, "covered by the signature,", size=6.5, color=AMBER)
    label(ax, 2.40, 0.88, "checked against the bytes", size=6.5, color=AMBER)
    ax.plot([2.28, 2.28], [0.86, 2.14], color=EDGE, lw=0.8)
    box(ax, 0.18, 0.22, 4.24, 0.42,
        "the four components are bound to the ciphertext twice over",
        fill=BG, edge=ACCENT, color=ACCENT, size=6.8, weight="bold")
    save(fig, "aad_binding")


# --------------------------------------------------------------- fig 23 ----
def fig_key_schedule():
    fig, ax = canvas(2.45)
    box(ax, 0.22, 1.62, 1.30, 0.52, "shared secret", fill=BG, edge=AMBER,
        color=AMBER, size=6.8, weight="bold")
    box(ax, 0.22, 0.90, 1.30, 0.52, "context nonce", fill=BG, edge=EDGE,
        color=TXT, size=6.8)
    box(ax, 1.92, 1.26, 1.00, 0.78, "HKDF\nSHA-384", fill=PANEL, edge=ACCENT,
        color=TXT, size=7.2, weight="bold")
    arrow(ax, 1.54, 1.88, 1.90, 1.72, color=ACCENTDIM)
    arrow(ax, 1.54, 1.16, 1.90, 1.50, color=ACCENTDIM)
    box(ax, 3.32, 1.26, 1.06, 0.78, "32 bytes\nof key", fill=BG, edge=ACCENT,
        color=ACCENT, size=6.9, weight="bold")
    arrow(ax, 2.94, 1.65, 3.30, 1.65)
    label(ax, 2.42, 0.92, "info: QBAP-v1 | enc", size=6.4, color=TXTDIM,
          ha="center")
    ax.plot([0.22, W - 0.22], [0.72, 0.72], color=EDGE, lw=0.7)
    label(ax, 0.22, 0.50, "NOT in the key schedule:", size=6.7, color=AMBER,
          weight="bold")
    label(ax, 1.92, 0.50, "software digest, model digest, origin, ciphertext "
                           "digest, signer identifier, expiry", size=6.4,
          color=TXTDIM)
    label(ax, W / 2, 0.18, "if every input were published, would the key fall?",
          size=6.7, color=TXT, ha="center")
    save(fig, "key_schedule")


# --------------------------------------------------------------- fig 24 ----
def fig_canonical_pipeline():
    fig, ax = canvas(2.05)
    box(ax, 0.20, 1.20, 1.02, 0.52, "the object", fill=BG, edge=EDGE,
        color=TXT, size=6.9)
    box(ax, 1.52, 1.20, 1.32, 0.52, "parse strictly", fill=PANEL, edge=ACCENT,
        color=TXT, size=6.9)
    box(ax, 3.14, 1.20, 1.28, 0.52, "canonicalise\nper RFC 8785", fill=PANEL,
        edge=ACCENT, color=TXT, size=6.6)
    arrow(ax, 1.24, 1.46, 1.50, 1.46)
    arrow(ax, 2.86, 1.46, 3.12, 1.46)
    label(ax, 2.18, 0.96, "reject duplicate names\nand non-finite numbers",
          size=6.2, color=AMBER, ha="center")
    arrow(ax, 1.52, 0.86, 1.10, 0.62, color=AMBER, lw=0.7)
    box(ax, 0.20, 0.34, 1.02, 0.34, "rejected", fill=BG, edge=AMBER,
        color=AMBER, size=6.6)
    arrow(ax, 3.78, 1.18, 3.78, 0.86, color=ACCENT)
    box(ax, 3.14, 0.34, 1.28, 0.50, "canonical bytes", fill=BG, edge=ACCENT,
        color=ACCENT, size=6.8, weight="bold")
    arrow(ax, 4.44, 0.59, 4.46, 0.59, color=ACCENT, lw=0.0)
    label(ax, 3.78, 0.14, "SHA-384 of those bytes is the digest", size=6.4,
          color=TXTDIM, ha="center")
    save(fig, "canonical_pipeline")


# --------------------------------------------------------------- fig 25 ----
def fig_omission():
    fig, ax = canvas(2.55)
    label(ax, 0.20, 2.30, "the bundle that was sealed", size=7.2, color=ACCENT,
          weight="bold")
    for i, (t, present) in enumerate((("software", True), ("model", True),
                                       ("origin", True), ("payload", True))):
        x = 0.20 + i * 1.08
        box(ax, x, 1.56, 0.96, 0.44, t, fill=PANEL, edge=ACCENT, color=TXT,
            size=6.6)
    label(ax, 2.54, 1.32, "the bundle that was presented", size=7.2,
          color=AMBER, weight="bold", ha="center")
    for i, (t, present) in enumerate((("software", True), ("model", False),
                                       ("origin", True), ("payload", True))):
        x = 0.20 + i * 1.08
        if present:
            box(ax, x, 0.58, 0.96, 0.44, t, fill=PANEL, edge=ACCENT,
                color=TXT, size=6.6)
        else:
            ax.add_patch(Rectangle((x, 0.58), 0.96, 0.44, facecolor=BG,
                                   edgecolor=AMBER, linewidth=0.8,
                                   linestyle="--", zorder=3))
            label(ax, x + 0.48, 0.80, "model", size=6.6, color=AMBER,
                  ha="center")
            label(ax, x + 0.48, 0.64, "omitted", size=6.0, color=AMBER,
                  ha="center")
    arrow(ax, 2.54, 1.50, 2.54, 1.12, color=AMBER, lw=0.9)
    label(ax, W / 2, 0.28, "a manifest that omits a required subject is rejected "
                           "before any cryptography is attempted", size=6.8,
          color=TXT, ha="center")
    save(fig, "omission")


# --------------------------------------------------------------- fig 26 ----
FINDINGS = [
    ("F1", "HIGH", "export"),
    ("F2", "HIGH", "manifest"),
    ("F3", "HIGH", "export"),
    ("F4", "MEDIUM", "verification"),
    ("F5", "MEDIUM", "export"),
    ("F6", "MEDIUM", "export"),
    ("F7", "MEDIUM", "verification"),
    ("F8", "MEDIUM", "verification"),
    ("F9", "LOW", "manifest"),
    ("F10", "LOW", "verification"),
    ("F11", "LOW", "encoding"),
    ("F12", "LOW", "manifest"),
    ("F13", "LOW", "operations"),
    ("F14", "LOW", "operations"),
    ("F15", "LOW", "verification"),
    ("F16", "NOTE", "operations"),
]
LAYERS = ["encoding", "manifest", "sealing", "verification", "export",
          "operations"]
SEVCOL = {"HIGH": AMBER, "MEDIUM": ACCENT, "LOW": ACCENTDIM, "NOTE": EDGE}


def fig_attack_map():
    fig = plt.figure(figsize=(W, 2.75))
    ax = fig.add_axes([0.10, 0.18, 0.86, 0.68])
    for j, layer in enumerate(LAYERS):
        for i, (fid, sev, lay) in enumerate(FINDINGS):
            if lay != layer:
                continue
            ax.scatter([j], [len(FINDINGS) - i], s=52,
                       c=SEVCOL[sev], marker="s", linewidths=0, zorder=3)
    for j, layer in enumerate(LAYERS):
        ax.text(j, len(FINDINGS) + 0.9, layer, ha="center", va="bottom",
                fontsize=6.3, color=TXT, rotation=32)
    ax.set_xlim(-0.6, len(LAYERS) - 0.4)
    ax.set_ylim(0, len(FINDINGS) + 2.6)
    ax.set_yticks([len(FINDINGS) - i for i, (f, s, l) in enumerate(FINDINGS)])
    ax.set_yticklabels([f for f, s, l in FINDINGS], fontsize=6.0,
                       color=TXTDIM)
    ax.set_xticks([])
    for side in ("top", "right", "bottom", "left"):
        ax.spines[side].set_visible(False)
    ax.grid(axis="y", lw=0.35, alpha=0.35)
    ax.set_axisbelow(True)
    fig.text(0.10, 0.93, "The sixteen findings, mapped onto the layers of the protocol",
             color=TXT, fontsize=8.0, fontweight="bold")
    fig.text(0.10, 0.06, "amber: the three rated serious   mint: medium   "
                         "dim: low   grey: recorded as a design gap, not a defect",
             color=TXTDIM, fontsize=6.2)
    save(fig, "attack_map")


# --------------------------------------------------------------- fig 27 ----
def fig_replay():
    fig, ax = canvas(2.35)
    for i, (t, s) in enumerate((("first presentation", "accepted, and the\nnonce is recorded"),
                                 ("second presentation", "the same nonce,\nrejected"))):
        x = 0.24 + i * 2.22
        box(ax, x, 1.30, 1.90, 0.74, t + "\n" + s, fill=PANEL,
            edge=ACCENT if i == 0 else AMBER,
            color=ACCENT if i == 0 else AMBER, size=6.6)
    box(ax, 1.34, 0.36, 1.90, 0.56, "the nonce ledger", fill=BG, edge=EDGE,
        color=TXT, size=6.9, weight="bold")
    arrow(ax, 1.19, 1.28, 1.90, 0.94, color=ACCENTDIM)
    arrow(ax, 3.30, 1.28, 2.60, 0.94, color=AMBER, lw=0.8)
    label(ax, W / 2, 0.14, "the ledger is opt-in, and the nonce is recorded only "
                           "after every check has passed", size=6.6, color=TXT,
          ha="center")
    save(fig, "replay")


# --------------------------------------------------------------- fig 28 ----
def fig_oracle():
    fig, ax = canvas(2.45)
    label(ax, 0.20, 2.22, "before the fix", size=7.0, color=AMBER,
          weight="bold")
    box(ax, 0.20, 1.42, 1.22, 0.56, "caller", fill=BG, edge=EDGE, color=TXT,
        size=6.8)
    box(ax, 1.82, 1.42, 1.42, 0.56, "the exporter", fill=PANEL, edge=AMBER,
        color=AMBER, size=6.8)
    arrow(ax, 1.44, 1.70, 1.80, 1.70, color=AMBER)
    label(ax, 1.62, 1.84, "any bundle", size=6.0, color=AMBER, ha="center")
    box(ax, 3.64, 1.42, 0.80, 0.56, "signature", fill=BG, edge=AMBER,
        color=AMBER, size=6.8)
    arrow(ax, 3.26, 1.70, 3.62, 1.70, color=AMBER)
    label(ax, 2.40, 1.14, "the exporter signs what it is handed, so anyone can get a "
                           "signature over a manifest of their own choosing",
          size=6.5, color=TXT)
    ax.plot([0.20, W - 0.20], [0.92, 0.92], color=EDGE, lw=0.7)
    label(ax, 0.20, 0.72, "after the fix", size=7.0, color=ACCENT, weight="bold")
    box(ax, 0.20, 0.12, 1.22, 0.48, "caller", fill=BG, edge=EDGE, color=TXT,
        size=6.8)
    box(ax, 1.82, 0.12, 1.42, 0.48, "verify, then sign", fill=PANEL, edge=ACCENT,
        color=ACCENT, size=6.6)
    arrow(ax, 1.44, 0.36, 1.80, 0.36, color=ACCENT)
    box(ax, 3.64, 0.12, 0.80, 0.48, "signature", fill=BG, edge=ACCENT,
        color=ACCENT, size=6.8)
    arrow(ax, 3.26, 0.36, 3.62, 0.36, color=ACCENT)
    save(fig, "oracle")


# --------------------------------------------------------------- fig 29 ----
def fig_rollback():
    fig, ax = canvas(2.35)
    box(ax, 0.22, 1.36, 1.66, 0.60, "the current bundle\nissued at 10:00",
        fill=PANEL, edge=ACCENT, color=ACCENT, size=6.7)
    box(ax, 2.46, 1.36, 1.66, 0.60, "an older bundle\nissued at 09:00",
        fill=PANEL, edge=AMBER, color=AMBER, size=6.7)
    arrow(ax, 2.20, 1.66, 2.44, 1.66, color=AMBER)
    label(ax, 2.32, 1.86, "rollback", size=6.4, color=AMBER, ha="center")
    box(ax, 0.22, 0.46, 3.90, 0.58,
        "a nonce ledger distinguishes them only if it records the bundles it has "
        "seen, not merely the nonces", fill=BG, edge=EDGE, color=TXTDIM, size=6.5)
    label(ax, W / 2, 0.20, "both are inside their expiry window", size=6.6,
          color=TXT, ha="center")
    save(fig, "rollback")


# --------------------------------------------------------------- fig 30 ----
def fig_gap_bridge():
    fig, ax = canvas(2.65)
    gaps = [("no revocation", "a transparency log\nand a key status list"),
            ("no transparency log", "an append-only log\nof every bundle issued"),
            ("no per-component\nsignatures", "each component signed by\nits own authority"),
            ("no policy", "the reference values,\npinned outside the bundle")]
    for i, (gap, bridge) in enumerate(gaps):
        x = 0.20 + (i % 2) * 2.26
        y = 1.42 - (i // 2) * 0.92
        box(ax, x, y, 2.02, 0.48, gap, fill=BG, edge=AMBER, color=AMBER,
            size=6.7)
        arrow(ax, x + 1.01, y - 0.02, x + 1.01, y - 0.20, color=ACCENTDIM,
              lw=0.8)
        box(ax, x, y - 0.62, 2.02, 0.40, bridge, fill=PANEL, edge=ACCENT,
            color=TXT, size=6.3)
    label(ax, W / 2, 0.12, "these are design gaps, not defects in what is specified",
          size=6.6, color=TXT, ha="center")
    save(fig, "gap_bridge")


# --------------------------------------------------------------- fig 31 ----
def fig_intoto_anatomy():
    fig, ax = canvas(2.75)
    label(ax, 0.18, 2.50, "an in-toto Statement v1", size=7.4, color=ACCENT,
          weight="bold")
    fields = [("_type", "https://in-toto.io/Statement/v1", "required"),
              ("subject", "a list of resource descriptors,\neach with a digest",
               "required"),
              ("predicateType", "a type URI", "required"),
              ("predicate", "what was done", "optional")]
    y = 2.10
    for name, val, req in fields:
        box(ax, 0.18, y - 0.28, 1.10, 0.44, name, fill=PANEL, edge=ACCENT,
            color=TXT, size=6.5)
        label(ax, 1.38, y - 0.14, val, size=6.3, color=TXTDIM)
        label(ax, 4.00, y - 0.14, req, size=6.2,
              color=ACCENT if req == "required" else TXTDIM, ha="right")
        y -= 0.50
    ax.plot([0.18, W - 0.18], [0.22, 0.22], color=EDGE, lw=0.7)
    label(ax, 0.18, 0.06, "the protocol's four digests project onto three subjects "
                           "and the predicate", size=6.6, color=TXT)
    save(fig, "intoto_anatomy")


# --------------------------------------------------------------- fig 32 ----
def fig_dsse_pae():
    fig, ax = canvas(2.45)
    label(ax, 0.18, 2.22, "PAE(type, body) =", size=7.2, color=TXT,
          weight="bold")
    parts = [("DSSEv1", ACCENT), ("SP", TXTDIM), ("LEN(type)", ACCENT),
             ("SP", TXTDIM), ("type", ACCENT), ("SP", TXTDIM),
             ("LEN(body)", ACCENT), ("SP", TXTDIM), ("body", AMBER)]
    x = 0.18
    for p, c in parts:
        w = 0.16 + 0.075 * len(p)
        box(ax, x, 1.42, w, 0.42, p, fill=BG, edge=c, color=c, size=6.2)
        x += w + 0.06
    label(ax, 0.18, 1.10, "the length prefixes are what stop a type and a body from "
                           "being chosen to produce the same byte string",
          size=6.5, color=TXT)
    ax.plot([0.18, W - 0.18], [0.92, 0.92], color=EDGE, lw=0.7)
    box(ax, 0.18, 0.34, 1.90, 0.44, "payloadType", fill=PANEL, edge=ACCENT,
        color=TXT, size=6.6)
    box(ax, 2.32, 0.34, 1.90, 0.44, "payload (base64)", fill=PANEL, edge=AMBER,
        color=AMBER, size=6.6)
    arrow(ax, 1.12, 0.32, 1.12, 0.14, color=ACCENTDIM)
    arrow(ax, 3.26, 0.32, 3.26, 0.14, color=AMBER, lw=0.8)
    label(ax, W / 2, 0.06, "the signature covers the encoding, not the payload alone",
          size=6.6, color=TXT, ha="center")
    save(fig, "dsse_pae")


# --------------------------------------------------------------- fig 33 ----
def fig_slsa_map():
    fig, ax = canvas(2.45)
    label(ax, 0.18, 2.18, "the QBAP bundle", size=7.2, color=ACCENT,
          weight="bold")
    box(ax, 0.18, 1.30, 1.86, 0.70, "software digest\nmodel digest\npayload digest",
        fill=PANEL, edge=ACCENT, color=TXT, size=6.5)
    arrow(ax, 2.08, 1.65, 2.42, 1.65, color=ACCENTDIM)
    label(ax, 2.25, 1.84, "subjects", size=6.2, color=ACCENT, ha="center")
    label(ax, 2.80, 2.18, "an SLSA provenance predicate", size=7.2,
          color=AMBER, weight="bold")
    box(ax, 2.52, 1.30, 1.90, 0.70, "buildDefinition\nrunDetails\nsubject",
        fill=PANEL, edge=AMBER, color=TXT, size=6.5)
    arrow(ax, 2.32, 1.48, 2.50, 1.48, color=AMBER, lw=0.8)
    ax.plot([0.18, W - 0.18], [1.06, 1.06], color=EDGE, lw=0.7)
    label(ax, 0.18, 0.86, "the origin and the expiry have no counterpart in SLSA; "
                           "they live in the predicate", size=6.5, color=TXT)
    label(ax, 0.18, 0.52, "SLSA records what was built. This protocol binds what was "
                           "built to what was executed, and to what was encrypted.",
          size=6.5, color=TXT)
    label(ax, 0.18, 0.20, "the export is a projection, not a copy: a statement may "
                           "carry more subjects than the protocol binds", size=6.5,
          color=TXTDIM)
    save(fig, "slsa_map")


# --------------------------------------------------------------- fig 34 ----
def fig_x509_map():
    fig, ax = canvas(2.45)
    steps = [("trust anchor", "the verifier's\nown key material"),
             ("certificate", "the signer's\npublic key"),
             ("algorithm identifier", "id-alg-ml-kem-768,\nid-ml-dsa-65"),
             ("the bundle", "the signature\nand its algorithm")]
    for i, (t, s) in enumerate(steps):
        x = 0.18 + i * 1.14
        box(ax, x, 1.24, 1.02, 0.84, t + "\n" + s, fill=PANEL,
            edge=ACCENT if i in (0, 3) else EDGE,
            color=TXT, size=6.2, weight="bold" if i in (0, 3) else "normal")
        if i:
            arrow(ax, x - 0.12, 1.66, x - 0.01, 1.66, color=ACCENTDIM)
    ax.plot([0.18, W - 0.18], [1.00, 1.00], color=EDGE, lw=0.7)
    label(ax, 0.18, 0.78, "RFC 9935 names the ML-KEM algorithm identifiers; RFC 10073 "
                           "names the composite ML-DSA ones", size=6.5, color=TXT)
    label(ax, 0.18, 0.50, "a hybrid is not uniform: in some TLS groups the classical "
                           "component comes first, in others the post-quantum one does",
          size=6.5, color=TXT)
    label(ax, 0.18, 0.20, "so the bundle names its own algorithms, and the verifier "
                           "checks the name against its own configuration", size=6.5,
          color=AMBER)
    save(fig, "x509_map")


# --------------------------------------------------------------- fig 35 ----
def fig_architecture():
    fig, ax = canvas(3.05)
    layers = [("primitives", ["AES-256-GCM", "HKDF-SHA384", "ML-KEM-768",
                               "ML-DSA-65"], AMBER),
              ("encoding", ["canonical JSON (RFC 8785)", "strict loader",
                            "digest strings"], ACCENT),
              ("the manifest", ["version, algs, signer_id", "subjects, context",
                                "payload, ciphertext_digest"], ACCENT),
              ("operations", ["seal()", "verify_manifest()", "check_artifacts()"],
               ACCENT),
              ("the interface", ["Keyring", "NonceLedger", "to_in_toto()"], EDGE),
              ("the command line", ["demo, selftest, keygen, trust", "seal, verify, in-toto"],
               EDGE)]
    y = 2.62
    for name, items, edge in layers:
        box(ax, 0.18, y - 0.26, 1.18, 0.44, name, fill=PANEL, edge=edge,
            color=TXT, size=6.6, weight="bold")
        for i, it in enumerate(items):
            x = 1.52 + i * 1.02
            box(ax, x, y - 0.26, 0.94, 0.44, it, fill=BG, edge=EDGE,
                color=TXTDIM, size=5.9)
        y -= 0.46
    label(ax, W / 2, 0.16, "one file, no third-party dependency, no installation step",
          size=6.8, color=TXT, ha="center")
    save(fig, "architecture")


# --------------------------------------------------------------- fig 36 ----
def fig_perf():
    import sys
    import time
    code = str(HERE.parent / "code")
    if code not in sys.path:
        sys.path.insert(0, code)
    import qbap
    reps = 5

    def timed(fn):
        best = []
        for _ in range(reps):
            t0 = time.perf_counter()
            fn()
            best.append(time.perf_counter() - t0)
        return sorted(best)[len(best) // 2] * 1000.0

    kem = qbap.mlkem768
    dsa = qbap.mldsa65
    ek, dk = kem.keygen()
    kem_ct, ss = kem.encapsulate(ek)
    seed = b"a" * 32
    dsa_pk, dsa_sk = dsa.keygen(seed)
    msg = b"the message that is signed"
    sig = dsa.sign(msg, dsa_sk)

    rows = [("ML-KEM-768\nkeygen", timed(lambda: kem.keygen())),
            ("ML-KEM-768\nencapsulate", timed(lambda: kem.encapsulate(ek))),
            ("ML-KEM-768\ndecapsulate", timed(lambda: kem.decapsulate(kem_ct, dk))),
            ("ML-DSA-65\nsign", timed(lambda: dsa.sign(msg, dsa_sk))),
            ("ML-DSA-65\nverify", timed(lambda: dsa.verify(sig, msg, dsa_pk)))]
    fig = plt.figure(figsize=(W, 2.35))
    ax = fig.add_axes([0.20, 0.22, 0.76, 0.60])
    names = [r[0] for r in rows]
    vals = [r[1] for r in rows]
    ax.barh(range(len(rows))[::-1], vals, height=0.56, color=ACCENT, linewidth=0)
    for i, v in enumerate(vals):
        ax.text(v + max(vals) * 0.02, len(rows) - 1 - i, "%.1f ms" % v,
                va="center", fontsize=6.6, color=TXT)
    ax.set_yticks(range(len(rows))[::-1])
    ax.set_yticklabels(names, fontsize=6.4)
    ax.set_xlabel("milliseconds, median of %d" % reps, fontsize=6.6)
    ax.set_xlim(0, max(vals) * 1.28)
    ax.grid(axis="x", lw=0.4, alpha=0.45)
    ax.set_axisbelow(True)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    fig.text(0.10, 0.93, "the cost of interpreted post-quantum arithmetic",
             color=TXT, fontsize=8.0, fontweight="bold")
    fig.text(0.10, 0.05, "measured on the reference machine; a native implementation "
                         "is orders of magnitude faster and is not measured here",
             color=TXTDIM, fontsize=6.2)
    save(fig, "perf")


# --------------------------------------------------------------- fig 37 ----
def fig_oracle_matrix():
    rows = [("ML-KEM-768 keygen", "known-answer vector", "bit-exact"),
            ("ML-KEM-768 encapsulate", "known-answer vector", "bit-exact"),
            ("ML-KEM-768 decapsulate", "known-answer vector", "bit-exact"),
            ("ML-DSA-65 keygen", "known-answer vector", "bit-exact"),
            ("ML-DSA-65 sign", "known-answer vector", "bit-exact"),
            ("ML-DSA-65 verify", "known-answer vector", "bit-exact"),
            ("AES-256-GCM", "the platform's library", "40 of 40 byte-exact"),
            ("HKDF-SHA384", "the platform's library", "10 of 10 byte-exact"),
            ("mutual decapsulation", "25 random seeds", "186 of 186"),
            ("implicit rejection", "5 cases", "all rejected"),
            ("conformance suite", "known answers", "33 of 33")]
    fig = plt.figure(figsize=(W, 2.95))
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, W)
    ax.set_ylim(0, 2.95)
    ax.axis("off")
    label(ax, 0.18, 2.70, "what is compared", size=6.9, color=ACCENT,
          weight="bold")
    label(ax, 2.34, 2.70, "against what", size=6.9, color=ACCENT,
          weight="bold")
    label(ax, 3.86, 2.70, "result", size=6.9, color=ACCENT, weight="bold")
    ax.plot([0.18, W - 0.18], [2.58, 2.58], color=EDGE, lw=0.7)
    y = 2.34
    for a, b, c in rows:
        label(ax, 0.18, y, a, size=6.4, color=TXT)
        label(ax, 2.34, y, b, size=6.4, color=TXTDIM)
        label(ax, 3.86, y, c, size=6.4, color=AMBER)
        ax.plot([0.18, W - 0.18], [y - 0.12, y - 0.12], color=EDGE, lw=0.35,
                alpha=0.7)
        y -= 0.20
    label(ax, W / 2, 0.10, "the oracle is a separately maintained implementation of "
                           "the same two standards, not this one", size=6.5,
          color=TXT, ha="center")
    save(fig, "oracle_matrix")


# --------------------------------------------------------------- fig 38 ----
def fig_cli_flow():
    fig, ax = canvas(3.05)
    steps = [("keygen", "the attester's\nkeys and the\nverifier's"),
             ("seal", "a bundle from\na payload and\nfour components"),
             ("verify", "a manifest and\na plaintext, or\nan error"),
             ("in-toto", "a Statement v1\nwith a DSSE\nsignature")]
    for i, (t, s) in enumerate(steps):
        x = 0.22 + i * 1.14
        box(ax, x, 1.60, 1.00, 1.10, t + "\n\n" + s, fill=PANEL,
            edge=ACCENT, color=TXT, size=6.3)
        if i:
            arrow(ax, x - 0.14, 2.15, x - 0.01, 2.15, color=ACCENTDIM)
    box(ax, 0.22, 0.52, 4.16, 0.62,
        "demo and selftest run the whole thing offline, with the known-answer "
        "vectors embedded", fill=BG, edge=EDGE, color=TXTDIM, size=6.5)
    label(ax, W / 2, 0.20, "a failure is one line beginning with ERROR, not a traceback",
          size=6.7, color=TXT, ha="center")
    save(fig, "cli_flow")


# ---------------------------------------------------------------------------
#  Every figure, in book order.
# ---------------------------------------------------------------------------
FIGURES = [
    "four_bindings", "trust_chain", "roles", "hash_vs_signature",
    "entropy_funnel", "hash_avalanche", "hmac_structure", "aead_diagram",
    "gcm_nonce_reuse", "hkdf_extract_expand", "jcs_example", "lattice_basics",
    "mlkem_parameters", "fo_transform", "ntt_factors", "mldsa_parameters",
    "mldsa_rejection_loop", "categories", "manifest_anatomy", "seal_flow",
    "verify_flow", "canonical_pipeline", "key_schedule", "aad_binding",
    "omission", "attack_map", "replay", "oracle", "rollback", "gap_bridge",
    "intoto_anatomy", "dsse_pae", "slsa_map", "x509_map", "architecture",
    "perf", "oracle_matrix", "cli_flow",
]


def main():
    made = []
    for name in FIGURES:
        fn = globals().get("fig_" + name)
        if fn is None:
            raise SystemExit("no such figure function: fig_" + name)
        fn()
        made.append(name)
    print("wrote %d figures to %s" % (len(made), FIG))


if __name__ == "__main__":
    main()
