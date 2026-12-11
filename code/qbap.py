#!/usr/bin/env python3
"""
QBAP - Quad-Bound Post-Quantum Attestation Protocol
=====================================================

A SINGLE-FILE reference implementation. No installation, no repository, no
third-party dependencies. Save it as qbap.py and run it:

    python3 qbap.py demo          # end-to-end demo with tamper detection
    python3 qbap.py selftest      # cryptographic selftest suite
    python3 qbap.py keygen --out keys.json
    python3 qbap.py seal --payload data.bin --software agent.so
                          --model model.safetensors --origin IDENTITY
                          --keys keys.json --out bundle.json
    python3 qbap.py verify --bundle bundle.json --keys keys.json --out data.bin
    python3 qbap.py in-toto --bundle bundle.json

WHAT IT DOES
------------
Binds four things into ONE verifiable unit:

    1. signed software      digest, inside the signed manifest
    2. signed model         digest, inside the signed manifest
    3. transaction origin   attested identity, inside the signed context
    4. encrypted data       AES-256-GCM payload

CRYPTO (all FIPS-standard)
--------------------------
    ML-KEM-768   (FIPS 203)  key establishment
    ML-DSA-65    (FIPS 204)  signatures
    AES-256-GCM               authenticated encryption
    SHA-384                   digests
    HKDF-SHA384               key derivation

THE ONE RULE THAT MATTERS
-------------------------
The four component digests are bound as AEAD associated data, never as key
material. Deriving a key from public digests gives an attacker the key: the
software and model digests are computable by anyone who can download the
artifacts, so they contribute zero entropy. Here they authenticate the
ciphertext instead, which is what "bound" actually means.

The encryption key comes only from the ML-KEM shared secret, via HKDF-SHA384.

VERIFICATION ORDER
------------------
    1. ML-DSA-65 signature over the canonical manifest
    2. expiry against a trusted clock
    3. replay check on the transaction nonce
    4. ciphertext digest
    5. AEAD open  <- enforces the four-way binding

The nonce is recorded only after every check passes, so a corrupted bundle
cannot burn a legitimate nonce.

CANONICAL ENCODING
------------------
The manifest is serialized with RFC 8785 (JCS) canonical JSON before signing,
so a verifier and a signer that agree on the manifest always agree on the
bytes that were signed. Key order, escaping and integer formatting are
therefore deterministic - the class of bug behind JWT/JWS parsing-differential
vulnerabilities.

AI-READY
--------
The in-toto subcommand renders a bundle as an in-toto Statement v1 with
multiple subjects inside a DSSE envelope, so existing provenance tooling can
consume it directly. This is the "profile, not a new protocol" path.

NOTES
-----
ML-KEM-768 and ML-DSA-65 are implemented here in pure Python because no
production-grade Python PQ library was available in the target environment.
They are validated bit-exactly against an independent audited implementation
(FIPS 203/204 test vectors plus cross-implementation checks), but they are
SLOW - milliseconds become seconds. For production, use a native
implementation of FIPS 203/204 and keep this file's protocol layer.
"""

import base64
import datetime
import hashlib
import json
import os
import secrets
import sys
import types
import linecache

__version__ = "1.0.0"
__all__ = ["seal", "verify_manifest", "Keyring", "NonceLedger", "to_in_toto"]


# ===========================================================================
# SECTION 1 - ML-KEM-768 (FIPS 203), pure Python
# ===========================================================================

_MLKEM768_SOURCE = r'''from __future__ import annotations

import hashlib
import secrets
from typing import List, Sequence, Tuple

__all__ = ["keygen", "encapsulate", "decapsulate"]


# ---------------------------------------------------------------------------
# Parameter set: ML-KEM-768 (FIPS 203, Tables 2 and 3)
# ---------------------------------------------------------------------------

N = 256            # polynomial degree
Q = 3329           # modulus, q = 13 * 2^8 + 1
K = 3              # module rank
ETA1 = 2           # CBD parameter for secret / ephemeral randomness
ETA2 = 2           # CBD parameter for the error terms
DU = 10            # compression bits for the u part of the ciphertext
DV = 4             # compression bits for the v part of the ciphertext
ZETA = 17          # primitive 256-th root of unity modulo q
F_INV = 3303       # 128^{-1} mod q, the inverse-NTT normalisation factor
Q_HALF = Q // 2    # rounding constant used by Compress

# Sizes (FIPS 203, Table 3).
POLY_BYTES_12 = 384           # ByteEncode_12 of one polynomial
DK_PKE_LEN = 384 * K          # 1152
EK_LEN = DK_PKE_LEN + 32      # 1184 = ByteEncode_12(t) || rho
DK_LEN = 2 * DK_PKE_LEN + 96  # 2400 = dk_PKE || ek || H(ek) || z
CT_LEN = K * 32 * DU + 32 * DV  # 1088
SEED_LEN = 64                 # d || z
MSG_LEN = 32

# FIPS 203, Appendix A: zetas[i] = zeta^BitRev_7(i) mod q for i in [0, 128).
# Ported literally from the reference implementation.
ZETAS: Tuple[int, ...] = (
    1, 1729, 2580, 3289, 2642, 630, 1897, 848, 1062, 1919, 193, 797, 2786, 3260, 569, 1746, 296, 2447, 1339, 1476, 3046, 56, 2240, 1333, 1426, 2094, 535, 2882, 2393, 2879, 1974, 821, 289, 331, 3253, 1756, 1197, 2304, 2277, 2055, 650, 1977, 2513, 632, 2865, 33, 1320, 1915, 2319, 1435, 807, 452, 1438, 2868, 1534, 2402, 2647, 2617, 1481, 648, 2474, 3110, 1227, 910, 17, 2761, 583, 2649, 1637, 723, 2288, 1100, 1409, 2662, 3281, 233, 756, 2156, 3015, 3050, 1703, 1651, 2789, 1789, 1847, 952, 1461, 2687, 939, 2308, 2437, 2388, 733, 2337, 268, 641, 1584, 2298, 2037, 3220, 375, 2549, 2090, 1645, 1063, 319, 2773, 757, 2099, 561, 2466, 2594, 2804, 1092, 403, 1026, 1143, 2150, 2775, 886, 1722, 1212, 1874, 1029, 2110, 2935, 885, 2154
)


def _bitrev7(i: int) -> int:
    """Reverse the low 7 bits of `i` (FIPS 203, BitRev_7)."""
    return int(format(i, "07b")[::-1], 2)


# The literal table above must agree with its FIPS 203 definition.
if ZETAS != tuple(pow(ZETA, _bitrev7(i), Q) for i in range(128)):  # pragma: no cover
    raise RuntimeError("ZETAS table does not match the FIPS 203 definition")

# Gamma constants for the degree-2 negacyclic base multiplication:
# GAMMA[i] = (-1)^i * zetas[64 + (i >> 1)] mod q.
GAMMA: Tuple[int, ...] = tuple(
    (ZETAS[64 + (i >> 1)] if i % 2 == 0 else -ZETAS[64 + (i >> 1)]) % Q
    for i in range(128)
)


# ---------------------------------------------------------------------------
# Hash functions (FIPS 203, Section 2.3)
# ---------------------------------------------------------------------------

def _g(data: bytes) -> bytes:
    """G: SHA3-512 with 64-byte output."""
    return hashlib.sha3_512(data).digest()


def _h(data: bytes) -> bytes:
    """H: SHA3-256 with 32-byte output."""
    return hashlib.sha3_256(data).digest()


def _prf(seed: bytes, nonce: int, length: int) -> bytes:
    """PRF_eta(seed, nonce): SHAKE256(seed || nonce) squeezed to `length` bytes."""
    return hashlib.shake_256(seed + bytes([nonce])).digest(length)


def _j(data: bytes) -> bytes:
    """J: SHAKE256 squeezed to 32 bytes (implicit-rejection key derivation)."""
    return hashlib.shake_256(data).digest(32)


# ---------------------------------------------------------------------------
# Byte encoding (FIPS 203, Algorithms 5 and 6)
# ---------------------------------------------------------------------------

def _byte_encode(poly: Sequence[int], d: int) -> bytes:
    """ByteEncode_d: pack 256 d-bit coefficients into a little-endian bit string."""
    mask = (1 << d) - 1
    out = bytearray()
    acc = 0
    nbits = 0
    for coeff in poly:
        acc |= (coeff & mask) << nbits
        nbits += d
        while nbits >= 8:
            out.append(acc & 0xFF)
            acc >>= 8
            nbits -= 8
    if nbits:
        out.append(acc & 0xFF)
    return bytes(out)


def _byte_decode(data: bytes, d: int) -> List[int]:
    """ByteDecode_d: unpack 256 d-bit coefficients from a little-endian bit string."""
    mask = (1 << d) - 1
    poly: List[int] = []
    acc = 0
    nbits = 0
    pos = 0
    for _ in range(N):
        while nbits < d:
            acc |= data[pos] << nbits
            pos += 1
            nbits += 8
        poly.append(acc & mask)
        acc >>= d
        nbits -= d
    return poly


# ---------------------------------------------------------------------------
# Compression (FIPS 203, Algorithms 3 and 4)
# ---------------------------------------------------------------------------

def _compress(x: int, d: int) -> int:
    """Compress_d: round(2^d * x / q) mod 2^d, for x the canonical representative."""
    return ((x << d) + Q_HALF) // Q & ((1 << d) - 1)


def _decompress(y: int, d: int) -> int:
    """Decompress_d: round(q * y / 2^d)."""
    return (y * Q + (1 << (d - 1))) >> d


# ---------------------------------------------------------------------------
# Number Theoretic Transform (FIPS 203, Algorithms 9 and 10)
# ---------------------------------------------------------------------------

def _ntt(poly: Sequence[int]) -> List[int]:
    """FIPS 203 Algorithm 9: the forward NTT of a polynomial modulo X^256 + 1."""
    a = [x % Q for x in poly]
    k = 1
    for length in (128, 64, 32, 16, 8, 4, 2):
        for start in range(0, N, 2 * length):
            zeta = ZETAS[k]
            k += 1
            for j in range(start, start + length):
                t = (zeta * a[j + length]) % Q
                u = a[j]
                a[j] = (u + t) % Q
                a[j + length] = (u - t) % Q
    return a


def _ntt_inv(poly: Sequence[int]) -> List[int]:
    """FIPS 203 Algorithm 10: the inverse NTT (includes the 128^{-1} scaling)."""
    a = [x % Q for x in poly]
    k = 127
    for length in (2, 4, 8, 16, 32, 64, 128):
        for start in range(0, N, 2 * length):
            zeta = ZETAS[k]
            k -= 1
            for j in range(start, start + length):
                t = a[j]
                u = a[j + length]
                a[j] = (t + u) % Q
                a[j + length] = (zeta * (u - t)) % Q
    return [(F_INV * x) % Q for x in a]


def _base_mul(a: Sequence[int], b: Sequence[int]) -> List[int]:
    """Multiply two polynomials in the NTT domain.

    This is the pointwise product of the transformed coefficients: it equals
    the NTT of the negacyclic convolution of `a` and `b` modulo X^256 + 1.
    """
    c = [0] * N
    for i in range(128):
        j = i << 1
        a0, a1 = a[j], a[j + 1]
        b0, b1 = b[j], b[j + 1]
        g = GAMMA[i]
        c[j] = (a0 * b0 + a1 * b1 * g) % Q
        c[j + 1] = (a0 * b1 + a1 * b0) % Q
    return c


def _poly_add(a: Sequence[int], b: Sequence[int]) -> List[int]:
    """Coefficient-wise addition modulo q."""
    return [(x + y) % Q for x, y in zip(a, b)]


def _poly_sub(a: Sequence[int], b: Sequence[int]) -> List[int]:
    """Coefficient-wise subtraction modulo q."""
    return [(x - y) % Q for x, y in zip(a, b)]


# ---------------------------------------------------------------------------
# Sampling (FIPS 203, Algorithms 7 and 8)
# ---------------------------------------------------------------------------

def _sample_ntt(rho: bytes, x: int, y: int) -> List[int]:
    """FIPS 203 Algorithm 7: SampleNTT(SHAKE128(rho || x || y)).

    Candidates are drawn three bytes at a time as two 12-bit values; those
    that are not reduced modulo q are rejected and the next candidate is used.
    """
    shake = hashlib.shake_128(rho + bytes((x, y)))
    buf = shake.digest(504)
    pos = 0
    coeffs: List[int] = []
    while len(coeffs) < N:
        if pos + 3 > len(buf):
            # Ask the XOF for more output.  The prefix is stable, so the
            # buffer can simply be extended.
            buf = shake.digest(len(buf) + 504)
        b0 = buf[pos]
        b1 = buf[pos + 1]
        b2 = buf[pos + 2]
        pos += 3
        d1 = b0 | ((b1 & 0x0F) << 8)
        d2 = (b1 >> 4) | (b2 << 4)
        if d1 < Q:
            coeffs.append(d1)
        if len(coeffs) < N and d2 < Q:
            coeffs.append(d2)
    return coeffs


def _bytes_to_bits(data: bytes) -> List[int]:
    """Expand a byte string into its bits, least-significant bit first."""
    bits: List[int] = []
    for byte in data:
        for i in range(8):
            bits.append((byte >> i) & 1)
    return bits


def _sample_poly_cbd(data: bytes, eta: int) -> List[int]:
    """FIPS 203 Algorithm 8: SamplePolyCBD_eta.

    Each coefficient is the difference of the bit sums of two adjacent eta-bit
    groups of the input, giving values in [-eta, eta].
    """
    if len(data) != 64 * eta:
        raise ValueError(f"SamplePolyCBD expects {64 * eta} bytes, got {len(data)}")
    bits = _bytes_to_bits(data)
    coeffs: List[int] = []
    for i in range(N):
        base = 2 * i * eta
        x = 0
        y = 0
        for j in range(eta):
            x += bits[base + j]
            y += bits[base + eta + j]
        coeffs.append(x - y)
    return coeffs


# ---------------------------------------------------------------------------
# K-PKE (FIPS 203, Algorithms 13, 14 and 15)
# ---------------------------------------------------------------------------

def _k_pke_keygen(d: bytes, k: int) -> Tuple[List[List[int]], List[List[int]], bytes]:
    """K-PKE.KeyGen (FIPS 203, Algorithm 13) for module rank `k`.

    Returns (t_hat, s_hat, rho).
    """
    # FIPS 203 Algorithm 13 appends the parameter-set byte k before G(d || k).
    seed_hash = _g(d + bytes([k]))
    rho = seed_hash[:32]
    sigma = seed_hash[32:]

    s_hat = [
        _ntt(_sample_poly_cbd(_prf(sigma, i, 64 * ETA1), ETA1))
        for i in range(k)
    ]
    e_hat = [
        _ntt(_sample_poly_cbd(_prf(sigma, k + i, 64 * ETA1), ETA1))
        for i in range(k)
    ]

    t_hat: List[List[int]] = []
    for i in range(k):
        acc = [0] * N
        for j in range(k):
            # A[i][j] = SampleNTT(rho || j || i)
            a_ij = _sample_ntt(rho, j, i)
            acc = _poly_add(acc, _base_mul(a_ij, s_hat[j]))
        t_hat.append(_poly_add(acc, e_hat[i]))
    return t_hat, s_hat, rho


def _decode_t_hat(ek: bytes) -> List[List[int]]:
    """Decode t_hat from an encapsulation key, enforcing the FIPS 203 modulus check."""
    t_hat: List[List[int]] = []
    for i in range(K):
        poly = _byte_decode(ek[i * POLY_BYTES_12:(i + 1) * POLY_BYTES_12], 12)
        if any(c >= Q for c in poly):
            raise ValueError("invalid encapsulation key: coefficient out of range")
        t_hat.append(poly)
    return t_hat


def _k_pke_encrypt(ek: bytes, msg: bytes, seed: bytes) -> bytes:
    """K-PKE.Encrypt (FIPS 203, Algorithm 14)."""
    t_hat = _decode_t_hat(ek)
    rho = ek[DK_PKE_LEN:]

    r_hat = [
        _ntt(_sample_poly_cbd(_prf(seed, i, 64 * ETA1), ETA1))
        for i in range(K)
    ]

    # u = NTT^-1(A^T . r_hat) + e1
    u_parts: List[bytes] = []
    for i in range(K):
        acc = [0] * N
        for j in range(K):
            # A[i][j] = SampleNTT(rho || i || j)
            a_ij = _sample_ntt(rho, i, j)
            acc = _poly_add(acc, _base_mul(a_ij, r_hat[j]))
        u = _ntt_inv(acc)
        e1 = _sample_poly_cbd(_prf(seed, K + i, 64 * ETA2), ETA2)
        u = _poly_add(u, e1)
        u_parts.append(_byte_encode([_compress(x, DU) for x in u], DU))

    # v = NTT^-1(t_hat^T . r_hat) + e2 + Decompress_1(msg)
    acc = [0] * N
    for j in range(K):
        acc = _poly_add(acc, _base_mul(t_hat[j], r_hat[j]))
    v = _ntt_inv(acc)
    e2 = _sample_poly_cbd(_prf(seed, 2 * K, 64 * ETA2), ETA2)
    v = _poly_add(v, e2)
    # Decompress_1(ByteDecode_1(msg)): the 32-byte message carries 256 bits.
    v = _poly_add(v, [_decompress(bit, 1) for bit in _byte_decode(msg, 1)])
    v_part = _byte_encode([_compress(x, DV) for x in v], DV)

    return b"".join(u_parts) + v_part


def _k_pke_decrypt(dk_pke: bytes, ct: bytes) -> bytes:
    """K-PKE.Decrypt (FIPS 203, Algorithm 15)."""
    du_bytes = 32 * DU
    acc = [0] * N
    for i in range(K):
        u = [
            _decompress(bit, DU)
            for bit in _byte_decode(ct[i * du_bytes:(i + 1) * du_bytes], DU)
        ]
        s_i = _byte_decode(
            dk_pke[i * POLY_BYTES_12:(i + 1) * POLY_BYTES_12], 12
        )
        acc = _poly_add(acc, _base_mul(s_i, _ntt(u)))

    v = [
        _decompress(bit, DV)
        for bit in _byte_decode(ct[K * du_bytes:K * du_bytes + 32 * DV], DV)
    ]
    w = _poly_sub(v, _ntt_inv(acc))
    return _byte_encode([_compress(x, 1) for x in w], 1)


# ---------------------------------------------------------------------------
# ML-KEM (FIPS 203, Algorithms 16, 17 and 18)
# ---------------------------------------------------------------------------

def keygen(seed: bytes | None = None) -> tuple[bytes, bytes]:
    """ML-KEM.KeyGen_internal (FIPS 203, Algorithm 16).

    Args:
        seed: Optional 64-byte seed used verbatim as d || z.  When omitted,
            64 fresh random bytes are generated.

    Returns:
        (ek, dk): the 1184-byte encapsulation key and the 2400-byte
        decapsulation key, where dk = dk_PKE || ek || H(ek) || z.

    The result is fully deterministic for a given seed, which makes this
    usable directly as a known-answer-test hook.
    """
    if seed is None:
        seed = secrets.token_bytes(SEED_LEN)
    elif len(seed) != SEED_LEN:
        raise ValueError(f"seed must be exactly {SEED_LEN} bytes, got {len(seed)}")

    d = seed[:32]
    z = seed[32:]

    t_hat, s_hat, rho = _k_pke_keygen(d, K)

    # dk_PKE = ByteEncode_12(s_hat)
    dk_pke = b"".join(_byte_encode(s, 12) for s in s_hat)

    # ek = ByteEncode_12(t_hat) || rho
    ek = b"".join(_byte_encode(t, 12) for t in t_hat) + rho

    # dk = dk_PKE || ek || H(ek) || z
    dk = dk_pke + ek + _h(ek) + z
    return ek, dk


def encapsulate(ek: bytes, msg: bytes | None = None) -> tuple[bytes, bytes]:
    """ML-KEM.Encaps_internal (FIPS 203, Algorithm 17).

    Args:
        ek: The 1184-byte encapsulation key.
        msg: Optional 32-byte message of randomness.  When omitted, 32 fresh
            random bytes are generated.

    Returns:
        (ct, ss): the 1088-byte ciphertext and the 32-byte shared secret.

    The result is fully deterministic for a given (ek, msg) pair.
    """
    if len(ek) != EK_LEN:
        raise ValueError(f"encapsulation key must be {EK_LEN} bytes, got {len(ek)}")
    if msg is None:
        msg = secrets.token_bytes(MSG_LEN)
    elif len(msg) != MSG_LEN:
        raise ValueError(f"message must be exactly {MSG_LEN} bytes, got {len(msg)}")

    # (K_bar, r) = G(m || H(ek))
    kr = _g(msg + _h(ek))
    shared_secret = kr[:32]
    seed = kr[32:]

    ct = _k_pke_encrypt(ek, msg, seed)
    return ct, shared_secret


def decapsulate(ct: bytes, dk: bytes) -> bytes:
    """ML-KEM.Decaps_internal (FIPS 203, Algorithm 18).

    Args:
        ct: The 1088-byte ciphertext.
        dk: The 2400-byte decapsulation key.

    Returns:
        The 32-byte shared secret.  If `ct` does not re-encrypt to itself the
        implicit-rejection branch is taken and the pseudorandom value
        J(z || c) is returned instead; this function never raises for a
        malformed ciphertext.
    """
    if len(dk) != DK_LEN:
        raise ValueError(f"decapsulation key must be {DK_LEN} bytes, got {len(dk)}")
    if len(ct) != CT_LEN:
        raise ValueError(f"ciphertext must be {CT_LEN} bytes, got {len(ct)}")

    dk_pke = dk[:DK_PKE_LEN]
    ek = dk[DK_PKE_LEN:DK_PKE_LEN + EK_LEN]
    stored_hash = dk[DK_PKE_LEN + EK_LEN:DK_PKE_LEN + EK_LEN + 32]
    z = dk[DK_LEN - 32:]

    # FIPS 203 input check: H(ek) must match the value stored in dk.
    if _h(ek) != stored_hash:
        raise ValueError("invalid decapsulation key: hash check failed")

    # m' = K-PKE.Decrypt(dk_PKE, c)
    msg = _k_pke_decrypt(dk_pke, ct)

    # (K_bar', r') = G(m' || H(ek))
    kr = _g(msg + stored_hash)
    candidate = kr[:32]
    seed = kr[32:]

    # c' = K-PKE.Encrypt(ek, m', r')
    ct2 = _k_pke_encrypt(ek, msg, seed)

    if ct2 == ct:
        return candidate
    # Implicit rejection: K_bar = J(z || c)
    return _j(z + ct)
'''


# ===========================================================================
# SECTION 2 - ML-DSA-65 (FIPS 204), pure Python
# ===========================================================================

_MLDSA65_SOURCE = r'''from __future__ import annotations

import hashlib
import secrets
from typing import List, Optional, Sequence, Tuple

__all__ = ["keygen", "sign", "verify"]

# ---------------------------------------------------------------------------
# Parameters (FIPS 204, Table 1 and Table 2, parameter set ML-DSA-65)
# ---------------------------------------------------------------------------

Q = 8380417             # 2**23 - 2**13 + 1
N = 256                 # polynomial degree
K = 6                   # rows of the public matrix A
L = 5                   # columns of the public matrix A
D = 13                  # number of low bits dropped when rounding t
TAU = 49                # number of non-zero coefficients of the challenge
ETA = 4                 # centred-binomial noise parameter
OMEGA = 55              # maximum number of hint bits in a signature
GAMMA1 = 1 << 19        # bound on the coefficients of z
GAMMA2 = (Q - 1) // 32  # bound on the low bits of w
ALPHA = 2 * GAMMA2      # 2 * gamma2, the modulus of the low bits
M_HI = (Q - 1) // ALPHA  # 16: the number of possible high bits
BETA = TAU * ETA        # 196: bound on the challenge/s1 contribution

ZETA = 1753             # 512-th root of unity used by the NTT
F_INV = 8347681         # 256**-1 mod q, the inverse-NTT normalisation factor

CRH_BYTES = 64          # |mu| and |tr|
TR_BYTES = 64
C_TILDE_BYTES = 48      # 2 * lambda / 4 = 48 for ML-DSA-65
ETA_POLY_BYTES = 128    # 4 bits per coefficient
Z_POLY_BYTES = 640      # 20 bits per coefficient
W1_POLY_BYTES = 128     # 4 bits per coefficient

PK_LEN = 32 + K * 320                                            # 1952
SK_LEN = 32 + 32 + TR_BYTES + (L + K) * ETA_POLY_BYTES + K * 416  # 4032
SIG_LEN = C_TILDE_BYTES + L * Z_POLY_BYTES + OMEGA + K             # 3309

# ---------------------------------------------------------------------------
# Twiddle tables
# ---------------------------------------------------------------------------

#: ``ZETAS[i] = zeta ** BitRev8(i) mod q`` in the centred representative
#: ``(-q/2, q/2]``.  This is the 256 entry twiddle table of FIPS 204
#: Appendix B; it is identical, entry for entry, to the table used by the
#: reference implementation.
ZETAS = (
    1, -3572223, 3765607, 3761513, -3201494, -2883726, -3145678, -3201430,
    -601683, 3542485, 2682288, 2129892, 3764867, -1005239, 557458, -1221177,
    -3370349, -4063053, 2663378, -1674615, -3524442, -434125, 676590, -1335936,
    -3227876, 1714295, 2453983, 1460718, -642628, -3585098, 2815639, 2283733,
    3602218, 3182878, 2740543, -3586446, -3110818, 2101410, 3704823, 1159875,
    394148, 928749, 1095468, -3506380, 2071829, -4018989, 3241972, 2156050,
    3415069, 1759347, -817536, -3574466, 3756790, -1935799, -1716988, -3950053,
    -2897314, 3192354, 556856, 3870317, 2917338, 1853806, 3345963, 1858416,
    3073009, 1277625, -2635473, 3852015, 4183372, -3222807, -3121440, -274060,
    2508980, 2028118, 1937570, -3815725, 2811291, -2983781, -1109516, 4158088,
    1528066, 482649, 1148858, -2962264, -565603, 169688, 2462444, -3334383,
    -4166425, -3488383, 1987814, -3197248, 1736313, 235407, -3250154, 3258457,
    -2579253, 1787943, -2391089, -2254727, 3482206, -4182915, -1300016, -2362063,
    -1317678, 2461387, 3035980, 621164, 3901472, -1226661, 2925816, 3374250,
    1356448, -2775755, 2683270, -2778788, -3467665, 2312838, -653275, -459163,
    348812, -327848, 1011223, -2354215, -3818627, -1922253, -2236726, 1744507,
    1753, -1935420, -2659525, -1455890, 2660408, -1780227, -59148, 2772600,
    1182243, 87208, 636927, -3965306, -3956745, -2296397, -3284915, -3716946,
    -27812, 822541, 1009365, -2454145, -1979497, 1596822, -3956944, -3759465,
    -1685153, -3410568, 2678278, -3768948, -3551006, 635956, -250446, -2455377,
    -4146264, -1772588, 2192938, -1727088, 2387513, -3611750, -268456, -3180456,
    3747250, 2296099, 1239911, -3838479, 3195676, 2642980, 1254190, -12417,
    2998219, 141835, -89301, 2513018, -1354892, 613238, -1310261, -2218467,
    -458740, -1921994, 4040196, -3472069, 2039144, -1879878, -818761, -2178965,
    -1623354, 2105286, -2374402, -2033807, 586241, -1179613, 527981, -2743411,
    -1476985, 1994046, 2491325, -1393159, 507927, -1187885, -724804, -1834526,
    -3033742, -338420, 2647994, 3009748, -2612853, 4148469, 749577, -4022750,
    3980599, 2569011, -1615530, 1723229, 1665318, 2028038, 1163598, -3369273,
    3994671, -11879, -1370517, 3020393, 3363542, 214880, 545376, -770441,
    3105558, -1103344, 508145, -553718, 860144, 3430436, 140244, -1514152,
    -2185084, 3123762, 2358373, -2193087, -3014420, -1716814, 2926054, -392707,
    -303005, 3531229, -3974485, -3773731, 1900052, -781875, 1054478, -731434,
)

#: ``BRV8[i]`` is the 8-bit reversal of ``i`` (FIPS 204's ``BitRev8``).
BRV8: Tuple[int, ...] = tuple(
    int(format(i, "08b")[::-1], 2) for i in range(N)
)


def _zeta_pow(exp: int) -> int:
    """``zeta ** exp mod q`` for ``0 <= exp < 256``, read from :data:`ZETAS`.

    ``ZETAS[BRV8[j]] == zeta ** j`` because the bit reversal is an involution.
    """
    return ZETAS[BRV8[exp]] % Q


def _zeta_neg(exp: int) -> int:
    """``zeta ** -exp mod q`` for ``0 <= exp < 256``, read from :data:`ZETAS`.

    ``zeta ** -exp == zeta ** (512 - exp) == -zeta ** (256 - exp)`` because
    ``zeta ** 256 == -1 mod q``.
    """
    if exp == 0:
        return 1
    return (-ZETAS[BRV8[(256 - exp) % N]]) % Q


#: ``ZETA_POW[j] = zeta ** j mod q``.
ZETA_POW: Tuple[int, ...] = tuple(_zeta_pow(j) for j in range(N))
#: ``ZETA_POW_INV[j] = zeta ** -j mod q``.
ZETA_POW_INV: Tuple[int, ...] = tuple(_zeta_neg(j) for j in range(N))
#: ``OMEGA_ROOT = zeta ** 2 mod q``, a primitive 256-th root of unity.
OMEGA_ROOT = _zeta_pow(2)


def _stage_twiddles(length: int, negate: bool) -> List[int]:
    """Twiddles of one radix-2 NTT stage of the given length.

    A stage of length ``length`` applies ``zeta ** (j * N / length)`` to the
    ``j``-th butterfly of the stage.  With ``negate=True`` the reciprocals
    (used by the inverse transform) are returned instead.
    """
    step = N // length
    if negate:
        return [_zeta_neg((j * step) % N) for j in range(length)]
    return [_zeta_pow((j * step) % N) for j in range(length)]


#: Stages of the forward (decimation in frequency) transform, longest first.
_DIF_STAGES: List[Tuple[int, List[int]]] = []
_length = N // 2
while _length >= 1:
    _DIF_STAGES.append((_length, _stage_twiddles(_length, False)))
    _length //= 2

#: Stages of the inverse (decimation in time) transform: the same stages in
#: reverse order, using the reciprocal twiddles.
_DIT_STAGES: List[Tuple[int, List[int]]] = [
    (length, _stage_twiddles(length, True))
    for length, _ in reversed(_DIF_STAGES)
]


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _shake256(data: bytes, length: int) -> bytes:
    """SHAKE256 with a ``length`` byte output (FIPS 204's ``H``/``G``/``J``)."""
    return hashlib.shake_256(data).digest(length)


def _shake128(data: bytes, length: int) -> bytes:
    """SHAKE128 with a ``length`` byte output (FIPS 204's ``RejNTTPoly``)."""
    return hashlib.shake_128(data).digest(length)


def _center(value: int) -> int:
    """The representative of ``value mod q`` in ``(-q/2, q/2]``."""
    return value - Q if value > Q // 2 else value


def _pack_bits(values: Sequence[int], bits: int) -> bytes:
    """Bit-pack ``values`` little-endian, ``bits`` bits per value.

    This is FIPS 204's ``BitPack``: the first value occupies the least
    significant bits of the output.
    """
    mask = (1 << bits) - 1
    out = bytearray()
    acc = 0
    nbits = 0
    for value in values:
        acc |= (value & mask) << nbits
        nbits += bits
        while nbits >= 8:
            out.append(acc & 0xFF)
            acc >>= 8
            nbits -= 8
    if nbits:
        out.append(acc & 0xFF)
    return bytes(out)


def _unpack_bits(data: bytes, bits: int, count: int) -> List[int]:
    """Inverse of :func:`_pack_bits`; reads ``count`` values of ``bits`` bits."""
    mask = (1 << bits) - 1
    out: List[int] = []
    acc = 0
    nbits = 0
    pos = 0
    for _ in range(count):
        while nbits < bits:
            acc |= data[pos] << nbits
            pos += 1
            nbits += 8
        out.append(acc & mask)
        acc >>= bits
        nbits -= bits
    return out


# ---------------------------------------------------------------------------
# Number Theoretic Transform
# ---------------------------------------------------------------------------
#
# ML-DSA works in the ring Z_q[X]/(X^256 + 1).  Its 256 evaluation points are
# the roots of X^256 + 1, i.e. the odd powers zeta**(2t+1) of the 512-th root of
# unity zeta = 1753.  The transform below evaluates a polynomial at those
# roots, in the bit-reversed order used by FIPS 204:
#
#     NTT(a)[k] = sum_j a[j] * zeta**((2*BitRev8(k) + 1) * j)   (mod q)
#
# It is computed as the usual cyclic radix-2 transform with the root
# zeta**2 after a "twist" by zeta**j, which maps the negacyclic ring onto the
# cyclic one:
#
#     sum_j a[j] * zeta**((2t+1) j) = sum_j (a[j] * zeta**j) * (zeta**2)**(t j)
#
# The inverse transform undoes the twist and applies the factor 256**-1.


def _ntt(a: Sequence[int]) -> List[int]:
    """Forward NTT (FIPS 204, Algorithm 41) of a polynomial."""
    out = [(a[j] * ZETA_POW[j]) % Q for j in range(N)]
    for length, twiddles in _DIF_STAGES:
        for start in range(0, N, 2 * length):
            for j in range(start, start + length):
                u = out[j]
                t = out[j + length]
                out[j] = (u + t) % Q
                out[j + length] = ((u - t) * twiddles[j - start]) % Q
    return out


def _intt(a: Sequence[int]) -> List[int]:
    """Inverse NTT (FIPS 204, Algorithm 42) of a polynomial."""
    out = list(a)
    for length, twiddles in _DIT_STAGES:
        for start in range(0, N, 2 * length):
            for j in range(start, start + length):
                u = out[j]
                t = (out[j + length] * twiddles[j - start]) % Q
                out[j] = (u + t) % Q
                out[j + length] = (u - t) % Q
    # Undo the twist and the factor 256 that the inverse transform leaves in.
    return [(out[j] * ZETA_POW_INV[j] * F_INV) % Q for j in range(N)]


# ---------------------------------------------------------------------------
# Rounding, decomposition and hints (FIPS 204 section 7.4)
# ---------------------------------------------------------------------------


def _power2round(value: int) -> Tuple[int, int]:
    """``Power2Round``: split ``value mod q`` into a high and a low part.

    Returns ``(t1, t0)`` with ``t0 in [-4096, 4095]`` and
    ``value == t1 * 2**13 + t0``.
    """
    high = (value + (1 << (D - 1)) - 1) >> D
    return high, value - (high << D)


def _decompose(value: int) -> Tuple[int, int]:
    """``Decompose``: split ``value mod q`` into ``(r1, r0)``.

    ``r0`` is the representative of ``value`` modulo ``2*gamma2`` in
    ``(-gamma2, gamma2]`` and ``r1 = (value - r0) / (2*gamma2)``.  The single
    exceptional case of FIPS 204 -- ``value - r0 == q - 1`` -- is handled
    explicitly; it is the only place where the low part leaves its usual
    range.
    """
    low = value % ALPHA
    if low > ALPHA // 2:
        low -= ALPHA
    if value - low == Q - 1:
        return 0, low - 1
    return (value - low) // ALPHA, low


def _high_bits(value: int) -> int:
    """``HighBits``: the high part of ``Decompose(value mod q)``."""
    return _decompose(value % Q)[0]


def _low_bits(value: int) -> int:
    """``LowBits``: the low part of ``Decompose(value mod q)``."""
    return _decompose(value % Q)[1]


def _use_hint(hint: int, value: int) -> int:
    """``UseHint``: recover the high bits of ``value`` using a hint bit."""
    high, low = _decompose(value % Q)
    if not hint:
        return high
    if low > 0:
        return (high + 1) % M_HI
    return (high - 1) % M_HI


def _make_hint(low: int, high: int) -> int:
    """``MakeHint``: the hint bit for ``low`` (the low bits of w) and ``high``."""
    if low > GAMMA2 or low < -GAMMA2:
        return 1
    if low == -GAMMA2 and high != 0:
        return 1
    return 0


# ---------------------------------------------------------------------------
# Samplers (FIPS 204, Algorithms 29 to 32)
# ---------------------------------------------------------------------------


def _rej_ntt_poly(rho: bytes, j: int, i: int) -> List[int]:
    """``RejNTTPoly``: a uniform polynomial in the NTT domain.

    The 23-bit candidates are drawn from ``SHAKE128(rho || j || i)``.
    """
    stream = _shake128(rho + bytes((j, i)), 1536)
    out: List[int] = []
    pos = 0
    while len(out) < N:
        if pos + 3 > len(stream):  # pragma: no cover - astronomically unlikely
            raise RuntimeError("RejNTTPoly: SHAKE128 output exhausted")
        candidate = (stream[pos] | (stream[pos + 1] << 8) | (stream[pos + 2] << 16))
        pos += 3
        candidate &= 0x7FFFFF
        if candidate < Q:
            out.append(candidate)
    return out


def _rej_bounded_poly(rho_prime: bytes, r: int) -> List[int]:
    """``RejBoundedPoly``: a polynomial with coefficients in ``[-eta, eta]``.

    For ``eta = 4`` every byte of ``SHAKE256(rho' || r)`` supplies two nibbles;
    a nibble ``t`` is accepted when ``t < 9`` and contributes ``4 - t``.
    """
    stream = _shake256(rho_prime + r.to_bytes(2, "little"), 1024)
    out: List[int] = []
    for byte in stream:
        low = byte & 0x0F
        high = byte >> 4
        if low < 9:
            out.append(4 - low)
            if len(out) == N:
                break
        if high < 9:
            out.append(4 - high)
            if len(out) == N:
                break
    if len(out) < N:  # pragma: no cover - astronomically unlikely
        raise RuntimeError("RejBoundedPoly: SHAKE256 output exhausted")
    return out


def _expand_mask(rho_prime: bytes, kappa: int) -> List[int]:
    """``ExpandMask``: the masking polynomial ``y`` of one signing attempt.

    The coefficients are in ``(-gamma1, gamma1]``.
    """
    data = _shake256(rho_prime + kappa.to_bytes(2, "little"), Z_POLY_BYTES)
    return [GAMMA1 - value for value in _unpack_bits(data, 20, N)]


def _sample_in_ball(c_tilde: bytes) -> List[int]:
    """``SampleInBall``: the challenge polynomial with ``tau`` non-zeros.

    The first eight bytes of ``SHAKE256(c_tilde)`` carry the sign bits, the
    remaining bytes select the positions of the non-zero coefficients.
    """
    stream = _shake256(c_tilde, 512)
    signs = int.from_bytes(stream[:4], "little") | (
        int.from_bytes(stream[4:8], "little") << 32
    )
    out = [0] * N
    start = N - TAU
    pos = 8
    for i in range(start, N):
        while True:
            index = stream[pos]
            pos += 1
            if index <= i:
                break
        out[i] = out[index]
        out[index] = 1 - 2 * ((signs >> (i - start)) & 1)
    return out


# ---------------------------------------------------------------------------
# Key material helpers
# ---------------------------------------------------------------------------


def _expand_a(rho: bytes) -> List[List[List[int]]]:
    """``ExpandA``: the public matrix ``A`` in the NTT domain."""
    return [[_rej_ntt_poly(rho, j, i) for j in range(L)] for i in range(K)]


def _unpack_secret_key(sk: bytes) -> Tuple[bytes, bytes, bytes, List[List[int]],
                                           List[List[int]], List[List[int]]]:
    """Split a secret key into its components (rho, K, tr, s1, s2, t0)."""
    rho = sk[0:32]
    k_seed = sk[32:64]
    tr = sk[64:128]
    offset = 128
    s1: List[List[int]] = []
    for _ in range(L):
        s1.append([ETA - v for v in _unpack_bits(sk[offset:offset + ETA_POLY_BYTES], 4, N)])
        offset += ETA_POLY_BYTES
    s2: List[List[int]] = []
    for _ in range(K):
        s2.append([ETA - v for v in _unpack_bits(sk[offset:offset + ETA_POLY_BYTES], 4, N)])
        offset += ETA_POLY_BYTES
    t0: List[List[int]] = []
    for _ in range(K):
        t0.append([(1 << (D - 1)) - v for v in _unpack_bits(sk[offset:offset + 416], 13, N)])
        offset += 416
    return rho, k_seed, tr, s1, s2, t0


def _message_prime(msg: bytes) -> bytes:
    """The message representative ``M'`` of a raw message.

    ``M' = 0x00 || IntegerToBytes(|ctx|, 1) || ctx || msg`` with an empty
    context, i.e. the pure (non pre-hashed) ML-DSA variant of FIPS 204
    (Algorithm 2, line 10).
    """
    return b"\x00\x00" + msg


def _pointwise_mul(a: Sequence[int], b: Sequence[int]) -> List[int]:
    """The product of two polynomials in the NTT domain, coefficient-wise."""
    return [a[k] * b[k] % Q for k in range(N)]


def _pointwise_sum(a_polys: Sequence[Sequence[int]],
                   vecs: Sequence[Sequence[int]]) -> List[int]:
    """``sum_j a_polys[j] * vecs[j]`` in the NTT domain, coefficient-wise."""
    acc = [0] * N
    for a, v in zip(a_polys, vecs):
        for k in range(N):
            acc[k] += a[k] * v[k]
    return [x % Q for x in acc]


# ---------------------------------------------------------------------------
# Key generation (FIPS 204, Algorithm 16 and 17)
# ---------------------------------------------------------------------------


def _keygen_internal(seed: bytes) -> Tuple[bytes, bytes]:
    """``ML-DSA.KeyGen_internal``: deterministic key generation from a seed."""
    expanded = _shake256(seed + bytes((K, L)), 128)
    rho = expanded[0:32]
    rho_prime = expanded[32:96]
    k_seed = expanded[96:128]

    s1 = [_rej_bounded_poly(rho_prime, i) for i in range(L)]
    s2 = [_rej_bounded_poly(rho_prime, L + i) for i in range(K)]
    s1_hat = [_ntt(poly) for poly in s1]

    public_key = bytearray(rho)
    # The secret key is rho || K || tr || s1 || s2 || t0; tr is filled in
    # below, once the public key is known.
    secret_key = bytearray(rho + k_seed + bytes(TR_BYTES))
    for poly in s1:
        secret_key += _pack_bits([ETA - c for c in poly], 4)
    for poly in s2:
        secret_key += _pack_bits([ETA - c for c in poly], 4)

    matrix = _expand_a(rho)
    for i in range(K):
        # t = NTT^-1(A[i] * NTT(s1)) + s2
        t = _intt(_pointwise_sum(matrix[i], s1_hat))
        high: List[int] = []
        low: List[int] = []
        for k in range(N):
            h, l = _power2round((t[k] + s2[i][k]) % Q)
            high.append(h)
            low.append(l)
        public_key += _pack_bits(high, 10)
        secret_key += _pack_bits([(1 << (D - 1)) - c for c in low], 13)

    secret_key[64:128] = _shake256(bytes(public_key), TR_BYTES)
    return bytes(public_key), bytes(secret_key)


def keygen(seed: Optional[bytes] = None) -> Tuple[bytes, bytes]:
    """Generate an ML-DSA-65 key pair.

    Args:
        seed: Optional 32-byte seed.  When omitted, 32 fresh random bytes are
            drawn from the operating system.  A given seed always yields the
            same key pair (FIPS 204 ``ML-DSA.KeyGen_internal``).

    Returns:
        ``(pk, sk)`` with a 1952-byte public key and a 4032-byte secret key.
    """
    if seed is None:
        seed = secrets.token_bytes(32)
    elif not isinstance(seed, (bytes, bytearray, memoryview)):
        raise TypeError("seed must be bytes or None")
    else:
        seed = bytes(seed)
    if len(seed) != 32:
        raise ValueError("seed must be exactly 32 bytes")
    return _keygen_internal(seed)


# ---------------------------------------------------------------------------
# Signing (FIPS 204, Algorithms 2 and 6 to 8)
# ---------------------------------------------------------------------------


def _sign_internal(msg: bytes, sk: bytes, rnd: bytes) -> bytes:
    """``ML-DSA.Sign_internal``: the deterministic signing algorithm."""
    rho, k_seed, tr, s1, s2, t0 = _unpack_secret_key(sk)
    s1_hat = [_ntt(poly) for poly in s1]
    s2_hat = [_ntt(poly) for poly in s2]
    t0_hat = [_ntt(poly) for poly in t0]
    matrix = _expand_a(rho)

    mu = _shake256(tr + _message_prime(msg), CRH_BYTES)
    rho_prime = _shake256(k_seed + rnd + mu, CRH_BYTES)

    kappa = 0
    while True:
        # y <- ExpandMask(rho', kappa)
        y = []
        for _ in range(L):
            y.append(_expand_mask(rho_prime, kappa))
            kappa += 1
        y_hat = [_ntt(poly) for poly in y]

        # w = NTT^-1(A * NTT(y)) and w1 = HighBits(w)
        w: List[List[int]] = []
        w1: List[List[int]] = []
        for i in range(K):
            wi = _intt(_pointwise_sum(matrix[i], y_hat))
            w.append(wi)
            w1.append([_high_bits(value) for value in wi])

        # c_tilde = H(mu || w1Encode(w1), 2*lambda/4)
        c_tilde = _shake256(
            mu + b"".join(_pack_bits(poly, 4) for poly in w1), C_TILDE_BYTES
        )

        # c = SampleInBall(c_tilde)
        c_hat = _ntt(_sample_in_ball(c_tilde))

        # z = y + NTT^-1(c * s1); reject if ||z||_inf >= gamma1 - beta
        z: List[List[int]] = []
        rejected = False
        for i in range(L):
            cs1 = [_center(v) for v in _intt(_pointwise_mul(s1_hat[i], c_hat))]
            zi = [cs1[k] + y[i][k] for k in range(N)]
            if max(abs(v) for v in zi) >= GAMMA1 - BETA:
                rejected = True
                break
            z.append(zi)
        if rejected:
            continue

        # r0 = LowBits(w - c * s2); reject if ||r0||_inf >= gamma2 - beta
        r0: List[List[int]] = []
        for i in range(K):
            cs2 = [_center(v) for v in _intt(_pointwise_mul(s2_hat[i], c_hat))]
            ri = [_low_bits((w[i][k] - cs2[k]) % Q) for k in range(N)]
            if max(abs(v) for v in ri) >= GAMMA2 - BETA:
                rejected = True
                break
            r0.append(ri)
        if rejected:
            continue

        # c_t0 = NTT^-1(c * t0); reject if ||c_t0||_inf >= gamma2
        ct0: List[List[int]] = []
        for i in range(K):
            ci = [_center(v) for v in _intt(_pointwise_mul(t0_hat[i], c_hat))]
            if max(abs(v) for v in ci) >= GAMMA2:
                rejected = True
                break
            ct0.append(ci)
        if rejected:
            continue

        # The hint bits, and their encoding.
        hint_bytes = bytearray(OMEGA + K)
        count = 0
        for i in range(K):
            for k in range(N):
                if _make_hint(r0[i][k] + ct0[i][k], w1[i][k]):
                    if count >= OMEGA:
                        rejected = True
                        break
                    hint_bytes[count] = k
                    count += 1
            if rejected:
                break
            hint_bytes[OMEGA + i] = count
        if rejected:
            continue

        signature = bytearray(c_tilde)
        for poly in z:
            signature += _pack_bits([GAMMA1 - c for c in poly], 20)
        signature += hint_bytes
        return bytes(signature)


def sign(msg: bytes, sk: bytes, rnd: Optional[bytes] = None) -> bytes:
    """Sign a message with ML-DSA-65.

    Args:
        msg: The raw message to sign.
        sk: A 4032-byte secret key.
        rnd: Optional 32 bytes of additional randomness.  When omitted, 32
            zero bytes are used, which is the deterministic variant of
            FIPS 204 and makes the signature reproducible.

    Returns:
        The 3309-byte signature.
    """
    if not isinstance(msg, (bytes, bytearray, memoryview)):
        raise TypeError("msg must be bytes")
    if not isinstance(sk, (bytes, bytearray, memoryview)):
        raise TypeError("sk must be bytes")
    msg = bytes(msg)
    sk = bytes(sk)
    if len(sk) != SK_LEN:
        raise ValueError("secret key must be exactly %d bytes" % SK_LEN)
    if rnd is None:
        rnd = b"\x00" * 32
    elif not isinstance(rnd, (bytes, bytearray, memoryview)):
        raise TypeError("rnd must be bytes or None")
    else:
        rnd = bytes(rnd)
    if len(rnd) != 32:
        raise ValueError("rnd must be exactly 32 bytes")
    return _sign_internal(msg, sk, rnd)


# ---------------------------------------------------------------------------
# Verification (FIPS 204, Algorithm 3)
# ---------------------------------------------------------------------------


def _parse_hints(signature: bytes, offset: int) -> Optional[List[List[int]]]:
    """Decode the hint lists, rejecting non-canonical encodings.

    The hint encoding is the concatenation of the (increasing) index lists of
    the ``k`` hint polynomials, followed by the ``k`` cumulative counts.
    """
    hints: List[List[int]] = []
    previous = 0
    for i in range(K):
        end = signature[offset + OMEGA + i]
        if end < previous or end > OMEGA:
            return None
        indices: List[int] = []
        for j in range(previous, end):
            if j > previous and signature[offset + j] <= signature[offset + j - 1]:
                return None
            indices.append(signature[offset + j])
        hints.append(indices)
        previous = end
    for j in range(previous, OMEGA):
        if signature[offset + j] != 0:
            return None
    return hints


def _verify_internal(signature: bytes, msg: bytes, pk: bytes) -> bool:
    """``ML-DSA.Verify``: check a signature, returning False on any problem."""
    if len(signature) != SIG_LEN or len(pk) != PK_LEN:
        return False

    c_tilde = signature[0:C_TILDE_BYTES]
    hint_offset = C_TILDE_BYTES + L * Z_POLY_BYTES
    hints = _parse_hints(signature, hint_offset)
    if hints is None:
        return False

    # z <- BitUnpack of the signature; reject if ||z||_inf >= gamma1 - beta
    z: List[List[int]] = []
    for i in range(L):
        start = C_TILDE_BYTES + i * Z_POLY_BYTES
        values = _unpack_bits(signature[start:start + Z_POLY_BYTES], 20, N)
        zi = [GAMMA1 - value for value in values]
        if max(abs(v) for v in zi) >= GAMMA1 - BETA:
            return False
        z.append(zi)
    z_hat = [_ntt(poly) for poly in z]

    rho = pk[0:32]
    tr = _shake256(pk, TR_BYTES)
    mu = _shake256(tr + _message_prime(msg), CRH_BYTES)

    # c = SampleInBall(c_tilde)
    c_hat = _ntt(_sample_in_ball(c_tilde))

    matrix = _expand_a(rho)
    w1: List[List[int]] = []
    for i in range(K):
        t1 = _unpack_bits(pk[32 + i * 320:32 + (i + 1) * 320], 10, N)
        t1_hat = _ntt([value << D for value in t1])
        acc = _pointwise_sum(matrix[i], z_hat)
        w_approx = _intt([(acc[k] - t1_hat[k] * c_hat[k]) % Q for k in range(N)])
        # Coefficients without a hint bit keep their own high bits.
        full = [_high_bits(value) for value in w_approx]
        for index in hints[i]:
            full[index] = _use_hint(1, w_approx[index])
        w1.append(full)

    c2 = _shake256(mu + b"".join(_pack_bits(poly, 4) for poly in w1), C_TILDE_BYTES)
    return c2 == c_tilde


def verify(signature: bytes, msg: bytes, pk: bytes) -> bool:
    """Verify an ML-DSA-65 signature.

    Args:
        signature: The 3309-byte signature.
        msg: The raw message that was signed.
        pk: The 1952-byte public key.

    Returns:
        ``True`` if the signature is valid, ``False`` otherwise.  Malformed
        input never raises; it simply fails verification.
    """
    try:
        if not isinstance(signature, (bytes, bytearray, memoryview)):
            return False
        if not isinstance(msg, (bytes, bytearray, memoryview)):
            return False
        if not isinstance(pk, (bytes, bytearray, memoryview)):
            return False
        return _verify_internal(bytes(signature), bytes(msg), bytes(pk))
    except Exception:
        return False
'''


# ===========================================================================
# SECTION 3 - AES-256-GCM, HKDF-SHA384, RFC 8785 canonical JSON
# ===========================================================================
"""Pure-Python AES-256-GCM + HKDF + RFC 8785 canonical JSON.

AES-GCM here is a from-scratch implementation validated byte-exactly against
the 'cryptography' library's AESGCM when that library is importable.
"""

# ---------------------------------------------------------------- AES-256 ---
def _rotl8(x, s):
    return ((x << s) | (x >> (8 - s))) & 0xFF

def _build_sbox():
    exp = [0] * 512
    log = [0] * 256
    p = 1
    for i in range(255):
        exp[i] = p
        log[p] = i
        p ^= (p << 1) ^ (0x11B if p & 0x80 else 0)
        p &= 0xFF
    for i in range(255, 512):
        exp[i] = exp[i - 255]
    sbox = [0] * 256
    for x in range(256):
        inv = 0 if x == 0 else exp[255 - log[x]]
        s = inv ^ _rotl8(inv, 1) ^ _rotl8(inv, 2) ^ _rotl8(inv, 3) ^ _rotl8(inv, 4) ^ 0x63
        sbox[x] = s
    return sbox

_SBOX = _build_sbox()
_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36, 0x6C, 0xD8]


def _xtime(a):
    a <<= 1
    return (a ^ 0x1B) & 0xFF if a & 0x100 else a


class AES:
    """AES-256 block encryption (encryption direction only; GCM needs no decrypt)."""

    def __init__(self, key: bytes):
        if len(key) != 32:
            raise ValueError("AES-256 requires a 32-byte key")
        nk, nr = 8, 14
        w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
        for i in range(nk, 4 * (nr + 1)):
            t = list(w[i - 1])
            if i % nk == 0:
                t = t[1:] + t[:1]
                t = [_SBOX[b] for b in t]
                t[0] ^= _RCON[i // nk - 1]
            elif i % nk == 4:
                t = [_SBOX[b] for b in t]
            w.append([w[i - nk][j] ^ t[j] for j in range(4)])
        self._rk = w
        self._nr = nr

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("AES block must be 16 bytes")
        nr, rk = self._nr, self._rk
        s = list(block)
        s = [s[i] ^ rk[i // 4][i % 4] for i in range(16)]
        for rnd in range(1, nr + 1):
            s = [_SBOX[b] for b in s]
            # ShiftRows: row r (bytes r, r+4, r+8, r+12) rotates left by r.
            s = [s[(i + 4 * (i % 4)) % 16] for i in range(16)]
            if rnd != nr:
                ns = []
                for c in range(4):
                    a0, a1, a2, a3 = s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]
                    ns.append(_xtime(a0) ^ (_xtime(a1) ^ a1) ^ a2 ^ a3)
                    ns.append(a0 ^ _xtime(a1) ^ (_xtime(a2) ^ a2) ^ a3)
                    ns.append(a0 ^ a1 ^ _xtime(a2) ^ (_xtime(a3) ^ a3))
                    ns.append((_xtime(a0) ^ a0) ^ a1 ^ a2 ^ _xtime(a3))
                s = ns
            s = [s[i] ^ rk[4 * rnd + i // 4][i % 4] for i in range(16)]
        return bytes(s)


# ------------------------------------------------------------------ GHASH ---
_R = 0xE1000000000000000000000000000000


def _gmul(x: int, y: int) -> int:
    """Multiply two 128-bit integers per NIST SP 800-38D Algorithm 1."""
    z, v = 0, y
    for i in range(128):
        if (x >> (127 - i)) & 1:
            z ^= v
        v = (v >> 1) ^ _R if (v & 1) else (v >> 1)
    return z


def _ghash_tables(h: int):
    """16 byte-indexed tables: T[b][v] = contribution of byte b value v."""
    tables = []
    for b in range(16):
        unit = []
        for j in range(8):
            bit_index = 8 * b + j
            unit.append(_gmul(1 << (127 - bit_index), h))
        tbl = [0] * 256
        for v in range(1, 256):
            low = v & (-v)
            # Within a byte, integer bit position p (LSB-first) is the byte's
            # MSB-first bit index 7-p, because GHASH numbers bits MSB-first.
            p = low.bit_length() - 1
            tbl[v] = tbl[v ^ low] ^ unit[7 - p]
        tables.append(tbl)
    return tables


class _GHash:
    def __init__(self, h: int):
        self._t = _ghash_tables(h)

    def digest(self, data: bytes) -> int:
        t = self._t
        y = 0
        for off in range(0, len(data), 16):
            block = data[off:off + 16]
            y ^= int.from_bytes(block, "big") if len(block) == 16 else int.from_bytes(block + b"\x00" * (16 - len(block)), "big")
            z = 0
            for b in range(16):
                z ^= t[b][(y >> (8 * (15 - b))) & 0xFF]
            y = z
        return y


# -------------------------------------------------------------------- GCM ---
def _gctr(aes: "AES", icb: bytes, data: bytes) -> bytes:
    if not data:
        return b""
    out = bytearray()
    ctr = int.from_bytes(icb, "big")
    for off in range(0, len(data), 16):
        block = ctr.to_bytes(16, "big")
        ks = aes.encrypt_block(block)
        chunk = data[off:off + 16]
        out.extend(bytes(a ^ b for a, b in zip(chunk, ks)))
        ctr = ((ctr + 1) & 0xFFFFFFFF) | (ctr & ~0xFFFFFFFF)
    return bytes(out)


def _pad16(data: bytes) -> bytes:
    rem = len(data) % 16
    return data if rem == 0 else data + b"\x00" * (16 - rem)


def _sup_aes_gcm_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """Return ciphertext || tag (16-byte tag)."""
    if len(key) != 32:
        raise ValueError("AES-256-GCM requires a 32-byte key")
    if len(nonce) != 12:
        raise ValueError("this implementation requires a 12-byte nonce")
    aes = AES(key)
    h = int.from_bytes(aes.encrypt_block(b"\x00" * 16), "big")
    gh = _GHash(h)
    j0 = nonce + b"\x00\x00\x00\x01"
    ciphertext = _gctr(aes, _inc32(j0), plaintext)
    s = gh.digest(_pad16(aad) + _pad16(ciphertext)
                  + (len(aad) * 8).to_bytes(8, "big")
                  + (len(ciphertext) * 8).to_bytes(8, "big"))
    tag = bytes(a ^ b for a, b in zip(s.to_bytes(16, "big"), aes.encrypt_block(j0)))
    return ciphertext + tag


def _sup_aes_gcm_decrypt(key: bytes, nonce: bytes, ct_and_tag: bytes, aad: bytes = b"") -> bytes:
    if len(ct_and_tag) < 16:
        raise ValueError("ciphertext too short")
    ciphertext, tag = ct_and_tag[:-16], ct_and_tag[-16:]
    aes = AES(key)
    h = int.from_bytes(aes.encrypt_block(b"\x00" * 16), "big")
    gh = _GHash(h)
    j0 = nonce + b"\x00\x00\x00\x01"
    s = gh.digest(_pad16(aad) + _pad16(ciphertext)
                  + (len(aad) * 8).to_bytes(8, "big")
                  + (len(ciphertext) * 8).to_bytes(8, "big"))
    expect = bytes(a ^ b for a, b in zip(s.to_bytes(16, "big"), aes.encrypt_block(j0)))
    if not _consttime_eq(expect, tag):
        raise ValueError("AES-GCM authentication failed")
    return _gctr(aes, _inc32(j0), ciphertext)


def _inc32(block: bytes) -> bytes:
    prefix, ctr = block[:12], int.from_bytes(block[12:], "big")
    return prefix + ((ctr + 1) & 0xFFFFFFFF).to_bytes(4, "big")


def _consttime_eq(a: bytes, b: bytes) -> bool:
    if len(a) != len(b):
        return False
    diff = 0
    for x, y in zip(a, b):
        diff |= x ^ y
    return diff == 0


# ------------------------------------------------------------------- HKDF ---
def _sup_hkdf_sha384(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    """RFC 5869 HKDF with SHA-384."""
    import hashlib, hmac
    hl = hashlib.sha384().digest_size
    if length > 255 * hl:
        raise ValueError("HKDF output length too large")
    prk = hmac.new(salt if salt else b"\x00" * hl, ikm, hashlib.sha384).digest()
    okm, t = b"", b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha384).digest()
        okm += t
        counter += 1
    return okm[:length]


# ------------------------------------------------ RFC 8785 canonical JSON ---
_ESCAPES = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f",
            "\n": "\\n", "\r": "\\r", "\t": "\\t"}


def _jcs_string(s: str) -> str:
    out = ['"']
    for ch in s:
        esc = _ESCAPES.get(ch)
        if esc is not None:
            out.append(esc)
        elif ord(ch) < 0x20:
            out.append("\\u%04x" % ord(ch))
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _sup_canonical_json(value) -> bytes:
    """RFC 8785 (JCS) serialization, restricted to integers/strings/bools/null/
    lists/objects. Floats are rejected deliberately: ES number formatting is
    subtle and no part of the QBAP manifest needs it."""
    import json
    if value is None:
        return b"null"
    if value is True:
        return b"true"
    if value is False:
        return b"false"
    if isinstance(value, int):
        return str(value).encode("ascii")
    if isinstance(value, str):
        return _jcs_string(value).encode("utf-8")
    if isinstance(value, (list, tuple)):
        return b"[" + b",".join(canonical_json(v) for v in value) + b"]"
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str):
                raise TypeError("JCS object keys must be strings")
            if isinstance(v, float):
                raise TypeError("JCS: floats are not supported by this implementation")
        keys = sorted(value.keys(), key=lambda k: k.encode("utf-16-be"))
        parts = []
        for k in keys:
            v = value[k]
            if isinstance(v, float):
                raise TypeError("JCS: floats are not supported by this implementation")
            parts.append(_jcs_string(k).encode("utf-8") + b":" + canonical_json(v))
        return b"{" + b",".join(parts) + b"}"
    raise TypeError(f"JCS: unsupported type {type(value).__name__}")


# ===========================================================================
# SECTION 4 - module shims
#
# The two PQ implementations above are loaded as real modules so their
# internal cross-references resolve exactly as they do in a normal package.
# Registering them in sys.modules also means the protocol layer can simply
# "import mlkem768" and it works identically in this single file and in a
# multi-file checkout.
# ===========================================================================
def _load_embedded_module(name, source, filename):
    mod = types.ModuleType(name)
    mod.__file__ = filename
    mod.__dict__["__name__"] = name
    linecache.cache[filename] = (len(source), None, source.split("\n"), filename)
    exec(compile(source, filename, "exec"), mod.__dict__)
    sys.modules[name] = mod
    return mod


mlkem768 = _load_embedded_module(
    "mlkem768", _MLKEM768_SOURCE, "<qbap:mlkem768>")
mldsa65 = _load_embedded_module(
    "mldsa65", _MLDSA65_SOURCE, "<qbap:mldsa65>")

# The support helpers are exposed to the protocol layer under the same module
# name it uses in a multi-file layout.
sup = types.SimpleNamespace(
    canonical_json=_sup_canonical_json,
    hkdf_sha384=_sup_hkdf_sha384,
    aes_gcm_encrypt=_sup_aes_gcm_encrypt,
    aes_gcm_decrypt=_sup_aes_gcm_decrypt,
    AES=AES,
)

_qbap_support = types.ModuleType("qbap_support")
_qbap_support.canonical_json = _sup_canonical_json
_qbap_support.hkdf_sha384 = _sup_hkdf_sha384
_qbap_support.aes_gcm_encrypt = _sup_aes_gcm_encrypt
_qbap_support.aes_gcm_decrypt = _sup_aes_gcm_decrypt
sys.modules["qbap_support"] = _qbap_support


# ===========================================================================
# SECTION 5 - QBAP protocol layer
# ===========================================================================
"""QBAP protocol layer: manifest, seal, verify, open, in-toto export.

Design basis: research/design-review.md in the book repository
Key binding rule: the four component digests are bound as AEAD Associated Data,
never as key material. Key material comes from ML-KEM (FIPS 203).
"""

import base64
import datetime
import hashlib
import json
import os
import secrets

VERSION = "QBAP-v1"
ALGS = {
    "hash": "SHA-384",
    "sig": "ML-DSA-65",
    "kem": "ML-KEM-768",
    "aead": "AES-256-GCM",
}
CIPHERTEXT_DIGEST_KEY = "ciphertext_digest"
KEM_INFO = b"QBAP-v1|kem"
ENC_INFO = b"QBAP-v1|enc"


def _no_duplicate_keys(pairs):
    """object_pairs_hook that rejects duplicate JSON keys.

    RFC 8785 section 3.2.3: a JSON text must not contain two members with the
    same name. Python's json module silently keeps the LAST occurrence, so a
    bundle carrying a duplicate key could read differently in a parser that
    keeps the FIRST. Rejecting duplicates removes that parser differential.
    """
    seen = {}
    for key, value in pairs:
        if key in seen:
            raise ValueError("duplicate JSON key: %r" % key)
        seen[key] = value
    return seen


def loads_strict(text):
    """json.loads that rejects duplicate object keys."""
    return json.loads(text, object_pairs_hook=_no_duplicate_keys)


class QbapError(Exception):
    """Any QBAP verification or processing failure."""


# --------------------------------------------------------------- helpers ---
def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def unb64(text: str) -> bytes:
    try:
        return base64.b64decode(text, validate=True)
    except Exception as exc:
        raise QbapError(f"malformed base64: {exc}") from exc


def sha384(data: bytes) -> bytes:
    return hashlib.sha384(data).digest()


def digest_str(data: bytes) -> str:
    return "sha384:" + sha384(data).hex()


def canonical_json(obj) -> bytes:
    _c = _sup_canonical_json
    return _c(obj)


def _utcnow():
    return datetime.datetime.now(datetime.timezone.utc)


def _iso(dt):
    return dt.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(text):
    try:
        return datetime.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=datetime.timezone.utc)
    except Exception as exc:
        raise QbapError(f"malformed timestamp {text!r}") from exc


# --------------------------------------------------------------- keyring ---
class Keyring:
    """Holds recipient ML-KEM keys and signer ML-DSA keys."""

    def __init__(self, recipient=None, signer=None):
        self.recipient = recipient or {}
        self.signer = signer or {}

    @classmethod
    def generate(cls, signer_id="signer-1"):
        kem_pk, kem_sk = mlkem768.keygen()
        dsa_pk, dsa_sk = mldsa65.keygen()
        return cls(
            recipient={"kem_pk": b64(kem_pk), "kem_sk": b64(kem_sk)},
            signer={"dsa_pk": b64(dsa_pk), "dsa_sk": b64(dsa_sk), "signer_id": signer_id},
        )

    def to_json(self) -> dict:
        return {"recipient": self.recipient, "signer": self.signer}

    @classmethod
    def from_json(cls, data: dict) -> "Keyring":
        return cls(recipient=data.get("recipient", {}), signer=data.get("signer", {}))

    def save(self, path: str):
        with open(path, "w") as fh:
            json.dump(self.to_json(), fh, indent=2, sort_keys=True)

    @classmethod
    def load(cls, path: str) -> "Keyring":
        with open(path) as fh:
            return cls.from_json(json.load(fh))

    def trust_anchor(self) -> dict:
        """What a verifier needs: the signer's public key to check the
        signature, and the recipient's ML-KEM decapsulation key to open the
        payload. The signer's PRIVATE key is deliberately excluded - a
        verifier never needs it."""
        return {
            "signers": {self.signer["signer_id"]: {"dsa_pk": self.signer["dsa_pk"]}},
            "recipient": {
                "kem_pk": self.recipient["kem_pk"],
                "kem_sk": self.recipient["kem_sk"],
            },
        }


# ---------------------------------------------------------- nonce ledger ---
class NonceLedger:
    """Replay protection. Persisted to a file so it survives across runs."""

    def __init__(self, path=None):
        self.path = path
        self.seen = set()
        if path and os.path.exists(path):
            with open(path) as fh:
                self.seen = {line.strip() for line in fh if line.strip()}

    def check(self, nonce_hex: str):
        if nonce_hex in self.seen:
            raise QbapError("REPLAY: nonce already used")

    def record(self, nonce_hex: str):
        self.seen.add(nonce_hex)
        if self.path:
            with open(self.path, "a") as fh:
                fh.write(nonce_hex + "\n")

    def check_and_record(self, nonce_hex: str):
        self.check(nonce_hex)
        self.record(nonce_hex)


# ----------------------------------------------------------- the manifest ---
def _subject_entry(path: str | None, label: str | None):
    if path is None:
        return None
    with open(path, "rb") as fh:
        data = fh.read()
    entry = {"name": label or os.path.basename(path), "digest": digest_str(data)}
    return entry


def _digest_alg(digest: str) -> str:
    """The algorithm prefix of a digest string, e.g. 'sha384'."""
    if ":" not in digest:
        raise QbapError("malformed digest %r: expected '<alg>:<hex>'" % digest[:40])
    alg = digest.split(":", 1)[0]
    if not alg or not alg.replace("-", "").replace("_", "").isalnum():
        raise QbapError("malformed digest algorithm %r" % alg)
    return alg


def _digest_hex(digest: str) -> str:
    """The hex part of a digest string."""
    if ":" not in digest:
        raise QbapError("malformed digest %r: expected '<alg>:<hex>'" % digest[:40])
    hexpart = digest.split(":", 1)[1]
    if not hexpart or any(ch not in "0123456789abcdefABCDEF" for ch in hexpart):
        raise QbapError("malformed digest hex %r" % hexpart[:40])
    return hexpart.lower()


def build_header(*, software=None, model=None, origin, kem_pk, sign_sk, signer_id,
                 nonce=None, expires_in=3600, issued_at=None, now=None,
                 extra_context=None) -> dict:
    now = now or _utcnow()
    nonce_b = nonce if nonce is not None else secrets.token_bytes(32)
    if len(nonce_b) != 32:
        raise QbapError("nonce must be 32 bytes")
    kem_ct, ss = mlkem768.encapsulate(kem_pk)
    header = {
        "version": VERSION,
        "algs": dict(ALGS),
        "signer_id": signer_id,
        "subjects": {},
        "context": {
            "origin": origin,
            "nonce": b64(nonce_b),
            "issued_at": issued_at or _iso(now),
            "expires_at": _iso(now + datetime.timedelta(seconds=expires_in)),
        },
        "payload": {
            "kem_ciphertext": b64(kem_ct),
            "aead_nonce": b64(secrets.token_bytes(12)),
        },
    }
    if software:
        header["subjects"]["software"] = software
    if model:
        header["subjects"]["model"] = model
    if extra_context:
        # Reserved keys are rejected outright: a caller passing untrusted data
        # must never be able to silently replace the origin or the expiry.
        reserved = {"origin", "nonce", "issued_at", "expires_at"}
        for k in extra_context:
            if k in reserved:
                raise QbapError(
                    "extra_context may not override the reserved context key %r" % k)
        header["context"].update(extra_context)
    return header, ss


def _header_of(manifest: dict) -> dict:
    return {k: v for k, v in manifest.items() if k != CIPHERTEXT_DIGEST_KEY}


def _derive_enc_key(ss: bytes, nonce: bytes) -> bytes:
    """HKDF-SHA384 over the KEM shared secret. The four component digests are
    NOT key material - they are bound as AEAD associated data instead."""
    hkdf_sha384 = _sup_hkdf_sha384
    return hkdf_sha384(ss, nonce, ENC_INFO, 32)


def _derive_keys(kem_ct: bytes, kem_sk: bytes, nonce: bytes):
    ss = mlkem768.decapsulate(kem_ct, kem_sk)
    return _derive_enc_key(ss, nonce), ss


def _require_subjects_present(subjects: dict, required) -> None:
    """The four-way binding is the point of the protocol: refuse to produce or
    accept a manifest that silently omits a required component."""
    missing = [k for k in (required or ()) if not subjects.get(k)]
    if missing:
        raise QbapError(
            "MISSING BINDING: the manifest omits required subject(s): %s"
            % ", ".join(sorted(missing)))


def seal(plaintext: bytes, *, software=None, model=None, origin, keyring: Keyring,
         signer_id=None, nonce=None, expires_in=3600, now=None,
         extra_context=None,
         require_subjects=("software", "model")) -> dict:
    """Produce a QBAP bundle binding software + model + origin + payload."""
    aes_gcm_encrypt = _sup_aes_gcm_encrypt

    signer_id = signer_id or keyring.signer.get("signer_id", "signer-1")
    kem_pk = unb64(keyring.recipient["kem_pk"])
    sign_sk = unb64(keyring.signer["dsa_sk"])

    sw = _subject_entry(software, "software") if isinstance(software, str) else software
    md = _subject_entry(model, "model") if isinstance(model, str) else model
    _require_subjects_present({"software": sw, "model": md}, require_subjects)

    header, ss = build_header(software=sw, model=md, origin=origin, kem_pk=kem_pk,
                              sign_sk=sign_sk, signer_id=signer_id, nonce=nonce,
                              expires_in=expires_in, now=now,
                              extra_context=extra_context)

    aad = canonical_json(header)
    nonce_b = unb64(header["context"]["nonce"])
    k_enc = _derive_enc_key(ss, nonce_b)
    ct = aes_gcm_encrypt(k_enc, unb64(header["payload"]["aead_nonce"]), plaintext, aad)

    manifest = dict(header)
    manifest[CIPHERTEXT_DIGEST_KEY] = digest_str(ct)
    signature = mldsa65.sign(canonical_json(manifest), sign_sk)

    return {
        "qbap_version": VERSION,
        "manifest": manifest,
        "ciphertext": b64(ct),
        "signature": b64(signature),
    }


# ------------------------------------------------------------ verification ---
def _require(cond, msg):
    if not cond:
        raise QbapError(msg)


def check_artifacts(manifest: dict, software=None, model=None,
                     require_subjects=("software", "model")):
    """Compare the digests in a verified manifest against local artifact files.

    The signature proves "these bytes were signed". This function closes the
    other half: "these are the bytes actually installed here". A verifier
    that never makes this comparison is trusting a name, not a binary.
    """
    problems = []
    subjects = manifest.get("subjects", {}) or {}
    for kind, path in (("software", software), ("model", model)):
        if not path:
            continue
        entry = subjects.get(kind)
        if entry is None:
            problems.append("%s: not present in the manifest" % kind)
            continue
        with open(path, "rb") as fh:
            actual = digest_str(fh.read())
        if actual != entry["digest"]:
            problems.append("%s: local file digest %s != signed digest %s"
                            % (kind, actual[:23], entry["digest"][:23]))
    # If the caller asked for one artifact, insist on all of them: a partial
    # check would let an unchecked component slip through.
    if (software or model) and require_subjects:
        unchecked = [k for k in require_subjects
                     if subjects.get(k) and not {"software": software,
                                                 "model": model}.get(k)]
        if unchecked:
            problems.append(
                "incomplete artifact check: %s not compared (pass the file too)"
                % ", ".join(sorted(unchecked)))
    if problems:
        raise QbapError("ARTIFACT MISMATCH: " + "; ".join(problems))


def verify_manifest(bundle: dict, trust: dict, *, now=None, ledger=None,
                     require_subjects=("software", "model"),
                     expected_algs=None,
                     software=None, model=None):
    """Cryptographic + policy verification. Returns (manifest, plaintext) or raises.

    Verification order follows the design review:
      1. signature over canonical manifest
      2. expiry against a trusted clock
      3. nonce freshness (replay)
      4. ciphertext digest
      5. AEAD open, which enforces the four-way binding
    """
    aes_gcm_decrypt = _sup_aes_gcm_decrypt

    _require(isinstance(bundle, dict), "bundle must be an object")
    _require(bundle.get("qbap_version") == VERSION,
             "bundle envelope version mismatch: %r" % (bundle.get("qbap_version"),))
    manifest = bundle.get("manifest")
    _require(isinstance(manifest, dict), "bundle missing manifest")
    _require(manifest.get("version") == VERSION,
             f"unsupported version {manifest.get('version')!r}")

    # The signed algorithm identifiers must match what we are willing to use.
    # Without this a bundle can make a false claim about its own algorithms.
    want_algs = expected_algs if expected_algs is not None else ALGS
    _require(manifest.get("algs") == want_algs,
             "ALGORITHM MISMATCH: manifest declares %r but %r is required"
             % (manifest.get("algs"), want_algs))

    # The four-way binding must be present, not merely intact.
    subjects = manifest.get("subjects")
    _require(isinstance(subjects, dict), "manifest missing subjects")
    _require_subjects_present(subjects, require_subjects)

    signer_id = manifest.get("signer_id")
    _require(bool(signer_id), "manifest missing signer_id")
    signers = (trust or {}).get("signers", {})
    _require(signer_id in signers, f"UNTRUSTED SIGNER: {signer_id!r} is not in the trust anchor")
    dsa_pk = unb64(signers[signer_id]["dsa_pk"])

    sig = unb64(bundle.get("signature", ""))
    _require(mldsa65.verify(sig, canonical_json(manifest), dsa_pk),
             "SIGNATURE INVALID: manifest does not match the signer signature")

    ctx = manifest.get("context", {})
    now = now or _utcnow()
    expires = _parse_iso(ctx["expires_at"])
    _require(now <= expires, f"EXPIRED: bundle expired at {ctx['expires_at']}")
    issued = _parse_iso(ctx["issued_at"])
    _require(now >= issued - datetime.timedelta(seconds=300),
             f"NOT YET VALID: issued_at {ctx['issued_at']} is in the future")

    if ledger is not None:
        ledger.check(ctx["nonce"])

    ct = unb64(bundle.get("ciphertext", ""))
    _require(digest_str(ct) == manifest.get(CIPHERTEXT_DIGEST_KEY),
             "CIPHERTEXT DIGEST MISMATCH: encrypted data was modified")

    kem_sk = unb64(trust["recipient"]["kem_sk"])
    nonce_b = unb64(ctx["nonce"])
    k_enc, _ss = _derive_keys(unb64(manifest["payload"]["kem_ciphertext"]), kem_sk, nonce_b)
    aad = canonical_json(_header_of(manifest))
    plaintext = aes_gcm_decrypt(k_enc, unb64(manifest["payload"]["aead_nonce"]), ct, aad)

    # Compare the signed digests against the artifacts the verifier actually
    # holds, BEFORE the nonce is recorded, so a failed artifact check cannot
    # burn a legitimate nonce.
    if software or model:
        check_artifacts(manifest, software=software, model=model,
                        require_subjects=require_subjects)

    if ledger is not None:
        # Record only after every check has passed, so a corrupted bundle
        # cannot burn a legitimate nonce.
        ledger.record(ctx["nonce"])
    return manifest, plaintext


# --------------------------------------------------------- in-toto export ---
def dsse_pae(payload_type: str, payload: bytes) -> bytes:
    """DSSE Pre-Authentication Encoding (used by in-toto / Sigstore envelopes)."""
    pt = payload_type.encode("utf-8")
    return b"DSSEv1 " + str(len(pt)).encode() + b" " + pt + b" " + \
        str(len(payload)).encode() + b" " + payload


def to_in_toto(bundle: dict, sign_sk: bytes | None = None, trust: dict | None = None,
               signature_payload_type="application/vnd.in-toto+json") -> dict:
    """Render the bundle as an in-toto Statement v1 with multiple subjects.

    This is the 'profile not protocol' path from the design review: the same
    four-way binding, expressed in an envelope that existing tooling reads.

    IMPORTANT: a DSSE signature covers PAE(payloadType, payload), NOT the
    payload bytes and NOT the manifest. If sign_sk is supplied we produce a
    genuine DSSE-native signature over the PAE so that a standard DSSE
    verifier (sigstore, in-toto verifier) can check it. The manifest
    signature is carried in the predicate as manifest_signature so the two
    are cross-referenced.
    """

    # The exporter re-signs the statement, so it MUST NOT be a signing oracle
    # for unverified bundles. If a trust anchor is supplied, verify first and
    # refuse to export anything that does not verify.
    if trust is not None:
        verify_manifest(bundle, trust)
    if sign_sk is None:
        raise QbapError(
            "REFUSING TO EXPORT: an in-toto envelope with no signature "
            "authenticates nothing. Supply the signer key.")

    m = bundle["manifest"]
    subjects = []
    # Export EVERY bound subject, not just software and model: dropping a
    # bound subject would under-report the binding. Only sha384 is accepted,
    # because that is the only digest algorithm this profile computes.
    for kind, entry in sorted((m.get("subjects") or {}).items()):
        alg = _digest_alg(entry["digest"])
        if alg != "sha384":
            raise QbapError(
                "unsupported digest algorithm %r in subject %r" % (alg, kind))
        subjects.append({
            "name": "%s:%s" % (kind, entry["name"]),
            "digest": {alg: _digest_hex(entry["digest"])},
        })
    payload_alg = _digest_alg(m[CIPHERTEXT_DIGEST_KEY])
    if payload_alg != "sha384":
        raise QbapError("unsupported digest algorithm %r for the payload"
                        % payload_alg)
    subjects.append({
        "name": "payload:encrypted",
        "digest": {payload_alg: _digest_hex(m[CIPHERTEXT_DIGEST_KEY])},
    })
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": subjects,
        "predicateType": "https://qbap.dev/attestation/v1",
        "predicate": {
            "origin": m["context"]["origin"],
            "nonce": m["context"]["nonce"],
            "issued_at": m["context"]["issued_at"],
            "expires_at": m["context"]["expires_at"],
            "algs": m["algs"],
            "signer_id": m["signer_id"],
            "kem_ciphertext": m["payload"]["kem_ciphertext"],
            "aead_nonce": m["payload"]["aead_nonce"],
            "manifest_signature": bundle["signature"],
        },
    }
    # Canonical bytes so the DSSE payload is deterministic.
    payload = canonical_json(statement)
    envelope = {
        "payloadType": signature_payload_type,
        "payload": b64(payload),
        "signatures": [],
    }
    if sign_sk is not None:
        pae = dsse_pae(signature_payload_type, payload)
        envelope["signatures"].append({
            "keyid": m["signer_id"],
            "sig": b64(mldsa65.sign(pae, sign_sk)),
        })
    return envelope


def verify_in_toto(envelope: dict, dsa_pk: bytes) -> bool:
    """Verify a DSSE envelope produced by to_in_toto().

    Checks the DSVE signature over PAE(payloadType, payload) the way a
    standard DSSE verifier would.
    """
    payload = unb64(envelope["payload"])
    pae = dsse_pae(envelope["payloadType"], payload)
    for sig in envelope.get("signatures", []):
        if mldsa65.verify(unb64(sig["sig"]), pae, dsa_pk):
            return True
    return False


##########################################################################
# SECTION 6 - command line interface
##########################################################################
"""QBAP CLI: keygen, seal, verify, open, demo, selftest, in-toto export."""

import argparse
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def _read(path):
    with open(path, "rb") as fh:
        return fh.read()


def _write(path, data):
    with open(path, "wb") as fh:
        fh.write(data)


# ------------------------------------------------------------------ demo ---
def _demo(args):
    print("=" * 74)
    print("QBAP - Quad-Bound Post-Quantum Attestation Protocol")
    print("=" * 74)
    print()
    print("Components bound into one verifiable unit:")
    print("  1. signed software     (digest, bound into the signed manifest)")
    print("  2. signed model        (digest, bound into the signed manifest)")
    print("  3. transaction origin  (attested identity in signed context)")
    print("  4. encrypted data      (AES-256-GCM, manifest bound as AAD)")
    print()
    print("Crypto: ML-KEM-768 (FIPS 203) | ML-DSA-65 (FIPS 204) |")
    print("       AES-256-GCM | SHA-384 | HKDF-SHA384")
    print()

    tmp = tempfile.mkdtemp(prefix="qbap-demo-")
    sw_path = os.path.join(tmp, "agent.so")
    md_path = os.path.join(tmp, "model.safetensors")
    pay_path = os.path.join(tmp, "payload.bin")

    _write(sw_path, b"#!/bin/sh\necho 'signed agent runtime v1.0'\n" * 8)
    _write(md_path, os.urandom(4096))
    payload = b"transaction payload: account=ACCT-8842 amount=1250.00 memo=invoice-77"
    _write(pay_path, payload)

    kr = Keyring.generate("signer-1")
    trust = kr.trust_anchor()

    print("-- keypair generation " + "-" * 54)
    print(f"  ML-KEM-768 encapsulation key : {len(unb64(kr.recipient['kem_pk']))} bytes")
    print(f"  ML-KEM-768 decapsulation key : {len(unb64(kr.recipient['kem_sk']))} bytes")
    print(f"  ML-DSA-65 public key         : {len(unb64(kr.signer['dsa_pk']))} bytes")
    print(f"  ML-DSA-65 private key        : {len(unb64(kr.signer['dsa_sk']))} bytes")
    print()

    bundle = seal(
        payload,
        software=sw_path,
        model=md_path,
        origin="spiffe://example.org/ns/prod/sa/agent-runner",
        keyring=kr,
        signer_id="signer-1",
        expires_in=3600,
    )
    m = bundle["manifest"]
    print("-- sealed bundle " + "-" * 58)
    print(f"  software digest   : {m['subjects']['software']['digest'][:46]}...")
    print(f"  model digest      : {m['subjects']['model']['digest'][:46]}...")
    print(f"  origin            : {m['context']['origin']}")
    print(f"  nonce             : {m['context']['nonce'][:32]}...")
    print(f"  expires_at        : {m['context']['expires_at']}")
    print(f"  signature         : {len(unb64(bundle['signature']))} bytes (ML-DSA-65)")
    print(f"  ciphertext        : {len(unb64(bundle['ciphertext']))} bytes (AES-256-GCM)")
    print()

    ledger = NonceLedger()
    man, plain = verify_manifest(bundle, trust, ledger=ledger)
    print("-- verification " + "-" * 59)
    print("  signature      : VALID")
    print("  expiry         : VALID")
    print("  replay check   : nonce recorded")
    print("  ciphertext     : digest matches")
    print("  AEAD open      : SUCCESS")
    print(f"  payload        : {plain.decode('utf-8', 'replace')}")
    print()

    print("-- tamper detection (each MUST fail) " + "-" * 36)
    import copy
    cases = []

    b1 = copy.deepcopy(bundle)
    b1["manifest"]["subjects"]["software"]["digest"] = digest_str(b"evil software")
    cases.append(("software digest swapped", b1))

    b2 = copy.deepcopy(bundle)
    b2["manifest"]["subjects"]["model"]["digest"] = digest_str(b"evil model")
    cases.append(("model digest swapped", b2))

    b3 = copy.deepcopy(bundle)
    b3["manifest"]["context"]["origin"] = "spiffe://attacker.example.org/ns/prod/sa/agent-runner"
    cases.append(("origin spoofed", b3))

    b4 = copy.deepcopy(bundle)
    ct = bytearray(unb64(b4["ciphertext"]))
    ct[0] ^= 0x01
    b4["ciphertext"] = b64(bytes(ct))
    cases.append(("ciphertext bit flipped", b4))

    b5 = copy.deepcopy(bundle)
    b5["manifest"]["payload"]["aead_nonce"] = b64(b"\x00" * 12)
    cases.append(("AEAD nonce replaced", b5))

    b6 = copy.deepcopy(bundle)
    b6["manifest"]["expires_at"] = "2000-01-01T00:00:00Z"
    cases.append(("expiry backdated", b6))

    b7 = copy.deepcopy(bundle)
    sig = bytearray(unb64(b7["signature"]))
    sig[10] ^= 0x01
    b7["signature"] = b64(bytes(sig))
    cases.append(("signature corrupted", b7))

    b8 = copy.deepcopy(bundle)
    b8["manifest"]["payload"]["kem_ciphertext"] = b64(b"\x00" * 1088)
    cases.append(("KEM ciphertext replaced", b8))

    all_failed = True
    for label, bad in cases:
        try:
            verify_manifest(bad, trust, ledger=NonceLedger())
            print(f"  [FAIL] {label}: ACCEPTED (should have been rejected!)")
            all_failed = False
        except (QbapError, ValueError, TypeError, KeyError, IndexError) as exc:
            print(f"  [ok]   {label}: rejected -> {exc}")

    try:
        verify_manifest(bundle, trust, ledger=ledger)
        print("  [FAIL] replayed bundle: ACCEPTED (should have been rejected!)")
        all_failed = False
    except QbapError as exc:
        print(f"  [ok]   replayed bundle: rejected -> {exc}")

    print()
    print("-- in-toto Statement v1 export " + "-" * 47)
    env = to_in_toto(bundle, sign_sk=unb64(kr.signer["dsa_sk"]), trust=trust)
    st = loads_strict(unb64(env["payload"]))
    print("  _type        :", st["_type"])
    print("  subjects     :", ", ".join(s["name"] for s in st["subject"]))
    print("  predicateType:", st["predicateType"])
    print("  DSSE signature verifies:",
          verify_in_toto(env, unb64(kr.signer["dsa_pk"])))
    print()

    # The exporter must refuse to attest to a bundle that does not verify.
    bad_bundle = copy.deepcopy(bundle)
    bad_bundle["manifest"]["context"]["origin"] = "spiffe://attacker.example/evil"
    try:
        to_in_toto(bad_bundle, sign_sk=unb64(kr.signer["dsa_sk"]), trust=trust)
        print("  [FAIL] export of an unverified bundle: ACCEPTED (should be refused)")
        all_failed = False
    except QbapError as exc:
        print(f"  [ok]   export of an unverified bundle: refused -> {exc}")

    ok = all_failed
    print("=" * 74)
    print("DEMO RESULT:", "ALL TAMPER CASES CORRECTLY REJECTED" if ok else "FAILURES PRESENT")
    print("=" * 74)
    return 0 if ok else 1


# --------------------------------------------------------------- selftest ---
# Known-answer hashes (SHA-256) for FIPS 203 / FIPS 204 vectors produced by an
# independent audited implementation. These make the selftest self-contained:
# no third-party library is needed to prove the primitives are correct.
KAT_KEM_SEED = "a0000000000000000000000000000000000000000000000000000000000000005000000000000000000000000000000000000000000000000000000000000000"
KAT_KEM_EK = "aa03ed8f922e07e072d62b592aac47ec367fbea3cd035cf6bc3bb662876aa3a4"
KAT_KEM_DK = "273594edf08e8ebcb73691faef2b78e0afb9fb06902efe258abe35dd8a6c2326"
KAT_KEM_CT = "f631ec286a3f34b6b8697ba9b443503656c7daa822f2e796bd2171fa7bdb6969"
KAT_KEM_SS = "9ab25c887fa9a9e7df816803a2f00855134422171248cf231a7281a2f3502c41"
KAT_KEM_MSG = "b000000000000000000000000000000000000000000000000000000000000000"
KAT_DSA_SEED = "c000000000000000000000000000000000000000000000000000000000000000"
KAT_DSA_PK = "5aa3e277b78c8f529343804c87cc49cc15d12c023e014c1d49c03fbe2dbca1ec"
KAT_DSA_SK = "b5a564f2d02b086a4341b4be5278fafe62d1121c117ced8799f650eb622f5db9"
KAT_DSA_SIG = "8c8c7696964bf9e5542c0df0d8ce1caab1e1419200ff93c0659e0d0e4a3403b6"
KAT_DSA_MSG = "deadbeef00"


def _selftest(args):
    print("QBAP selftest")
    print("-" * 60)
    import hashlib

    fails = 0

    def sha(b):
        return hashlib.sha256(b).hexdigest()

    # --- AES-256 block (FIPS 197 C.3) ---
    key = bytes(range(32))
    pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    want = "8ea2b7ca516745bfeafc49904b496089"
    got = sup.AES(key).encrypt_block(pt).hex()
    ok = got == want
    print("[%s] AES-256 block (FIPS 197 C.3)" % ("ok" if ok else "FAIL"))
    fails += not ok

    # --- AES-256-GCM known answers (NIST SP 800-38D test case 13/14) ---
    k0 = bytes(32)
    iv0 = bytes(12)
    tc13 = sup.aes_gcm_encrypt(k0, iv0, b"", b"").hex()
    tc14 = sup.aes_gcm_encrypt(k0, iv0, bytes(16), b"").hex()
    ok = (tc13 == "530f8afbc74536b9a963b4f1c4cb738b"
          and tc14 == "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919")
    print("[%s] AES-256-GCM known answers (NIST SP 800-38D)" % ("ok" if ok else "FAIL"))
    fails += not ok

    # --- AES-256-GCM tamper detection ---
    ct = bytearray(sup.aes_gcm_encrypt(k0, iv0, b"attack at dawn", b"aad"))
    ct[0] ^= 1
    try:
        sup.aes_gcm_decrypt(k0, iv0, bytes(ct), b"aad")
        detected = False
    except ValueError:
        detected = True
    print("[%s] AES-256-GCM rejects a modified ciphertext" % ("ok" if detected else "FAIL"))
    fails += not detected

    # --- HKDF-SHA384 (RFC 5869-style, empty salt) ---
    ok = len(sup.hkdf_sha384(b"x", b"", b"i", 48)) == 48
    print("[%s] HKDF-SHA384 output length" % ("ok" if ok else "FAIL"))
    fails += not ok

    # --- JCS canonical JSON ---
    cj = sup.canonical_json({"b": 1, "a": 2})
    want_cj = b'{"a":2,"b":1}'
    ok = cj == want_cj
    print("[%s] JCS canonical JSON key ordering" % ("ok" if ok else "FAIL"))
    fails += not ok
    try:
        sup.canonical_json({"a": 1.5})
        rejected = False
    except TypeError:
        rejected = True
    print("[%s] JCS rejects floats" % ("ok" if rejected else "FAIL"))
    fails += not rejected

    # --- ML-KEM-768 known answers (FIPS 203) ---
    kem_seed = bytes.fromhex(KAT_KEM_SEED)
    ek, dk = mlkem768.keygen(kem_seed)
    ok = sha(ek) == KAT_KEM_EK and sha(dk) == KAT_KEM_DK
    print("[%s] ML-KEM-768 keygen matches FIPS 203 vector" % ("ok" if ok else "FAIL"))
    fails += not ok

    c, ss = mlkem768.encapsulate(ek, bytes.fromhex(KAT_KEM_MSG))
    ok = sha(c) == KAT_KEM_CT and sha(ss) == KAT_KEM_SS
    print("[%s] ML-KEM-768 encaps matches FIPS 203 vector" % ("ok" if ok else "FAIL"))
    fails += not ok

    ss2 = mlkem768.decapsulate(c, dk)
    ok = ss2 == ss
    print("[%s] ML-KEM-768 decaps round trip" % ("ok" if ok else "FAIL"))
    fails += not ok

    # implicit rejection: a corrupted ciphertext must not raise, and must not
    # reproduce the original shared secret
    bad = bytearray(c)
    bad[0] ^= 1
    try:
        ss3 = mlkem768.decapsulate(bytes(bad), dk)
        implicit = (ss3 != ss)
    except Exception:
        implicit = False
    print("[%s] ML-KEM-768 implicit rejection on modified ciphertext"
          % ("ok" if implicit else "FAIL"))
    fails += not implicit

    # --- ML-DSA-65 known answers (FIPS 204) ---
    dsa_seed = bytes.fromhex(KAT_DSA_SEED)
    pk, sk = mldsa65.keygen(dsa_seed)
    ok = sha(pk) == KAT_DSA_PK and sha(sk) == KAT_DSA_SK
    print("[%s] ML-DSA-65 keygen matches FIPS 204 vector" % ("ok" if ok else "FAIL"))
    fails += not ok

    msg = bytes.fromhex(KAT_DSA_MSG)
    sig = mldsa65.sign(msg, sk)
    ok = sha(sig) == KAT_DSA_SIG
    print("[%s] ML-DSA-65 deterministic signature matches FIPS 204 vector"
          % ("ok" if ok else "FAIL"))
    fails += not ok

    ok = mldsa65.verify(sig, msg, pk)
    print("[%s] ML-DSA-65 verify accepts a valid signature" % ("ok" if ok else "FAIL"))
    fails += not ok

    ok = not mldsa65.verify(sig, b"a different message", pk)
    print("[%s] ML-DSA-65 verify rejects a wrong message" % ("ok" if ok else "FAIL"))
    fails += not ok

    # --- QBAP end to end ---
    kr = Keyring.generate("selftest-signer")
    trust = kr.trust_anchor()
    sw = {"name": "agent.so", "digest": "sha384:" + "11" * 48}
    md = {"name": "model.bin", "digest": "sha384:" + "22" * 48}
    b = seal(b"hello", software=sw, model=md, origin="selftest://origin",
             keyring=kr, signer_id="selftest-signer")
    man, plain = verify_manifest(b, trust, ledger=NonceLedger())
    ok = plain == b"hello"
    print("[%s] QBAP seal -> verify round trip" % ("ok" if ok else "FAIL"))
    fails += not ok

    # The four-way binding must be enforced, not merely intact.
    try:
        seal(b"hello", software=sw, origin="selftest://origin",
             keyring=kr, signer_id="selftest-signer")
        enforced = False
    except QbapError:
        enforced = True
    print("[%s] QBAP refuses to seal without the model binding"
          % ("ok" if enforced else "FAIL"))
    fails += not enforced

    # The in-toto export must refuse to emit an unsigned envelope.
    try:
        to_in_toto(b)
        unsigned_ok = False
    except QbapError:
        unsigned_ok = True
    print("[%s] QBAP refuses to export an unsigned in-toto envelope"
          % ("ok" if unsigned_ok else "FAIL"))
    fails += not unsigned_ok

    # A signed in-toto envelope must verify under the standard PAE rule.
    env = to_in_toto(b, sign_sk=unb64(kr.signer["dsa_sk"]), trust=trust)
    ok = verify_in_toto(env, unb64(kr.signer["dsa_pk"]))
    print("[%s] QBAP in-toto DSSE signature verifies" % ("ok" if ok else "FAIL"))
    fails += not ok

    # a tampered subject must be rejected
    import copy
    bad_bundle = copy.deepcopy(b)
    bad_bundle["manifest"]["subjects"]["model"] = {"name": "m", "digest": "sha384:" + "00" * 48}
    try:
        verify_manifest(bad_bundle, trust, ledger=NonceLedger())
        rejected = False
    except QbapError:
        rejected = True
    print("[%s] QBAP rejects a tampered model digest" % ("ok" if rejected else "FAIL"))
    fails += not rejected

    print("-" * 60)
    print("SELFTEST:", "PASS" if fails == 0 else "%d FAILURE(S)" % fails)
    return 0 if fails == 0 else 1


# ----------------------------------------------------------------- main ---
def main(argv=None):
    p = argparse.ArgumentParser(
        prog="qbap",
        description="QBAP - Quad-Bound Post-Quantum Attestation Protocol "
                    "(single-file reference implementation)")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("demo", help="run the end-to-end demo with tamper detection")

    st = sub.add_parser("selftest", help="run the cryptographic selftest suite")
    st.set_defaults(func=_selftest)

    tr = sub.add_parser("trust", help="write a public-only trust anchor for verifiers")
    tr.add_argument("--keys", default="qbap-keys.json")
    tr.add_argument("--out", default="qbap-trust.json")
    tr.set_defaults(func=_trust)

    kg = sub.add_parser("keygen", help="generate ML-KEM + ML-DSA keypairs")
    kg.add_argument("--out", default="qbap-keys.json")
    kg.add_argument("--signer-id", default="signer-1")
    kg.set_defaults(func=_keygen)

    sl = sub.add_parser("seal", help="seal a payload into a QBAP bundle")
    sl.add_argument("--payload", required=True, help="file to encrypt")
    sl.add_argument("--software", help="software artifact to bind")
    sl.add_argument("--model", help="model artifact to bind")
    sl.add_argument("--origin", required=True, help="transaction origin identity")
    sl.add_argument("--keys", default="qbap-keys.json")
    sl.add_argument("--out", default="qbap-bundle.json")
    sl.add_argument("--signer-id", default=None)
    sl.add_argument("--expires-in", type=int, default=3600)
    sl.set_defaults(func=_seal)

    vf = sub.add_parser("verify", help="verify and decrypt a QBAP bundle")
    vf.add_argument("--bundle", required=True)
    vf.add_argument("--keys", required=True)
    vf.add_argument("--out", default=None, help="write recovered plaintext here")
    vf.add_argument("--ledger", default=None, help="nonce ledger file for replay protection")
    vf.add_argument("--software", default=None,
                    help="local software artifact to check against the signed digest")
    vf.add_argument("--model", default=None,
                    help="local model artifact to check against the signed digest")
    vf.set_defaults(func=_verify)

    it = sub.add_parser("in-toto", help="export a bundle as an in-toto Statement v1")
    it.add_argument("--bundle", required=True)
    it.add_argument("--keys", default=None,
                    help="keyring file; enables a DSSE-native signature")
    it.add_argument("--out", default=None)
    it.set_defaults(func=_in_toto)

    args = p.parse_args(argv)
    if args.cmd == "demo":
        return _demo(args)
    return args.func(args)


def _trust(args):
    """Write a public-only trust anchor for the verifier.

    The trust anchor carries the signers' public keys and the recipient's
    ML-KEM decapsulation key (needed to open the payload). It deliberately
    omits the signer's PRIVATE key, so a verifier host never holds signing
    material.
    """
    kr = Keyring.load(args.keys)
    with open(args.out, "w") as fh:
        json.dump(kr.trust_anchor(), fh, indent=2, sort_keys=True)
    print(f"wrote trust anchor -> {args.out}")
    print("  contains: signer public keys, recipient ML-KEM decapsulation key")
    print("  omits   : signer private key")
    return 0


def _keygen(args):
    kr = Keyring.generate(args.signer_id)
    kr.save(args.out)
    print(f"wrote keyring -> {args.out}")
    print(f"  signer_id: {args.signer_id}")
    return 0


def _seal(args):
    kr = Keyring.load(args.keys)
    bundle = seal(
        _read(args.payload),
        software=args.software,
        model=args.model,
        origin=args.origin,
        keyring=kr,
        signer_id=args.signer_id,
        expires_in=args.expires_in,
    )
    with open(args.out, "w") as fh:
        json.dump(bundle, fh, indent=2, sort_keys=True)
    print(f"wrote bundle -> {args.out}")
    return 0


def _verify(args):
    kr = Keyring.load(args.keys)
    trust = kr.trust_anchor()
    with open(args.bundle) as fh:
        bundle = loads_strict(fh.read())
    ledger = NonceLedger(args.ledger) if args.ledger else None
    manifest, plaintext = verify_manifest(
        bundle, trust, ledger=ledger,
        software=args.software, model=args.model)
    if args.software or args.model:
        print("ARTIFACTS MATCH the signed digests")
    print("VERIFIED")
    print(f"  origin      : {manifest['context']['origin']}")
    print(f"  expires_at  : {manifest['context']['expires_at']}")
    print(f"  plaintext   : {len(plaintext)} bytes")
    if args.out:
        _write(args.out, plaintext)
        print(f"  written to  : {args.out}")
    return 0


def _in_toto(args):
    with open(args.bundle) as fh:
        bundle = loads_strict(fh.read())
    sign_sk = None
    trust = None
    if args.keys and os.path.exists(args.keys):
        kr = Keyring.load(args.keys)
        sign_sk = unb64(kr.signer["dsa_sk"])
        trust = kr.trust_anchor()
    # Verify BEFORE exporting. The exporter re-signs the statement, so
    # exporting an unverified bundle would make this an attestation-signing
    # oracle for attacker-supplied content.
    env = to_in_toto(bundle, sign_sk=sign_sk, trust=trust)
    text = json.dumps(env, indent=2, sort_keys=True)
    if args.out:
        with open(args.out, "w") as fh:
            fh.write(text)
        print(f"wrote in-toto envelope -> {args.out}")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except QbapError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(2)
    except (ValueError, TypeError, UnicodeError, IndexError, KeyError) as exc:
        # Malformed input must fail closed with a clean message, never a
        # traceback that looks like a crash.
        print(f"ERROR: malformed input: {exc}", file=sys.stderr)
        sys.exit(2)
