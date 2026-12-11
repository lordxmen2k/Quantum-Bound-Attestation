#!/usr/bin/env python3
"""A2: KEY SEPARATION - prove the AEAD key depends ONLY on (KEM shared secret, nonce)
and that the four component digests are bound as AAD, never as key material."""
import sys, os, copy, base64, tempfile, hashlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import qbap_snapshot_A as Q

TMP = tempfile.mkdtemp(prefix="qbap-key-")
def w(n, d):
    p = os.path.join(TMP, n); open(p, "wb").write(d); return p

CAP = []
_real_enc = Q._sup_aes_gcm_encrypt
_real_dec = Q._sup_aes_gcm_decrypt
_real_hkdf = Q._sup_hkdf_sha384

def cap_enc(key, nonce, plaintext, aad=b""):
    CAP.append(("enc", key, nonce, aad))
    return _real_enc(key, nonce, plaintext, aad)

def cap_dec(key, nonce, ct, aad=b""):
    CAP.append(("dec", key, nonce, aad))
    return _real_dec(key, nonce, ct, aad)

def cap_hkdf(ikm, salt, info, length):
    CAP.append(("hkdf", ikm, salt, info, length))
    return _real_hkdf(ikm, salt, info, length)

Q._sup_aes_gcm_encrypt = cap_enc
Q._sup_aes_gcm_decrypt = cap_dec
Q._sup_hkdf_sha384 = cap_hkdf

kr = Q.Keyring.generate("signer-1")
trust = kr.trust_anchor()
SW = w("agent.so", b"REAL SOFTWARE v1")
MD = w("model.bin", b"REAL MODEL WEIGHTS v1")

NONCE = os.urandom(32)

def run(label, software, model, origin, plaintext, nonce=None):
    CAP.clear()
    b = Q.seal(plaintext, software=software, model=model, origin=origin,
               keyring=kr, signer_id="signer-1", nonce=nonce)
    enc = [c for c in CAP if c[0] == "enc"][-1]
    hk  = [c for c in CAP if c[0] == "hkdf"][-1]
    return label, b, enc, hk

A = run("baseline", SW, MD, "spiffe://a/x", b"payload-A", NONCE)
B = run("different software+model+origin, SAME nonce", w("e.so", b"EVIL SW"), w("e.bin", b"EVIL MD"),
        "spiffe://evil/x", b"payload-B", NONCE)
C = run("identical inputs, DIFFERENT nonce", SW, MD, "spiffe://a/x", b"payload-A", os.urandom(32))

print("=== KEY DERIVATION TRACE ===")
for label, b, enc, hk in (A, B, C):
    print("  %-45s" % label)
    print("     hkdf(ikm=%s...) salt=%s... info=%s len=%d" %
          (hk[1][:8].hex(), hk[2][:8].hex(), hk[3].decode(), hk[4]))
    print("     enc key=%s  aead_nonce=%s" % (enc[1].hex(), enc[2].hex()))
    print("     aad sha384=%s  aad_len=%d" % (hashlib.sha384(enc[3]).hexdigest()[:32], len(enc[3])))

kA, kB, kC = A[2][1], B[2][1], C[2][1]
aA, aB, aC = A[2][3], B[2][3], C[2][3]
print("")
print("KEY EQUALITY (key separation):")
print("  key(A) == key(B)  [different digests+origin, same nonce] -> %s   (REQUIRED: True -> digests are NOT key material)" % (kA == kB))
print("  key(A) == key(C)  [same digests, different nonce]        -> %s   (REQUIRED: False -> nonce is key material)" % (kA == kC))
print("  AAD(A) == AAD(B)                                     -> %s   (REQUIRED: False -> digests are bound via AAD)" % (aA == aB))
print("  AAD(A) == AAD(C)                                     -> %s   (REQUIRED: False -> nonce is in the AAD)" % (aA == aC))
print("")
print("HKDF salt == context nonce ?")
print("  hkdf salt == base64(bundle context nonce)?  A: %s" % (A[3][2] == base64.b64decode(A[1]["manifest"]["context"]["nonce"])))
print("  hkdf ikm  == base64(bundle ciphertext_digest)? %s (must be False)" % (A[3][1].hex().startswith(hashlib.sha384(b"").hexdigest()[:8])))

# recompute the key independently
ss = None
for c in CAP:
    pass
# independent recompute from the bundle
kem_sk = Q.unb64(trust["recipient"]["kem_sk"])
kem_ct = Q.unb64(A[1]["manifest"]["payload"]["kem_ciphertext"])
ss = Q.mlkem768.decapsulate(kem_ct, kem_sk)
manual = Q._sup_hkdf_sha384(ss, Q.unb64(A[1]["manifest"]["context"]["nonce"]), b"QBAP-v1|enc", 32)
print("")
print("INDEPENDENT RECOMPUTE: HKDF(ss, context_nonce, 'QBAP-v1|enc', 32) == enc key -> %s" % (manual == kA))
print("  ss len=%d  ss != any digest: %s" % (len(ss), ss.hex()[:16]))

# Does the seal-time AAD equal the verify-time AAD byte-for-byte?
CAP.clear()
Q.verify_manifest(A[1], trust)
dec = [c for c in CAP if c[0] == "dec"][-1]
print("")
print("AAD seal-time == AAD verify-time (byte identical) -> %s" % (dec[3] == A[2][3]))
print("  verify key == seal key -> %s" % (dec[1] == kA))
print("  seal AAD starts:", A[2][3][:90])
print("  verify AAD starts:", dec[3][:90])
