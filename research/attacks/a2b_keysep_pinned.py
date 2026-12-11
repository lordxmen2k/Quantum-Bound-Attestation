#!/usr/bin/env python3
"""A2b: key separation with the KEM shared secret PINNED, so the only variable
is the four component digests."""
import sys, os, base64, tempfile, hashlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import qbap_snapshot_A as Q

TMP = tempfile.mkdtemp(prefix="qbap-key2-")
def w(n, d):
    p = os.path.join(TMP, n); open(p, "wb").write(d); return p

CAP = []
_real_enc = Q._sup_aes_gcm_encrypt
_real_hkdf = Q._sup_hkdf_sha384
def cap_enc(key, nonce, pt, aad=b""):
    CAP.append(("enc", key, nonce, aad)); return _real_enc(key, nonce, pt, aad)
def cap_hkdf(ikm, salt, info, length):
    CAP.append(("hkdf", ikm, salt, info, length)); return _real_hkdf(ikm, salt, info, length)
Q._sup_aes_gcm_encrypt = cap_enc
Q._sup_hkdf_sha384 = cap_hkdf

kr = Q.Keyring.generate("signer-1")
trust = kr.trust_anchor()

# PIN the KEM: same ciphertext + same shared secret for every seal()
FIXED_CT = os.urandom(1088)
FIXED_SS = os.urandom(32)
_real_encap = Q.mlkem768.encapsulate
Q.mlkem768.encapsulate = lambda pk, m=None: (FIXED_CT, FIXED_SS)

SW = w("agent.so", b"REAL SOFTWARE v1")
MD = w("model.bin", b"REAL MODEL WEIGHTS v1")
EVIL_SW = w("evil.so", b"EVIL SOFTWARE")
EVIL_MD = w("evil.bin", b"EVIL MODEL")
NONCE = os.urandom(32)

def seal(sw, md, origin, nonce=NONCE, pt=b"payload"):
    CAP.clear()
    b = Q.seal(pt, software=sw, model=md, origin=origin, keyring=kr,
               signer_id="signer-1", nonce=nonce)
    enc = [c for c in CAP if c[0] == "enc"][-1]
    hk = [c for c in CAP if c[0] == "hkdf"][-1]
    return b, enc, hk

bA, eA, hA = seal(SW, MD, "spiffe://good/x")
bB, eB, hB = seal(EVIL_SW, EVIL_MD, "spiffe://evil/x")
bC, eC, hC = seal(SW, MD, "spiffe://good/x", nonce=os.urandom(32))

print("PINNED ss = %s   pinned context nonce = %s" % (FIXED_SS.hex()[:16], NONCE.hex()[:16]))
print("")
print("A: honest sw/model/origin     key=%s aad_sha=%s" % (eA[1].hex()[:24], hashlib.sha384(eA[3]).hexdigest()[:16]))
print("B: evil  sw/model/origin      key=%s aad_sha=%s" % (eB[1].hex()[:24], hashlib.sha384(eB[3]).hexdigest()[:16]))
print("C: same as A, different nonce  key=%s aad_sha=%s" % (eC[1].hex()[:24], hashlib.sha256(eC[3]).hexdigest()[:16]))
print("")
print("REQUIRED: key(A) == key(B)  (digests/origin NOT key material) -> %s" % (eA[1] == eB[1]))
print("REQUIRED: key(A) != key(C)  (nonce IS key material)           -> %s" % (eA[1] != eC[1]))
print("REQUIRED: AAD(A) != AAD(B)  (digests bound via AAD)           -> %s" % (eA[3] != eB[3]))
print("REQUIRED: AAD(A) != AAD(C)  (nonce in AAD)                    -> %s" % (eA[3] != eC[3]))
print("")
print("HKDF inputs: ikm=same=%s salt=nonce=%s info=%s" % (hA[1] == hB[1] == hC[1], hA[2] == hB[2], hA[3].decode()))
print("HKDF salt == context nonce (A): %s ; salt == context nonce (C): %s" %
      (hA[2] == base64.b64decode(bA["manifest"]["context"]["nonce"]),
       hC[2] == base64.b64decode(bC["manifest"]["context"]["nonce"])))
print("")
print("Does the derived key depend on any digest at all?")
manual = Q._sup_hkdf_sha384(FIXED_SS, base64.b64decode(bA["manifest"]["context"]["nonce"]), b"QBAP-v1|enc", 32)
print("  HKDF(ss, nonce, 'QBAP-v1|enc', 32) == key(A) -> %s" % (manual == eA[1]))
print("  key(A) == sha384(anything)? -> %s" % (eA[1] == hashlib.sha384(b"x").digest()))
print("")
print("AAD contains the component digests?")
aad_txt = eA[3].decode()
print("  'sha384:' digest strings present in AAD: %d" % aad_txt.count("sha384:"))
print("  software digest in AAD: %s" % (bA["manifest"]["subjects"]["software"]["digest"] in aad_txt))
print("  model digest in AAD   : %s" % (bA["manifest"]["subjects"]["model"]["digest"] in aad_txt))
print("  origin in AAD         : %s" % (bA["manifest"]["context"]["origin"] in aad_txt))
print("  ciphertext digest in AAD: %s  (payload is bound by the GCM tag, not the AAD)" %
      (bA["manifest"]["ciphertext_digest"] in aad_txt))
