#!/usr/bin/env python3
"""A9: clock override + why ML-DSA forgery is the only way to swap a digest."""
import sys, os, json, base64, copy, tempfile, datetime
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import qbap_snapshot_A as Q

TMP = tempfile.mkdtemp(prefix="qbap-a9-")
def w(n,d):
    p=os.path.join(TMP,n); open(p,"wb").write(d); return p
sw = w("agent.so", b"SOFTWARE v1"); md = w("model.bin", b"MODEL v1")
kr = Q.Keyring.generate("signer-1"); trust = kr.trust_anchor()
sign_sk = Q.unb64(kr.signer["dsa_sk"])

def forge(header, plaintext):
    kem_pk = Q.unb64(kr.recipient["kem_pk"])
    kem_ct, ss = Q.mlkem768.encapsulate(kem_pk)
    header = copy.deepcopy(header)
    header["payload"]["kem_ciphertext"] = Q.b64(kem_ct)
    aad = Q.canonical_json(header)
    k = Q._derive_enc_key(ss, Q.unb64(header["context"]["nonce"]))
    ct = Q._sup_aes_gcm_encrypt(k, Q.unb64(header["payload"]["aead_nonce"]), plaintext, aad)
    manifest = dict(header); manifest["ciphertext_digest"] = Q.digest_str(ct)
    sig = Q.mldsa65.sign(Q.canonical_json(manifest), sign_sk)
    return {"qbap_version":"QBAP-v1","manifest":manifest,"ciphertext":Q.b64(ct),"signature":Q.b64(sig)}

b = Q.seal(b"pay", software=sw, model=md, origin="spiffe://good/x", keyring=kr, signer_id="signer-1")
hdr = {k:v for k,v in b["manifest"].items() if k != "ciphertext_digest"}

print("=== A9.1 the SIGNED bytes really contain the four component digests ===")
signed_bytes = Q.canonical_json(b["manifest"])
print("  signature is over %d canonical bytes" % len(signed_bytes))
print("  software digest inside signed bytes: %s" % (b["manifest"]["subjects"]["software"]["digest"] in signed_bytes.decode()))
print("  model digest inside signed bytes   : %s" % (b["manifest"]["subjects"]["model"]["digest"] in signed_bytes.decode()))
print("  origin inside signed bytes         : %s" % ("spiffe://good/x" in signed_bytes.decode()))
print("  ciphertext digest inside           : %s" % (b["manifest"]["ciphertext_digest"] in signed_bytes.decode()))
bad = copy.deepcopy(b)
d = b["manifest"]["subjects"]["software"]["digest"]
bad["manifest"]["subjects"]["software"]["digest"] = d[:-1] + ("0" if d[-1] != "0" else "1")
print("  1 hex-char change in the software digest changes the signed message: %s" %
      (Q.canonical_json(bad["manifest"]) != signed_bytes))

print("")
print("=== A9.2 signature determinism / re-use on another message ===")
s1 = Q.mldsa65.sign(Q.canonical_json(b["manifest"]), sign_sk)
s2 = Q.mldsa65.sign(Q.canonical_json(b["manifest"]), sign_sk)
print("  two signings of the same message are identical (deterministic): %s" % (s1 == s2))
pk = Q.unb64(kr.signer["dsa_pk"])
print("  sig verifies on the honest message : %s" % Q.mldsa65.verify(s1, signed_bytes, pk))
print("  sig verifies on a tampered message : %s" % Q.mldsa65.verify(s1, Q.canonical_json(bad["manifest"]), pk))

print("")
print("=== A9.3 now= (caller-supplied clock) vs a properly forged, long-expired bundle ===")
h = copy.deepcopy(hdr)
h["context"]["expires_at"] = "2000-01-01T00:00:00Z"
h["context"]["issued_at"] = "1999-01-01T00:00:00Z"
fb = forge(h, b"pay")
try:
    Q.verify_manifest(fb, trust)
    print("  ACCEPTED with the real clock -> unexpected")
except Exception as e:
    print("  real clock -> rejected:", e)
try:
    Q.verify_manifest(fb, trust, now=datetime.datetime(1999,6,1,tzinfo=datetime.timezone.utc))
    print("  now=1999-06-01 -> ACCEPTED: a 25-year-expired bundle verifies.")
    print("     The 'trusted clock' is a caller-supplied argument; a verifier that pins now=")
    print("     accepts arbitrarily expired bundles.")
except Exception as e:
    print("  now=1999-06-01 -> rejected:", e)

print("")
print("=== A9.4 trust anchor hygiene ===")
ta = kr.trust_anchor()
print("  trust_anchor:", {k: (sorted(v.keys()) if isinstance(v,dict) else type(v).__name__) for k,v in ta.items()})
print("  recipient section contains a PRIVATE key:", "kem_sk" in ta["recipient"])
print("  signer section contains a PRIVATE key   :", "dsa_sk" in ta["signer"])
kf = os.path.join(TMP,"k.json"); kr.save(kf)
kj = json.load(open(kf))
print("  keyring FILE contents: top=%s signer=%s" % (sorted(kj.keys()), sorted(kj["signer"].keys())))
print("  -> the CLI 'verify --keys' loads the whole keyring, so a verifier process")
print("     holds the SIGNING private key too (not just public trust material).")
