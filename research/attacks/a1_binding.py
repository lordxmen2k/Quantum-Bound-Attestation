#!/usr/bin/env python3
"""A1: BINDING COMPLETENESS attacks against QBAP."""
import sys, os, copy, json, base64, hashlib, datetime, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import qbap_snapshot_A as Q

TMP = tempfile.mkdtemp(prefix="qbap-attack-")
def w(name, data):
    p = os.path.join(TMP, name)
    open(p, "wb").write(data)
    return p

SW = w("agent.so", b"REAL SOFTWARE v1")
MD = w("model.bin", b"REAL MODEL WEIGHTS v1")

kr = Q.Keyring.generate("signer-1")
trust = kr.trust_anchor()
PT = b"transfer 100 EUR to acct 42"

def seal(**kw):
    kw.setdefault("software", SW); kw.setdefault("model", MD)
    kw.setdefault("origin", "spiffe://example.org/ns/prod/sa/agent-runner")
    return Q.seal(PT, keyring=kr, signer_id="signer-1", **kw)

bundle = seal()
print("baseline bundle built. manifest keys:", sorted(bundle["manifest"].keys()))

results = []
def probe(label, fn):
    try:
        r = fn()
        results.append((label, "ACCEPTED", r))
        print("  [ACCEPTED] %s" % label)
    except Exception as e:
        results.append((label, "REJECTED", "%s: %s" % (type(e).__name__, e)))
        print("  [REJECTED] %s -> %s: %s" % (label, type(e).__name__, e))

def mut(fn):
    b = copy.deepcopy(bundle); fn(b); return b

def V(b, **kw):
    return Q.verify_manifest(b, trust, **kw)

print("")
print("== 1. swap software digest (keep signature) ==")
probe("software digest -> digest of evil.so", lambda: V(mut(lambda b: b["manifest"]["subjects"]["software"].__setitem__("digest", Q.digest_str(b"EVIL SOFTWARE")))))
print("== 2. swap model digest ==")
probe("model digest -> digest of evil.bin", lambda: V(mut(lambda b: b["manifest"]["subjects"]["model"].__setitem__("digest", Q.digest_str(b"EVIL MODEL")))))
print("== 3. change origin ==")
probe("origin -> attacker", lambda: V(mut(lambda b: b["manifest"]["context"].__setitem__("origin", "spiffe://attacker.example/x"))))
print("== 4. replay under different nonce / expiry ==")
probe("context.nonce replaced", lambda: V(mut(lambda b: b["manifest"]["context"].__setitem__("nonce", base64.b64encode(os.urandom(32)).decode()))))
probe("expires_at extended +100y", lambda: V(mut(lambda b: b["manifest"]["context"].__setitem__("expires_at", "2126-01-01T00:00:00Z"))))
probe("expires_at -> 1970 (expired)", lambda: V(mut(lambda b: b["manifest"]["context"].__setitem__("expires_at", "1970-01-01T00:00:00Z"))))
print("== 5. downgrade algs identifiers ==")
probe("algs.aead -> AES-128-GCM", lambda: V(mut(lambda b: b["manifest"]["algs"].__setitem__("aead", "AES-128-GCM"))))
probe("algs.sig -> ML-DSA-44", lambda: V(mut(lambda b: b["manifest"]["algs"].__setitem__("sig", "ML-DSA-44"))))
probe("algs removed entirely", lambda: V(mut(lambda b: b["manifest"].pop("algs"))))
probe("algs.hash -> MD5", lambda: V(mut(lambda b: b["manifest"]["algs"].__setitem__("hash", "MD5"))))
print("== 7. add EXTRA subject that was never bound ==")
probe("subjects['dataset'] added", lambda: V(mut(lambda b: b["manifest"]["subjects"].__setitem__("dataset", {"name": "d", "digest": Q.digest_str(b"x")}))))
probe("subjects replaced by list", lambda: V(mut(lambda b: b["manifest"].__setitem__("subjects", []))))
print("== other field tampering ==")
probe("signer_id swapped", lambda: V(mut(lambda b: b["manifest"].__setitem__("signer_id", "attacker"))))
probe("version downgraded", lambda: V(mut(lambda b: b["manifest"].__setitem__("version", "QBAP-v0"))))
probe("kem_ciphertext replaced", lambda: V(mut(lambda b: b["manifest"]["payload"].__setitem__("kem_ciphertext", base64.b64encode(b"\x00"*1088).decode()))))
probe("aead_nonce replaced", lambda: V(mut(lambda b: b["manifest"]["payload"].__setitem__("aead_nonce", base64.b64encode(b"\x00"*12).decode()))))
probe("ciphertext_digest field removed", lambda: V(mut(lambda b: b["manifest"].pop("ciphertext_digest"))))
probe("ciphertext_digest swapped", lambda: V(mut(lambda b: b["manifest"].__setitem__("ciphertext_digest", Q.digest_str(b"other")))))
def flip(b):
    raw = bytearray(base64.b64decode(b["ciphertext"])); raw[-1] ^= 1
    b["ciphertext"] = base64.b64encode(bytes(raw)).decode()
probe("ciphertext tag bit flipped", lambda: V(mut(flip)))
probe("bundle.qbap_version changed (unsigned field)", lambda: V(mut(lambda b: b.__setitem__("qbap_version", "QBAP-v0"))))
probe("extra top-level bundle field added", lambda: V(mut(lambda b: b.__setitem__("attacker_field", "x"))))
probe("extra top-level MANIFEST field added", lambda: V(mut(lambda b: b["manifest"].__setitem__("attacker_field", "x"))))
probe("context extra key added", lambda: V(mut(lambda b: b["manifest"]["context"].__setitem__("extra", "x"))))

print("")
print("== 6. REMOVE A SUBJECT: seal a bundle with no model / no subjects ==")
b_nomodel = Q.seal(PT, software=SW, origin="o://x", keyring=kr, signer_id="signer-1")
probe("bundle sealed WITHOUT a model subject", lambda: V(b_nomodel))
print("     subjects in that bundle:", b_nomodel["manifest"]["subjects"])
b_noso = Q.seal(PT, origin="o://x", keyring=kr, signer_id="signer-1")
probe("bundle sealed WITHOUT any subject (only origin+payload)", lambda: V(b_noso))
print("     subjects in that bundle:", b_noso["manifest"]["subjects"])

print("")
print("== 5b. does a LEGIT-SIGNED manifest with downgraded algs verify? ==")
b2 = copy.deepcopy(bundle)
b2["manifest"]["algs"] = {"hash": "MD5", "sig": "ML-DSA-44", "kem": "ML-KEM-512", "aead": "AES-128-GCM"}
sig = Q.mldsa65.sign(Q.canonical_json(b2["manifest"]), Q.unb64(kr.signer["dsa_sk"]))
b2["signature"] = base64.b64encode(sig).decode()
probe("re-signed manifest claiming MD5/AES-128-GCM/ML-DSA-44", lambda: V(b2))

print("")
print("== summary ==")
acc = [r for r in results if r[1] == "ACCEPTED"]
for label, st, detail in results:
    print("  %-9s %s" % (st, label))
print("")
print("ACCEPTED (attack surface): %d" % len(acc))
for a in acc:
    print("   *", a[0])
