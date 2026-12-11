#!/usr/bin/env python3
"""A6: in-toto export faithfulness.  A7: fully-consistent forged bundles."""
import sys, os, json, base64, subprocess, tempfile, copy
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import qbap_snapshot_A as Q

QBAP_CLI = "/workspace/qbap.py"
TMP = tempfile.mkdtemp(prefix="qbap-intoto-")
def w(n, d):
    p = os.path.join(TMP, n); open(p, "w").write(d); return p
sw = os.path.join(TMP,"agent.so"); open(sw,"wb").write(b"SOFTWARE v1")
md = os.path.join(TMP,"model.bin"); open(md,"wb").write(b"MODEL v1")
kr = Q.Keyring.generate("signer-1"); keys = os.path.join(TMP,"keys.json"); kr.save(keys)
trust = kr.trust_anchor()
sign_sk = Q.unb64(kr.signer["dsa_sk"])

def cli(args):
    r = subprocess.run([sys.executable, QBAP_CLI]+args, capture_output=True, text=True, cwd=TMP)
    return r.returncode, r.stdout, r.stderr

def forge(header, plaintext):
    """Build a FULLY CONSISTENT bundle from an arbitrary manifest header
    (correct ciphertext, correct AAD, correct signature)."""
    kem_pk = Q.unb64(kr.recipient["kem_pk"])
    kem_ct, ss = Q.mlkem768.encapsulate(kem_pk)
    header = copy.deepcopy(header)
    header["payload"]["kem_ciphertext"] = Q.b64(kem_ct)
    aad = Q.canonical_json(header)
    k = Q._derive_enc_key(ss, Q.unb64(header["context"]["nonce"]))
    ct = Q._sup_aes_gcm_encrypt(k, Q.unb64(header["payload"]["aead_nonce"]), plaintext, aad)
    manifest = dict(header)
    manifest["ciphertext_digest"] = Q.digest_str(ct)
    sig = Q.mldsa65.sign(Q.canonical_json(manifest), sign_sk)
    return {"qbap_version": "QBAP-v1", "manifest": manifest,
            "ciphertext": Q.b64(ct), "signature": Q.b64(sig)}

b = Q.seal(b"pay", software=sw, model=md, origin="spiffe://good/x", keyring=kr, signer_id="signer-1")
hdr = {k: v for k, v in b["manifest"].items() if k != "ciphertext_digest"}

print("=== A6.1 to_in_toto WITHOUT sign_sk (the CLI default: --keys is optional) ===")
env = Q.to_in_toto(b)
print("  envelope signatures:", env["signatures"], " <- count =", len(env["signatures"]))
st = json.loads(Q.unb64(env["payload"]))
print("  statement subjects:", [s["name"] for s in st["subject"]])
print("  predicate keys:", sorted(st["predicate"].keys()))
print("  manifest_signature present in predicate:", "manifest_signature" in st["predicate"])
print("  BUT is the manifest itself in the statement?  ->", "manifest" in st)

print("")
print("  --- can an attacker rewrite the exported statement? ---")
env2 = Q.to_in_toto(b)
st2 = json.loads(Q.unb64(env2["payload"]))
st2["predicate"]["origin"] = "spiffe://ATTACKER/evil"
st2["predicate"]["expires_at"] = "2099-01-01T00:00:00Z"
st2["subject"][0]["digest"]["sha384"] = "00" * 48
env2["payload"] = Q.b64(Q.canonical_json(st2))
print("  after rewriting origin/expiry/software digest -> envelope still has %d signature(s)" % len(env2["signatures"]))
print("  verify_in_toto(envelope) ->", Q.verify_in_toto(env2, Q.unb64(kr.signer["dsa_pk"])),
      " (False == NO signature protects the statement)")
print("  a naive consumer reading payload origin now sees:", json.loads(Q.unb64(env2["payload"]))["predicate"]["origin"])

print("")
print("=== A6.2 CLI default path (no --keys) ===")
bp = w("b.json", json.dumps(b, indent=2, sort_keys=True))
rc, out, err = cli(["in-toto", "--bundle", bp, "--out", os.path.join(TMP, "env_cli.json")])
envc = json.load(open(os.path.join(TMP, "env_cli.json")))
print("  rc=%d  signatures in CLI envelope: %d" % (rc, len(envc["signatures"])))
stc = json.loads(base64.b64decode(envc["payload"]))
print("  statement predicate.origin:", stc["predicate"]["origin"])
# tamper the CLI envelope
stc["predicate"]["origin"] = "spiffe://ATTACKER/evil"
envc["payload"] = base64.b64encode(json.dumps(stc, sort_keys=True, separators=(",",":")).encode()).decode()
print("  after tampering the CLI envelope: signatures =", len(envc["signatures"]),
      "-> nothing authenticates the statement")

print("")
print("=== A6.3 to_in_toto WITH sign_sk (--keys) ===")
env3 = Q.to_in_toto(b, sign_sk=sign_sk)
print("  signatures:", len(env3["signatures"]), "keyid:", env3["signatures"][0]["keyid"])
print("  verify_in_toto ->", Q.verify_in_toto(env3, Q.unb64(kr.signer["dsa_pk"])))
st3 = json.loads(Q.unb64(env3["payload"]))
st3["predicate"]["origin"] = "spiffe://ATTACKER/evil"
env3b = dict(env3); env3b["payload"] = Q.b64(Q.canonical_json(st3))
print("  after tampering origin -> verify_in_toto ->", Q.verify_in_toto(env3b, Q.unb64(kr.signer["dsa_pk"])))

print("")
print("=== A6.4 is the DSSE signature over the PAE (standard) or over the raw payload? ===")
payload = Q.unb64(env3["payload"])
pae = Q.dsse_pae(env3["payloadType"], payload)
print("  sig over PAE verifies:", Q.mldsa65.verify(Q.unb64(env3["signatures"][0]["sig"]), pae, Q.unb64(kr.signer["dsa_pk"])))
print("  sig over RAW payload verifies:", Q.mldsa65.verify(Q.unb64(env3["signatures"][0]["sig"]), payload, Q.unb64(kr.signer["dsa_pk"])))

print("")
print("=== A6.5 is the manifest_signature in the predicate checkable by a third party? ===")
print("  statement contains the manifest? ", "manifest" in st3)
print("  statement contains the 4 digests?  software=%s model=%s payload=%s" % (
    st3["subject"][0]["digest"], st3["subject"][1]["digest"], st3["subject"][2]["digest"]))
print("  -> a third party can check the DSSE sig, but NOT the manifest signature")
print("  -> the manifest signature is bound to a document that is not in the envelope")

print("")
print("=== A7.1 forged bundle: algs DOWNGRADED, fully consistent (re-encrypted) ===")
h = copy.deepcopy(hdr)
h["algs"] = {"hash": "MD5", "sig": "ML-DSA-44", "kem": "ML-KEM-512", "aead": "AES-128-GCM"}
fb = forge(h, b"pay")
try:
    m, pt = Q.verify_manifest(fb, trust)
    print("  ACCEPTED. manifest claims algs =", m["algs"])
    print("  ...but the verifier actually used ML-DSA-65 / AES-256-GCM / SHA-384")
    envf = Q.to_in_toto(fb, sign_sk=sign_sk)
    stf = json.loads(Q.unb64(envf["payload"]))
    print("  in-toto predicate.algs exported to downstream:", stf["predicate"]["algs"])
except Exception as e:
    print("  REJECTED:", e)

print("")
print("=== A7.2 forged bundle: EXTRA subject 'dataset' that the QBAP layer binds ===")
h = copy.deepcopy(hdr)
h["subjects"]["dataset"] = {"name": "train-set", "digest": Q.digest_str(b"dataset bytes")}
fb2 = forge(h, b"pay")
try:
    m, pt = Q.verify_manifest(fb2, trust)
    print("  QBAP layer ACCEPTED. bound subjects:", sorted(m["subjects"].keys()))
    envf = Q.to_in_toto(fb2, sign_sk=sign_sk)
    stf = json.loads(Q.unb64(envf["payload"]))
    print("  in-toto export subjects:", [s["name"] for s in stf["subject"]])
    print("  -> 'dataset' subject is DROPPED by the export:", "dataset" in json.dumps(stf))
except Exception as e:
    print("  REJECTED:", e)

print("")
print("=== A7.3 forged bundle: subject digest with a WRONG algorithm prefix ===")
h = copy.deepcopy(hdr)
h["subjects"]["model"]["digest"] = "md5:" + "aa" * 16
fb3 = forge(h, b"pay")
try:
    m, pt = Q.verify_manifest(fb3, trust)
    print("  ACCEPTED. manifest model digest =", m["subjects"]["model"]["digest"])
    envf = Q.to_in_toto(fb3, sign_sk=sign_sk)
    stf = json.loads(Q.unb64(envf["payload"]))
    print("  in-toto export claims digest algorithm:", list(stf["subject"][1]["digest"].keys()),
          "value:", stf["subject"][1]["digest"])
    print("  -> export hardcodes the 'sha384' key regardless of the manifest prefix")
except Exception as e:
    print("  REJECTED:", e)

print("")
print("=== A7.4 forged bundle: subject digest with NO prefix at all ===")
h = copy.deepcopy(hdr)
h["subjects"]["model"]["digest"] = "abcd1234"
fb4 = forge(h, b"pay")
try:
    m, pt = Q.verify_manifest(fb4, trust)
    print("  QBAP ACCEPTED (no digest-format validation)")
    try:
        envf = Q.to_in_toto(fb4, sign_sk=sign_sk)
        print("  export ok")
    except Exception as e:
        print("  export CRASHES:", type(e).__name__, e)
except Exception as e:
    print("  REJECTED:", e)
