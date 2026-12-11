#!/usr/bin/env python3
"""A3: CANONICALIZATION + parser-differential attacks."""
import sys, os, json, base64, copy, subprocess, tempfile, hashlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import qbap_snapshot_A as Q

QBAP_CLI = "/workspace/qbap.py"
TMP = tempfile.mkdtemp(prefix="qbap-canon-")
def w(n, d):
    p = os.path.join(TMP, n)
    if isinstance(d, (bytes, bytearray)): open(p, "wb").write(d)
    else: open(p, "w").write(d)
    return p

sw = w("agent.so", b"SOFTWARE v1"); md = w("model.bin", b"MODEL v1")
pay = w("pay.bin", b"secret payload")
kr = Q.Keyring.generate("signer-1")
keys = os.path.join(TMP, "keys.json"); kr.save(keys)
bundle = Q.seal(open(pay,"rb").read(), software=sw, model=md, origin="spiffe://o/x",
                keyring=kr, signer_id="signer-1")
bpath = w("bundle.json", json.dumps(bundle, indent=2, sort_keys=True))

def cli(args):
    r = subprocess.run([sys.executable, QBAP_CLI] + args, capture_output=True, text=True, cwd=TMP)
    return r.returncode, r.stdout, r.stderr

print("=== A3.0 canonical_json unit probes ===")
cj = Q.canonical_json
probes = [
    ("int 1 vs float 1.0", lambda: cj({"a": 1}) == cj({"a": 1.0})),
    ("-0 vs 0",            lambda: cj({"a": -0}) == cj({"a": 0})),
    ("1e2 vs 100",         lambda: cj({"a": 100}) == cj({"a": 1e2})),
    ("NFC vs NFD unicode", lambda: cj({"a": "\u00e9"}) == cj({"a": "e\u0301"})),
    ("True vs 1",          lambda: cj({"a": True}) == cj({"a": 1})),
    ("key order irrelevant", lambda: cj({"b":1,"a":2}) == cj({"a":2,"b":1})),
]
for name, fn in probes:
    try:
        print("  %-26s equal=%s" % (name, fn()))
    except Exception as e:
        print("  %-26s EXCEPTION %s: %s" % (name, type(e).__name__, e))

print("")
print("  raw bytes -0 :", cj({"a": -0}))
print("  raw bytes 0  :", cj({"a": 0}))
print("  float rejected:", end=" ")
try:
    cj({"a": 1.0}); print("NO -- accepted!")
except TypeError as e:
    print("TypeError: %s" % e)
print("  NFC vs NFD bytes differ:", cj({"a":"\u00e9"}) != cj({"a":"e\u0301"}))
print("  big int 2**64:", cj({"a": 2**64}))

print("")
print("=== A3.1 verifier RE-CANONICALIZES (wire bytes not authenticated) ===")
# reformat the manifest with different key order + whitespace: must still verify
reordered = json.dumps(bundle, sort_keys=False, indent=8)  # different byte layout
rp = w("reordered.json", reordered)
rc, out, err = cli(["verify", "--bundle", rp, "--keys", keys])
print("  reordered/whitespaced bundle verify rc=%d  (0 => verifier re-canonicalizes, not byte-authenticated)" % rc)
print("   ", out.strip().splitlines()[0] if out else err.strip()[:120])

print("")
print("=== A3.2 DUPLICATE JSON KEYS (RFC 8785 3.2.3 requires rejecting them) ===")
raw = json.dumps(bundle)
# inject a duplicate "origin" key EARLY with an attacker value; real one still later -> last wins
manifest_json = json.dumps(bundle["manifest"], sort_keys=True)
dup = manifest_json.replace('"context": {', '"context": {"origin": "spiffe://ATTACKER/evil",', 1)
mutated = raw.replace(manifest_json, dup, 1)
dp = w("dup_origin_early.json", mutated)
rc, out, err = cli(["verify", "--bundle", dp, "--keys", keys])
print("  duplicate origin key injected BEFORE the real one:")
print("    rc=%d out=%s err=%s" % (rc, out.strip()[:80], err.strip()[:120]))
print("    -> attacker value ignored (python json keeps LAST): VERIFIED means the dup was silently dropped")
# duplicate key LAST with attacker value -> last wins -> should FAIL signature
dup2 = manifest_json.replace('"origin": "spiffe://o/x"', '"origin": "spiffe://o/x", "origin": "spiffe://ATTACKER/evil"', 1)
mutated2 = raw.replace(manifest_json, dup2, 1)
dp2 = w("dup_origin_last.json", mutated2)
rc, out, err = cli(["verify", "--bundle", dp2, "--keys", keys])
print("  duplicate origin key placed LAST (attacker value wins):")
print("    rc=%d err=%s" % (rc, err.strip()[:140]))

print("")
print("=== A3.3 float / NaN / Infinity / lone surrogate in the manifest ===")
for label, inject in [
    ("float 1.0", lambda s: s.replace('"version": "QBAP-v1"', '"version": "QBAP-v1", "zz": 1.0')),
    ("NaN",       lambda s: s.replace('"version": "QBAP-v1"', '"version": "QBAP-v1", "zz": NaN')),
    ("Infinity",  lambda s: s.replace('"version": "QBAP-v1"', '"version": "QBAP-v1", "zz": Infinity')),
    ("lone surrogate", lambda s: s.replace('"version": "QBAP-v1"', '"version": "QBAP-v1", "zz": "\\ud800"')),
]:
    try:
        mm = json.loads(manifest_json)
        mm2 = json.loads(inject(manifest_json))
        p = w("inj.json", json.dumps(bundle["manifest"] if False else None))
    except Exception as e:
        pass
    try:
        obj = json.loads(inject(manifest_json))
        b2 = copy.deepcopy(bundle); b2["manifest"] = obj
        p = w("inj_%s.json" % label.replace(" ","_"), json.dumps(b2))
        rc, out, err = cli(["verify", "--bundle", p, "--keys", keys])
        print("  %-16s rc=%d  err=%s" % (label, rc, (err.strip().splitlines()[-1] if err.strip() else out.strip()[:80])[:130]))
    except Exception as e:
        print("  %-16s (build error) %s: %s" % (label, type(e).__name__, e))

print("")
print("=== A3.4 does the AAD used at verify equal the AAD used at seal? (byte compare) ===")
CAP = []
_re = Q._sup_aes_gcm_encrypt; _rd = Q._sup_aes_gcm_decrypt
Q._sup_aes_gcm_encrypt = lambda k,n,p,a=b"": (CAP.append(("enc",a)), _re(k,n,p,a))[1]
Q._sup_aes_gcm_decrypt = lambda k,n,c,a=b"": (CAP.append(("dec",a)), _rd(k,n,c,a))[1]
b3 = Q.seal(b"x", software=sw, model=md, origin="o", keyring=kr, signer_id="signer-1")
Q.verify_manifest(b3, kr.trust_anchor())
enc_aad = [c for c in CAP if c[0]=="enc"][0][1]
dec_aad = [c for c in CAP if c[0]=="dec"][0][1]
print("  seal AAD == verify AAD -> %s (%d bytes each)" % (enc_aad == dec_aad, len(enc_aad)))
