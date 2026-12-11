#!/usr/bin/env python3
"""A3.2-redo: duplicate JSON keys, done correctly (verify the injection landed)."""
import sys, os, json, base64, subprocess, tempfile, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import qbap_snapshot_A as Q

QBAP_CLI = "/workspace/qbap.py"
TMP = tempfile.mkdtemp(prefix="qbap-dup-")
def w(n, d):
    p = os.path.join(TMP, n); open(p, "w").write(d); return p

sw = os.path.join(TMP,"agent.so"); open(sw,"wb").write(b"SOFTWARE v1")
md = os.path.join(TMP,"model.bin"); open(md,"wb").write(b"MODEL v1")
kr = Q.Keyring.generate("signer-1")
keys = os.path.join(TMP,"keys.json"); kr.save(keys)
bundle = Q.seal(b"secret payload", software=sw, model=md, origin="spiffe://good/x",
                keyring=kr, signer_id="signer-1")
raw = json.dumps(bundle, indent=2, sort_keys=True)
bpath = w("bundle.json", raw)

def cli(args):
    r = subprocess.run([sys.executable, QBAP_CLI]+args, capture_output=True, text=True, cwd=TMP)
    return r.returncode, r.stdout, r.stderr

def parse_dups(text):
    """return list of duplicated key paths + the value python's json keeps"""
    dups = []
    def hook(pairs):
        seen = collections.Counter(k for k,_ in pairs)
        for k,c in seen.items():
            if c > 1:
                dups.append((k, [v for kk,v in pairs if kk==k]))
        return dict(pairs)
    obj = json.loads(text, object_pairs_hook=hook)
    return obj, dups

ORIG = '"origin": "spiffe://good/x"'
print("raw bundle contains origin literal:", ORIG in raw)

print("")
print("--- CASE 1: duplicate origin key, ATTACKER value placed LAST (python json keeps last) ---")
mut = raw.replace(ORIG, '"origin": "spiffe://good/x",\n    "origin": "spiffe://ATTACKER/evil"', 1)
assert mut != raw, "injection failed"
p = w("dup_last.json", mut)
obj, dups = parse_dups(mut)
print("   injected duplicates detected by parser:", dups)
print("   origin as python json sees it:", obj["manifest"]["context"]["origin"])
rc,out,err = cli(["verify","--bundle",p,"--keys",keys])
print("   CLI rc=%d" % rc)
print("   stdout:", out.strip()[:200].replace("\n"," | "))
print("   stderr:", err.strip()[:200])

print("")
print("--- CASE 2: duplicate origin key, ATTACKER value placed FIRST (python json keeps last = honest) ---")
mut2 = raw.replace('"origin": "spiffe://good/x"', '"origin": "spiffe://ATTACKER/evil",\n    "origin": "spiffe://good/x"', 1)
assert mut2 != raw
p2 = w("dup_first.json", mut2)
obj2, dups2 = parse_dups(mut2)
print("   injected duplicates detected by parser:", dups2)
print("   origin as python json sees it:", obj2["manifest"]["context"]["origin"])
rc,out,err = cli(["verify","--bundle",p2,"--keys",keys])
print("   CLI rc=%d  stdout=%s" % (rc, out.strip().splitlines()[0] if out.strip() else "", ))
print("   stderr:", err.strip()[:200])

print("")
print("--- CASE 3: duplicate 'subjects' key, attacker block LAST ---")
subj = '"model": {\n      "digest": "%s",\n      "name": "model"\n    }' % bundle["manifest"]["subjects"]["model"]["digest"]
print("   model block found:", subj in raw)
mut3 = raw.replace(subj, subj + ',\n    "model": {\n      "digest": "sha384:' + "00"*48 + '",\n      "name": "evil"\n    }', 1)
assert mut3 != raw
p3 = w("dup_subject.json", mut3)
obj3, dups3 = parse_dups(mut3)
print("   duplicates detected:", [d[0] for d in dups3])
print("   model digest as python json sees it:", obj3["manifest"]["subjects"]["model"]["digest"][:30])
rc,out,err = cli(["verify","--bundle",p3,"--keys",keys])
print("   CLI rc=%d  stderr=%s" % (rc, err.strip()[:180]))

print("")
print("--- CASE 4: duplicate top-level 'manifest' key in the BUNDLE, attacker manifest LAST ---")
# bundle-level duplicate: {"manifest": {...honest...}, "manifest": {...attacker...}}
mb = bundle["manifest"]
attacker_manifest = dict(mb)
attacker_manifest["context"] = dict(mb["context"]); attacker_manifest["context"]["origin"] = "spiffe://ATTACKER/evil"
raw_m = json.dumps(bundle["manifest"], indent=2, sort_keys=True)
raw_am = json.dumps(attacker_manifest, indent=2, sort_keys=True)
mut4 = raw.replace(raw_m, raw_m + ",\n" + raw_am, 1)
assert mut4 != raw
p4 = w("dup_manifest.json", mut4)
obj4, dups4 = parse_dups(mut4)
print("   duplicates detected:", [d[0] for d in dups4])
print("   origin as python json sees it:", obj4["manifest"]["context"]["origin"])
rc,out,err = cli(["verify","--bundle",p4,"--keys",keys])
print("   CLI rc=%d  stdout=%s" % (rc, out.strip().splitlines()[0] if out.strip() else ""))
print("   stderr:", err.strip()[:200])

print("")
print("--- CASE 5: duplicate 'signature' key, attacker's signature LAST ---")
mut5 = raw.replace('"signature": "%s"' % bundle["signature"],
                    '"signature": "%s",\n  "signature": "%s"' % (bundle["signature"], base64.b64encode(b"\x00"*3309).decode()), 1)
assert mut5 != raw
p5 = w("dup_sig.json", mut5)
rc,out,err = cli(["verify","--bundle",p5,"--keys",keys])
print("   CLI rc=%d  stderr=%s" % (rc, err.strip()[:180]))
