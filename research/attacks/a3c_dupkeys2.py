#!/usr/bin/env python3
"""A3.2-redo part 2: duplicate keys in subjects / bundle / signature."""
import sys, os, json, base64, subprocess, tempfile, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import qbap_snapshot_A as Q

QBAP_CLI = "/workspace/qbap.py"
TMP = tempfile.mkdtemp(prefix="qbap-dup2-")
def w(n, d):
    p = os.path.join(TMP, n); open(p, "w").write(d); return p
sw = os.path.join(TMP,"agent.so"); open(sw,"wb").write(b"SOFTWARE v1")
md = os.path.join(TMP,"model.bin"); open(md,"wb").write(b"MODEL v1")
kr = Q.Keyring.generate("signer-1"); keys = os.path.join(TMP,"keys.json"); kr.save(keys)
bundle = Q.seal(b"secret payload", software=sw, model=md, origin="spiffe://good/x",
                keyring=kr, signer_id="signer-1")
raw = json.dumps(bundle, indent=2, sort_keys=True)

def cli(args):
    r = subprocess.run([sys.executable, QBAP_CLI]+args, capture_output=True, text=True, cwd=TMP)
    return r.returncode, r.stdout, r.stderr

def dup_pairs(text):
    out = []
    def hook(pairs):
        c = collections.Counter(k for k,_ in pairs)
        for k,n in c.items():
            if n > 1: out.append(k)
        return dict(pairs)
    json.loads(text, object_pairs_hook=hook)
    return out

def insert_dup(text, objname, dup_line, where):
    anchor = '"' + objname + '": {'
    i = text.index(anchor) + len(anchor)
    if where == "start":
        return text[:i] + "\n      " + dup_line + "," + text[i:]
    depth = 1; j = i
    while depth:
        if text[j] == "{": depth += 1
        elif text[j] == "}": depth -= 1
        j += 1
    close = text.rindex("\n", i, j)
    return text[:close] + ",\n      " + dup_line + text[close:]

EVIL_MODEL = '"model": {"digest": "sha384:' + "00"*48 + '", "name": "evil-model"}'
EVIL_SW    = '"software": {"digest": "sha384:' + "00"*48 + '", "name": "evil-sw"}'

print("=== CASE 3: duplicate 'model' subject inside subjects{} ===")
for where in ("start", "end"):
    mut = insert_dup(raw, "subjects", EVIL_MODEL, where)
    p = w("dup_model_" + where + ".json", mut)
    dupk = dup_pairs(mut)
    obj = json.loads(mut)
    seen = obj["manifest"]["subjects"]["model"]["digest"][:24]
    rc,out,err = cli(["verify","--bundle",p,"--keys",keys])
    print("  where=%-5s dupkeys=%s  model digest seen=%s  rc=%d  %s" %
          (where, dupk, seen, rc, (err.strip()[:90] or out.strip()[:60])))

print("")
print("=== CASE 3b: duplicate 'software' subject inside subjects{} ===")
for where in ("start", "end"):
    mut = insert_dup(raw, "subjects", EVIL_SW, where)
    p = w("dup_sw_" + where + ".json", mut)
    obj = json.loads(mut)
    seen = obj["manifest"]["subjects"]["software"]["digest"][:24]
    rc,out,err = cli(["verify","--bundle",p,"--keys",keys])
    print("  where=%-5s dupkeys=%s  sw digest seen=%s  rc=%d  %s" %
          (where, dup_pairs(mut), seen, rc, (err.strip()[:90] or out.strip()[:60])))

print("")
print("=== CASE 4: duplicate top-level manifest, attacker manifest LAST ===")
am = json.loads(raw)
am["manifest"]["context"]["origin"] = "spiffe://ATTACKER/evil"
raw_am = json.dumps(am["manifest"], indent=2, sort_keys=True)
raw_m = json.dumps(bundle["manifest"], indent=2, sort_keys=True)
mut = raw.replace(raw_m, raw_m + ",\n  " + raw_am, 1)
assert mut != raw
p = w("dup_manifest.json", mut)
obj = json.loads(mut)
print("  dupkeys=%s  origin seen=%s" % (dup_pairs(mut), obj["manifest"]["context"]["origin"]))
rc,out,err = cli(["verify","--bundle",p,"--keys",keys])
print("  rc=%d  %s" % (rc, (err.strip()[:120] or out.strip()[:80])))

print("")
print("=== CASE 5: duplicate signature at bundle level, attacker sig LAST ===")
mut = raw.replace('"signature": "' + bundle["signature"] + '"',
                  '"signature": "' + bundle["signature"] + '",\n  "signature": "' +
                  base64.b64encode(b"\x00"*3309).decode() + '"', 1)
assert mut != raw
p = w("dup_sig.json", mut)
print("  dupkeys=%s" % dup_pairs(mut))
rc,out,err = cli(["verify","--bundle",p,"--keys",keys])
print("  rc=%d  %s" % (rc, (err.strip()[:120] or out.strip()[:80])))

print("")
print("=== CASE 6: duplicate ciphertext at bundle level, attacker ct LAST ===")
mut = raw.replace('"ciphertext": "' + bundle["ciphertext"] + '"',
                  '"ciphertext": "' + bundle["ciphertext"] + '",\n  "ciphertext": "' +
                  base64.b64encode(b"\x00"*64).decode() + '"', 1)
assert mut != raw
p = w("dup_ct.json", mut)
rc,out,err = cli(["verify","--bundle",p,"--keys",keys])
print("  rc=%d  %s" % (rc, (err.strip()[:120] or out.strip()[:80])))

print("")
print("=== CASE 7: in-toto export with a duplicate injected first ===")
mut = insert_dup(raw, "context", '"origin": "spiffe://ATTACKER/evil"', "start")
p = w("dup_ctx_start.json", mut)
rc,out,err = cli(["in-toto","--bundle",p,"--keys",keys,"--out",os.path.join(TMP,"env.json")])
if rc == 0:
    env = json.load(open(os.path.join(TMP,"env.json")))
    st = json.loads(base64.b64decode(env["payload"]))
    print("  exported predicate origin:", st["predicate"]["origin"])
    print("  exported signatures:", len(env["signatures"]))
else:
    print("  rc=%d %s" % (rc, err.strip()[:120]))
