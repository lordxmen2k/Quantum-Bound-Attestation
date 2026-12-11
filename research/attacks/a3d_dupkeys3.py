#!/usr/bin/env python3
"""A3.2-redo part 3: duplicate manifest / signature / ciphertext at bundle level."""
import sys, os, json, base64, subprocess, tempfile, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import qbap_snapshot_A as Q

QBAP_CLI = "/workspace/qbap.py"
TMP = tempfile.mkdtemp(prefix="qbap-dup3-")
def w(n, d):
    p = os.path.join(TMP, n); open(p, "w").write(d); return p
sw = os.path.join(TMP,"agent.so"); open(sw,"wb").write(b"SOFTWARE v1")
md = os.path.join(TMP,"model.bin"); open(md,"wb").write(b"MODEL v1")
kr = Q.Keyring.generate("signer-1"); keys = os.path.join(TMP,"keys.json"); kr.save(keys)
bundle = Q.seal(b"secret payload", software=sw, model=md, origin="spiffe://good/x",
                keyring=kr, signer_id="signer-1")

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

def build_bundle_text(members):
    """members: list of (key, raw_json_value_text)"""
    body = ",\n".join('  %s: %s' % (json.dumps(k), v) for k, v in members)
    return "{\n" + body + "\n}"

m_txt = json.dumps(bundle["manifest"], indent=2, sort_keys=True)
am = json.loads(m_txt)
am["context"]["origin"] = "spiffe://ATTACKER/evil"
am_txt = json.dumps(am, indent=2, sort_keys=True)

print("=== CASE 4: duplicate top-level 'manifest' key, attacker manifest LAST ===")
mem = [("manifest", m_txt), ("manifest", am_txt)]
for k in ("ciphertext", "qbap_version", "signature"):
    mem.append((k, json.dumps(bundle[k])))
mut = build_bundle_text(mem)
p = w("dup_manifest.json", mut)
obj = json.loads(mut)
print("  dupkeys=%s  origin seen=%s" % (dup_pairs(mut), obj["manifest"]["context"]["origin"]))
rc,out,err = cli(["verify","--bundle",p,"--keys",keys])
print("  rc=%d  %s" % (rc, (err.strip()[:130] or out.strip()[:80])))

print("")
print("=== CASE 4b: duplicate 'manifest', HONEST manifest LAST ===")
mem = [("manifest", am_txt), ("manifest", m_txt)]
for k in ("ciphertext", "qbap_version", "signature"):
    mem.append((k, json.dumps(bundle[k])))
mut = build_bundle_text(mem)
p = w("dup_manifest2.json", mut)
obj = json.loads(mut)
print("  dupkeys=%s  origin seen=%s" % (dup_pairs(mut), obj["manifest"]["context"]["origin"]))
rc,out,err = cli(["verify","--bundle",p,"--keys",keys])
print("  rc=%d  %s" % (rc, (err.strip()[:130] or out.strip()[:80])))

print("")
print("=== CASE 5: duplicate 'signature', attacker sig LAST ===")
mem = [("ciphertext", json.dumps(bundle["ciphertext"])),
       ("manifest", m_txt),
       ("qbap_version", json.dumps(bundle["qbap_version"])),
       ("signature", json.dumps(bundle["signature"])),
       ("signature", json.dumps(base64.b64encode(b"\x00"*3309).decode()))]
mut = build_bundle_text(mem)
p = w("dup_sig.json", mut)
print("  dupkeys=%s" % dup_pairs(mut))
rc,out,err = cli(["verify","--bundle",p,"--keys",keys])
print("  rc=%d  %s" % (rc, (err.strip()[:130] or out.strip()[:80])))

print("")
print("=== CASE 6: duplicate 'ciphertext', attacker ct LAST ===")
mem = [("ciphertext", json.dumps(bundle["ciphertext"])),
       ("ciphertext", json.dumps(base64.b64encode(b"\x00"*64).decode())),
       ("manifest", m_txt),
       ("qbap_version", json.dumps(bundle["qbap_version"])),
       ("signature", json.dumps(bundle["signature"]))]
mut = build_bundle_text(mem)
p = w("dup_ct.json", mut)
rc,out,err = cli(["verify","--bundle",p,"--keys",keys])
print("  rc=%d  %s" % (rc, (err.strip()[:130] or out.strip()[:80])))

print("")
print("=== CASE 7: in-toto export with duplicate origin injected FIRST ===")
i = mut_m = m_txt.index('"context": {') + len('"context": {')
mut_m2 = m_txt[:i] + '\n    "origin": "spiffe://ATTACKER/evil",' + m_txt[i:]
mem = [("ciphertext", json.dumps(bundle["ciphertext"])),
       ("manifest", mut_m2),
       ("qbap_version", json.dumps(bundle["qbap_version"])),
       ("signature", json.dumps(bundle["signature"]))]
mut = build_bundle_text(mem)
p = w("dup_ctx.json", mut)
print("  dupkeys=%s" % dup_pairs(mut))
rc,out,err = cli(["in-toto","--bundle",p,"--keys",keys,"--out",os.path.join(TMP,"env.json")])
if rc == 0:
    env = json.load(open(os.path.join(TMP,"env.json")))
    st = json.loads(base64.b64decode(env["payload"]))
    print("  exported predicate origin:", st["predicate"]["origin"])
    print("  exported signature count:", len(env["signatures"]))
else:
    print("  rc=%d %s" % (rc, err.strip()[:130]))
