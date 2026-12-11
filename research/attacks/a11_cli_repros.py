#!/usr/bin/env python3
"""A11: CLI-level reproductions for the report (copy-pasteable)."""
import sys, os, json, base64, subprocess, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import qbap_snapshot_A as Q

QBAP_CLI = "/workspace/qbap.py"
TMP = tempfile.mkdtemp(prefix="qbap-repro-")
def w(n,d):
    p=os.path.join(TMP,n)
    if isinstance(d,(bytes,bytearray)): open(p,"wb").write(d)
    else: open(p,"w").write(d)
    return p
sw = w("agent.so", b"SOFTWARE v1"); md = w("model.bin", b"MODEL v1"); pay = w("pay.bin", b"pay")
kr = Q.Keyring.generate("signer-1"); w("keys.json", json.dumps(kr.to_json()))

def cli(args):
    r = subprocess.run([sys.executable, QBAP_CLI]+args, capture_output=True, text=True, cwd=TMP)
    return r.returncode, r.stdout.strip(), r.stderr.strip()

print("### R1: bundle with NO software and NO model subject verifies")
cli(["keygen","--out",os.path.join(TMP,"k2.json"),"--signer-id","s1"])
b = Q.seal(b"pay", origin="spiffe://o/x", keyring=kr, signer_id="signer-1")
w("no_subjects.json", json.dumps(b, indent=2, sort_keys=True))
print("   $ qbap.py verify --bundle no_subjects.json --keys keys.json")
rc,out,err = cli(["verify","--bundle",os.path.join(TMP,"no_subjects.json"),"--keys",os.path.join(TMP,"keys.json")])
print("   rc=%d  out=%s" % (rc, out.replace("\n"," | ")[:110]))

print("")
print("### R2: default in-toto export has ZERO signatures")
b2 = Q.seal(b"pay", software=sw, model=md, origin="spiffe://o/x", keyring=kr, signer_id="signer-1")
w("full.json", json.dumps(b2, indent=2, sort_keys=True))
rc,out,err = cli(["in-toto","--bundle",os.path.join(TMP,"full.json"),"--out",os.path.join(TMP,"env.json")])
env = json.load(open(os.path.join(TMP,"env.json")))
print("   $ qbap.py in-toto --bundle full.json")
print("   rc=%d  envelope['signatures'] = %r" % (rc, env["signatures"]))
st = json.loads(base64.b64decode(env["payload"]))
st["predicate"]["origin"] = "spiffe://ATTACKER/evil"
env["payload"] = base64.b64encode(json.dumps(st,sort_keys=True,separators=(",",":")).encode()).decode()
w("env_tampered.json", json.dumps(env, indent=2, sort_keys=True))
rc,out,err = cli(["in-toto","--bundle",os.path.join(TMP,"full.json"),"--keys",os.path.join(TMP,"keys.json"),"--out",os.path.join(TMP,"env2.json")])
env2 = json.load(open(os.path.join(TMP,"env2.json")))
print("   with --keys: signatures=%d, verify_in_toto(tampered)=%s" %
      (len(env2["signatures"]),
       Q.verify_in_toto(env2, Q.unb64(kr.signer["dsa_pk"]))))

print("")
print("### R3: in-toto export of a bundle that verify REJECTS (export signs it)")
bad = json.loads(json.dumps(b2)); bad["manifest"]["context"]["origin"] = "spiffe://ATTACKER/evil"
w("tampered.json", json.dumps(bad, indent=2, sort_keys=True))
rc,out,err = cli(["verify","--bundle",os.path.join(TMP,"tampered.json"),"--keys",os.path.join(TMP,"keys.json")])
print("   verify  -> rc=%d  %s" % (rc, err[:80]))
rc,out,err = cli(["in-toto","--bundle",os.path.join(TMP,"tampered.json"),"--keys",os.path.join(TMP,"keys.json"),"--out",os.path.join(TMP,"env3.json")])
env3 = json.load(open(os.path.join(TMP,"env3.json")))
st3 = json.loads(base64.b64decode(env3["payload"]))
print("   in-toto -> rc=%d  exported origin=%s  signatures=%d" % (rc, st3["predicate"]["origin"], len(env3["signatures"])))
print("   verify_in_toto(exported envelope) =", Q.verify_in_toto(env3, Q.unb64(kr.signer["dsa_pk"])),
      " <- the exporter SIGNED the attacker manifest")

print("")
print("### R4: failed artifact check burns the nonce")
led = os.path.join(TMP,"L.txt")
wrong = w("wrong.bin", b"WRONG")
rc,out,err = cli(["verify","--bundle",os.path.join(TMP,"full.json"),"--keys",os.path.join(TMP,"keys.json"),"--ledger",led,"--model",wrong])
print("   verify --ledger L --model wrong.bin -> rc=%d  %s" % (rc, err[:95]))
print("   ledger now contains:", open(led).read().strip()[:40])
rc,out,err = cli(["verify","--bundle",os.path.join(TMP,"full.json"),"--keys",os.path.join(TMP,"keys.json"),"--ledger",led,"--model",md])
print("   re-verify with the CORRECT model -> rc=%d  %s" % (rc, err[:80]))

print("")
print("### R5: replay without --ledger")
for i in range(3):
    rc,out,err = cli(["verify","--bundle",os.path.join(TMP,"full.json"),"--keys",os.path.join(TMP,"keys.json")])
    print("   attempt %d -> rc=%d %s" % (i+1, rc, out.splitlines()[0] if out else ""))
