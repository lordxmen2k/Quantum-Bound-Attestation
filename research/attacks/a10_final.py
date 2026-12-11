#!/usr/bin/env python3
"""A10: final checks - export of unverified bundles, export of subject-less
bundles, partial artifact checks, ledger race, CLI expires-in."""
import sys, os, json, base64, copy, subprocess, tempfile, threading
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import qbap_snapshot_A as Q

QBAP_CLI = "/workspace/qbap.py"
TMP = tempfile.mkdtemp(prefix="qbap-a10-")
def w(n,d):
    p=os.path.join(TMP,n)
    if isinstance(d,(bytes,bytearray)): open(p,"wb").write(d)
    else: open(p,"w").write(d)
    return p
sw = w("agent.so", b"SOFTWARE v1"); md = w("model.bin", b"MODEL v1")
pay = w("pay.bin", b"pay")
kr = Q.Keyring.generate("signer-1"); keys = w("keys.json", json.dumps(kr.to_json()))
trust = kr.trust_anchor()

def cli(args):
    r = subprocess.run([sys.executable, QBAP_CLI]+args, capture_output=True, text=True, cwd=TMP)
    return r.returncode, r.stdout, r.stderr

b = Q.seal(b"pay", software=sw, model=md, origin="spiffe://good/x", keyring=kr, signer_id="signer-1")
bp = w("b.json", json.dumps(b, indent=2, sort_keys=True))

print("=== A10.1 does the CLI export an in-toto attestation for a TAMPERED bundle? ===")
bad = copy.deepcopy(b)
bad["manifest"]["context"]["origin"] = "spiffe://ATTACKER/evil"
bp2 = w("bad.json", json.dumps(bad, indent=2, sort_keys=True))
rc,out,err = cli(["verify","--bundle",bp2,"--keys",keys])
print("  verify tampered bundle: rc=%d %s" % (rc, err.strip()[:70]))
rc,out,err = cli(["in-toto","--bundle",bp2,"--keys",keys,"--out",os.path.join(TMP,"env_bad.json")])
print("  in-toto export of the SAME tampered bundle: rc=%d" % rc)
if rc == 0:
    env = json.load(open(os.path.join(TMP,"env_bad.json")))
    st = json.loads(base64.b64decode(env["payload"]))
    print("  exported statement origin:", st["predicate"]["origin"])
    print("  exported signatures:", len(env["signatures"]))
    print("  -> the export command performs NO verification; it will happily attest a")
    print("     bundle that verify rejects. (fail-open in the export path)")

print("")
print("=== A10.2 export of a bundle with NO software/model subject ===")
b3 = Q.seal(b"pay", origin="spiffe://good/x", keyring=kr, signer_id="signer-1")
bp3 = w("b3.json", json.dumps(b3, indent=2, sort_keys=True))
rc,out,err = cli(["in-toto","--bundle",bp3,"--keys",keys,"--out",os.path.join(TMP,"env3.json")])
env = json.load(open(os.path.join(TMP,"env3.json")))
st = json.loads(base64.b64decode(env["payload"]))
print("  rc=%d subjects: %s" % (rc, [s["name"] for s in st["subject"]]))
print("  -> the statement asserts only the encrypted payload; nothing signals that")
print("     software/model binding was absent.")

print("")
print("=== A10.3 partial artifact checking: --software only ===")
wrong = w("wrong.bin", b"WRONG MODEL")
rc,out,err = cli(["verify","--bundle",bp,"--keys",keys,"--software",sw])
print("  verify --software (correct sw, WRONG model file present, --model omitted): rc=%d" % rc)
print("  -> the model on disk is NEVER compared unless the caller passes --model.")

print("")
print("=== A10.4 ledger race: check() then record() are not atomic ===")
import inspect
src = inspect.getsource(Q.verify_manifest)
print("  verify_manifest body lines mentioning ledger:")
for i, line in enumerate(src.splitlines()):
    if "ledger" in line:
        print("    ", line.strip())

print("")
print("=== A10.5 CLI seal --expires-in edge values ===")
for val in ["-1", "0", "99999999"]:
    rc,out,err = cli(["seal","--payload",pay,"--software",sw,"--model",md,"--origin","o://x",
                       "--keys",keys,"--out",os.path.join(TMP,"s%s.json" % val),"--expires-in",val])
    if rc != 0:
        print("  expires-in=%-10s seal rc=%d %s" % (val, rc, err.strip()[:60])); continue
    sb = json.load(open(os.path.join(TMP,"s%s.json" % val)))
    rc2,out2,err2 = cli(["verify","--bundle",os.path.join(TMP,"s%s.json" % val),"--keys",keys])
    print("  expires-in=%-10s -> expires_at=%s  verify rc=%d %s" %
          (val, sb["manifest"]["context"]["expires_at"], rc2, (err2.strip()[:50] or "VERIFIED")))
