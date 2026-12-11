#!/usr/bin/env python3
"""A5: REPLAY protection, nonce uniqueness, clock handling."""
import sys, os, json, base64, subprocess, tempfile, datetime, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import qbap_snapshot_A as Q

QBAP_CLI = "/workspace/qbap.py"
TMP = tempfile.mkdtemp(prefix="qbap-replay-")
def w(n, d):
    p = os.path.join(TMP, n); open(p, "w").write(d); return p
sw = os.path.join(TMP,"agent.so"); open(sw,"wb").write(b"SOFTWARE v1")
md = os.path.join(TMP,"model.bin"); open(md,"wb").write(b"MODEL v1")
kr = Q.Keyring.generate("signer-1"); keys = os.path.join(TMP,"keys.json"); kr.save(keys)
trust = kr.trust_anchor()

def cli(args):
    r = subprocess.run([sys.executable, QBAP_CLI]+args, capture_output=True, text=True, cwd=TMP)
    return r.returncode, r.stdout, r.stderr

b = Q.seal(b"pay", software=sw, model=md, origin="spiffe://o/x", keyring=kr, signer_id="signer-1")
bp = w("b.json", json.dumps(b, indent=2, sort_keys=True))

print("=== A5.1 no ledger: same bundle verified N times ===")
for i in range(4):
    rc,out,err = cli(["verify","--bundle",bp,"--keys",keys])
    print("  attempt %d: rc=%d  %s" % (i+1, rc, (out.strip().splitlines() or [""])[0]))

print("")
print("=== A5.2 with ledger: second verify must fail ===")
led = os.path.join(TMP,"ledger.txt")
rc,out,err = cli(["verify","--bundle",bp,"--keys",keys,"--ledger",led])
print("  attempt 1: rc=%d  %s" % (rc, (out.strip().splitlines() or [""])[0]))
rc,out,err = cli(["verify","--bundle",bp,"--keys",keys,"--ledger",led])
print("  attempt 2: rc=%d  %s" % (rc, err.strip()[:100]))
print("  ledger file content:", open(led).read().strip()[:60], "...")

print("")
print("=== A5.3 is the ledger consulted before or after decryption? (corrupt bundle must not burn a nonce) ===")
led2 = os.path.join(TMP,"ledger2.txt")
bad = json.loads(json.dumps(b))
bad["manifest"]["subjects"]["model"]["digest"] = Q.digest_str(b"evil")
bp2 = w("bad.json", json.dumps(bad, indent=2, sort_keys=True))
rc,out,err = cli(["verify","--bundle",bp2,"--keys",keys,"--ledger",led2])
print("  tampered bundle rc=%d err=%s" % (rc, err.strip()[:80]))
print("  ledger2 exists=%s content=%r" % (os.path.exists(led2), open(led2).read() if os.path.exists(led2) else None))

print("")
print("=== A5.4 does a FAILED artifact check burn the nonce? (comment claims it should not) ===")
led3 = os.path.join(TMP,"ledger3.txt")
wrongmodel = os.path.join(TMP,"wrong.bin"); open(wrongmodel,"wb").write(b"WRONG MODEL")
rc,out,err = cli(["verify","--bundle",bp,"--keys",keys,"--ledger",led3,"--model",wrongmodel])
print("  verify with WRONG model: rc=%d err=%s" % (rc, err.strip()[:110]))
print("  ledger3 content after failed artifact check: %r" % (open(led3).read() if os.path.exists(led3) else None))
rc,out,err = cli(["verify","--bundle",bp,"--keys",keys,"--ledger",led3,"--model",md])
print("  re-verify with CORRECT model: rc=%d err=%s" % (rc, err.strip()[:110]))

print("")
print("=== A5.5 nonce uniqueness across seals ===")
nonces = []
for i in range(25):
    bb = Q.seal(b"x", origin="o", keyring=kr, signer_id="signer-1")
    nonces.append(bb["manifest"]["context"]["nonce"])
print("  25 seals -> %d distinct nonces: %s" % (len(set(nonces)), len(set(nonces)) == 25))
print("  nonce length (b64 decoded):", len(base64.b64decode(nonces[0])))

print("")
print("=== A5.6 caller-specified nonce: is reuse possible? ===")
N = os.urandom(32)
b1 = Q.seal(b"payload one", origin="o", keyring=kr, signer_id="signer-1", nonce=N)
b2 = Q.seal(b"payload two", origin="o", keyring=kr, signer_id="signer-1", nonce=N)
print("  two bundles, same context nonce:", b1["manifest"]["context"]["nonce"] == b2["manifest"]["context"]["nonce"])
print("  aead nonces differ:", b1["manifest"]["payload"]["aead_nonce"] != b2["manifest"]["payload"]["aead_nonce"])
print("  both verify individually: ", end="")
try:
    Q.verify_manifest(b1, trust); Q.verify_manifest(b2, trust); print("yes")
except Exception as e:
    print("no ->", e)

print("")
print("=== A5.7 clock handling ===")
exp = json.loads(json.dumps(b))
exp["manifest"]["context"]["expires_at"] = "2000-01-01T00:00:00Z"
exp["manifest"]["context"]["issued_at"] = "1999-01-01T00:00:00Z"
sig = Q.mldsa65.sign(Q.canonical_json(exp["manifest"]), Q.unb64(kr.signer["dsa_sk"]))
exp["signature"] = base64.b64encode(sig).decode()
try:
    Q.verify_manifest(exp, trust); print("  EXPIRED bundle accepted -> FAIL")
except Exception as e:
    print("  expired bundle rejected:", e)
# now= parameter lets the CALLER override the clock
try:
    Q.verify_manifest(exp, trust, now=datetime.datetime(2001,1,1,tzinfo=datetime.timezone.utc))
    print("  ACCEPTED with now=2001 (caller-supplied clock overrides expiry) -> the trusted clock is caller-controlled")
except Exception as e:
    print("  rejected even with now=2001:", e)
# issued_at in the future
fut = json.loads(json.dumps(b))
fut["manifest"]["context"]["issued_at"] = "2099-01-01T00:00:00Z"
sig = Q.mldsa65.sign(Q.canonical_json(fut["manifest"]), Q.unb64(kr.signer["dsa_sk"]))
fut["signature"] = base64.b64encode(sig).decode()
try:
    Q.verify_manifest(fut, trust); print("  FUTURE issued_at accepted (no not-yet-valid check?)")
except Exception as e:
    print("  future issued_at rejected:", e)
