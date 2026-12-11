#!/usr/bin/env python3
"""Conformance harness: validates a pure-Python PQ implementation against
bit-exact vectors produced by an independent audited implementation (noble).

Usage: python3 conformance.py <module_dir>
Exits non-zero on ANY mismatch.
"""
import json, os, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ORACLE = os.path.join(HERE, "oracle")
VECTORS = json.load(open(os.path.join(HERE, "vectors.json")))
sys.path.insert(0, sys.argv[1] if len(sys.argv) > 1 else HERE)

import mlkem768, mldsa65  # noqa: E402

fails, checks = [], 0

def check(name, got, want):
    global checks
    checks += 1
    if got != want:
        fails.append((name, got, want))
        print(f"  FAIL {name}\n    got  {str(got)[:120]}\n    want {str(want)[:120]}")
    else:
        print(f"  ok   {name}")

def node(script, payload):
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(payload, f); path = f.name
    try:
        r = subprocess.run(["node", os.path.join(ORACLE, script), path],
                           capture_output=True, text=True, timeout=300)
        if r.returncode != 0:
            raise RuntimeError(f"node {script} failed: {r.stderr[-400:]}")
        return json.loads(r.stdout)
    finally:
        os.unlink(path)

def hx(b): return b.hex()
def unhx(s): return bytes.fromhex(s)

print("== ML-KEM-768 (FIPS 203) ==")
for i, v in enumerate(VECTORS["kem"]):
    ek, dk = mlkem768.keygen(unhx(v["seed"]))
    check(f"kem[{i}] keygen ek", hx(ek), v["ek"])
    check(f"kem[{i}] keygen dk", hx(dk), v["dk"])
    ct, ss = mlkem768.encapsulate(ek, unhx(v["msg"]))
    check(f"kem[{i}] encaps ct", hx(ct), v["ct"])
    check(f"kem[{i}] encaps ss", hx(ss), v["ss"])
    check(f"kem[{i}] decaps ss", hx(mlkem768.decapsulate(unhx(v["ct"]), dk)), v["ss"])

# cross-implementation: oracle decrypts OUR ciphertext
print("== ML-KEM cross-implementation (oracle decrypts ours) ==")
for i, v in enumerate(VECTORS["kem"]):
    ek, dk = mlkem768.keygen(unhx(v["seed"]))
    ct, ss = mlkem768.encapsulate(ek, unhx(v["msg"]))
    r = node("kem_chk.mjs", {"mode": "decaps", "ct": hx(ct), "dk": v["dk"]})
    check(f"kem[{i}] oracle-decaps(our ct)", r["ss"], hx(ss))

print("== ML-DSA-65 (FIPS 204) ==")
for i, v in enumerate(VECTORS["dsa"]):
    pk, sk = mldsa65.keygen(unhx(v["seed"]))
    check(f"dsa[{i}] keygen pk", hx(pk), v["pk"])
    check(f"dsa[{i}] keygen sk", hx(sk), v["sk"])
    sig = mldsa65.sign(unhx(v["msg"]), sk)
    check(f"dsa[{i}] sign (deterministic)", hx(sig), v["sig"])
    check(f"dsa[{i}] verify", mldsa65.verify(sig, unhx(v["msg"]), pk), True)

print("== ML-DSA cross-implementation (oracle verifies ours) ==")
for i, v in enumerate(VECTORS["dsa"]):
    pk, sk = mldsa65.keygen(unhx(v["seed"]))
    sig = mldsa65.sign(unhx(v["msg"]), sk)
    r = node("dsa_chk.mjs", {"mode": "verify", "sig": hx(sig), "msg": v["msg"], "pk": v["pk"]})
    check(f"dsa[{i}] oracle-verifies(our sig)", r["ok"], True)

print()
print(f"{checks - len(fails)}/{checks} checks passed")
if fails:
    print(f"\n{len(fails)} FAILURES")
    sys.exit(1)
print("ALL CONFORMANCE CHECKS PASSED")
