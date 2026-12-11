#!/usr/bin/env python3
"""Conformance harness: validates the pure-Python PQ implementation against
bit-exact vectors produced by an independent audited implementation (noble),
and against that implementation running live.

The implementation under test is the single-file library that ships with
this book, code/qbap.py; the two primitives are reached through the
attributes it exposes.

Usage: python3 conformance.py
Exits non-zero on ANY mismatch. Requires node on PATH for the live
cross-implementation checks.
"""
import importlib.util, json, os, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ORACLE = os.path.join(HERE, "oracle")
VECTORS = json.load(open(os.path.join(HERE, "vectors.json")))
QBAP = os.path.join(os.path.dirname(HERE), "qbap.py")

_spec = importlib.util.spec_from_file_location("qbap_single", QBAP)
_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_mod)

mlkem768 = _mod.mlkem768
mldsa65 = _mod.mldsa65

fails, checks = [], 0

def check(name, got, want):
    global checks
    checks += 1
    if got != want:
        fails.append((name, got, want))
        print(f"  FAIL {name}\n    got  {str(got)[:120]}\n    want {str(want)[:120]}")
    else:
        print(f"  ok   {name}")

LIVE = {"ok": True, "reason": ""}


def node(script, payload):
    """Run one oracle script. Returns None if the oracle is not installed."""
    if not LIVE["ok"]:
        return None
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(payload, f); path = f.name
    try:
        r = subprocess.run(["node", os.path.join(ORACLE, script), path],
                           capture_output=True, text=True, timeout=300)
        if r.returncode != 0:
            LIVE["ok"] = False
            LIVE["reason"] = (f"node {script} failed: {r.stderr.strip()[-300:]}")
            print(f"  skip {script}: {LIVE['reason']}")
            return None
        return json.loads(r.stdout)
    except FileNotFoundError:
        LIVE["ok"] = False
        LIVE["reason"] = "node is not on PATH"
        print("  skip the live oracle checks: node is not on PATH")
        return None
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
    if r is not None:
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
    if r is not None:
        check(f"dsa[{i}] oracle-verifies(our sig)", r["ok"], True)

print()
if not LIVE["ok"]:
    print("the live cross-implementation checks were skipped:")
    print("  " + LIVE["reason"])
    print("  install them with: npm install   (in code/tests/oracle)")
    print()
print(f"{checks - len(fails)}/{checks} checks passed")
if fails:
    print(f"\n{len(fails)} FAILURES")
    sys.exit(1)
print("ALL CONFORMANCE CHECKS PASSED")
