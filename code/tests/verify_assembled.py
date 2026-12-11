import importlib.util, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
QBAP = os.path.join(os.path.dirname(HERE), "qbap.py")

spec = importlib.util.spec_from_file_location("qbap_single", QBAP)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

V = json.load(open(os.path.join(HERE, "vectors.json")))
def uh(s): return bytes.fromhex(s)

kem = mod.mlkem768
dsa = mod.mldsa65

fails = 0
for i, v in enumerate(V["kem"]):
    ek, dk = kem.keygen(uh(v["seed"]))
    for f, got in (("ek", ek), ("dk", dk)):
        if got.hex() != v[f]:
            print(f"FAIL kem[{i}] {f}"); fails += 1
    ct, ss = kem.encapsulate(ek, uh(v["msg"]))
    if ct.hex() != v["ct"]: print(f"FAIL kem[{i}] ct"); fails += 1
    if ss.hex() != v["ss"]: print(f"FAIL kem[{i}] ss"); fails += 1
    if kem.decapsulate(uh(v["ct"]), dk).hex() != v["ss"]:
        print(f"FAIL kem[{i}] decaps"); fails += 1

for i, v in enumerate(V["dsa"]):
    pk, sk = dsa.keygen(uh(v["seed"]))
    if pk.hex() != v["pk"]: print(f"FAIL dsa[{i}] pk"); fails += 1
    if sk.hex() != v["sk"]: print(f"FAIL dsa[{i}] sk"); fails += 1
    sig = dsa.sign(uh(v["msg"]), sk)
    if sig.hex() != v["sig"]: print(f"FAIL dsa[{i}] sig"); fails += 1
    if not dsa.verify(sig, uh(v["msg"]), pk): print(f"FAIL dsa[{i}] verify"); fails += 1

print("assembled-file PQ conformance failures:", fails)
print("ML-KEM-768 and ML-DSA-65 in qbap.py are bit-exact vs the oracle." if fails == 0 else "MISMATCH")
sys.exit(1 if fails else 0)
