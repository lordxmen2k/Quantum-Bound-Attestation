#!/usr/bin/env python3
"""A4: systematic fail-open fuzz over every manifest/bundle field.
A8: API-level attacks (extra_context override, subject dict, check_artifacts)."""
import sys, os, json, base64, copy, tempfile, itertools, datetime
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import qbap_snapshot_A as Q

TMP = tempfile.mkdtemp(prefix="qbap-fuzz-")
def w(n, d):
    p = os.path.join(TMP, n); open(p,"wb").write(d); return p
sw = w("agent.so", b"SOFTWARE v1"); md = w("model.bin", b"MODEL v1")
kr = Q.Keyring.generate("signer-1"); trust = kr.trust_anchor()
b = Q.seal(b"pay", software=sw, model=md, origin="spiffe://good/x", keyring=kr, signer_id="signer-1")

def paths(obj, prefix=""):
    out = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            p = prefix + "/" + str(k)
            out.append((p, v))
            out.extend(paths(v, p))
    return out

MUT = [
    ("delete", lambda v: None),
    ("null", lambda v: None),
    ("empty-string", lambda v: ""),
    ("int", lambda v: 0),
    ("list", lambda v: []),
    ("dict", lambda v: {}),
    ("bool-false", lambda v: False),
    ("flip-string", lambda v: (v[:-1] + "X") if isinstance(v,str) and v else "X"),
]

print("=== A4.1 fuzz every leaf of the manifest + bundle (in-process verify_manifest) ===")
accepted = []
total = 0
for root_name, root in (("manifest", b["manifest"]), ("bundle", b)):
    for path, val in paths(root):
        for mname, mfn in MUT:
            if mname == "null" and path.startswith("/bundle/manifest"):
                continue
            bb = copy.deepcopy(b)
            tgt = bb["manifest"] if root_name == "manifest" else bb
            # navigate
            parts = path.strip("/").split("/")
            if root_name == "bundle":
                parts = parts[1:]
            cur = tgt
            try:
                for p in parts[:-1]:
                    cur = cur[int(p)] if isinstance(cur, list) else cur[p]
                last = parts[-1]
                if isinstance(cur, list):
                    continue
                if mname == "delete":
                    del cur[last]
                else:
                    cur[last] = mfn(val)
            except Exception:
                continue
            total += 1
            try:
                Q.verify_manifest(bb, trust)
                accepted.append((root_name + path, mname))
                print("  [ACCEPTED] %s%s  (%s)" % (root_name, path, mname))
            except Exception:
                pass
print("  mutations tried: %d   accepted: %d" % (total, len(accepted)))
if accepted:
    print("  ACCEPTED LIST:")
    for a in accepted:
        print("    *", a)

print("")
print("=== A4.2 does verify_manifest EVER return 'verified' on a bundle whose ciphertext was swapped? ===")
for name, newct in [("empty", b""), ("random", os.urandom(64)), ("truncated-tag", base64.b64decode(b["ciphertext"])[:-1])]:
    bb = copy.deepcopy(b); bb["ciphertext"] = base64.b64encode(newct).decode()
    try:
        Q.verify_manifest(bb, trust); print("  %s -> ACCEPTED (!!)" % name)
    except Exception as e:
        print("  %-14s -> rejected: %s" % (name, str(e)[:70]))

print("")
print("=== A8.1 extra_context can OVERRIDE the core binding fields ===")
b2 = Q.seal(b"pay", software=sw, model=md, origin="spiffe://good/x", keyring=kr,
             signer_id="signer-1",
             extra_context={"origin": "spiffe://ATTACKER/evil",
                            "expires_at": "9999-01-01T00:00:00Z",
                            "issued_at": "1970-01-01T00:00:00Z",
                            "nonce": base64.b64encode(os.urandom(32)).decode()})
print("  manifest context after extra_context override:")
print("   ", json.dumps(b2["manifest"]["context"], indent=4)[:400])
m, pt = Q.verify_manifest(b2, trust)
print("  verify_manifest ACCEPTED. effective origin:", m["context"]["origin"])
print("  effective expires_at:", m["context"]["expires_at"], "-> effectively never expires")
print("  NOTE: the 'origin' the caller passed (spiffe://good/x) is NOT what got bound.")

print("")
print("=== A8.2 seal() accepts a subject DICT: no check that the digest matches any file ===")
b3 = Q.seal(b"pay", software={"name": "agent.so", "digest": Q.digest_str(b"anything at all")},
            model={"name": "m", "digest": Q.digest_str(b"lie")},
            origin="o", keyring=kr, signer_id="signer-1")
m3, _ = Q.verify_manifest(b3, trust)
print("  accepted software digest:", m3["subjects"]["software"]["digest"][:30], "(no file was ever hashed)")

print("")
print("=== A8.3 check_artifacts coverage ===")
wrong = w("wrong.bin", b"WRONG")
try:
    Q.check_artifacts(m3, software=sw); print("  check_artifacts with a mismatching file -> NO ERROR (!!)")
except Exception as e:
    print("  mismatching file ->", str(e)[:120])
try:
    Q.check_artifacts(m3, model=md); print("  check_artifacts(model=...) on a manifest whose model digest is a lie -> NO ERROR (!!)")
except Exception as e:
    print("  lying model digest vs file ->", str(e)[:120])
print("  check_artifacts with no paths ->", Q.check_artifacts(m3) or "no error (both skipped)")
print("  -> a manifest with NO software subject, verified with --software ->")
b4 = Q.seal(b"pay", origin="o", keyring=kr, signer_id="signer-1")
try:
    Q.check_artifacts(b4["manifest"], software=sw); print("     NO ERROR (!!)")
except Exception as e:
    print("    ", str(e)[:100])

print("")
print("=== A8.4 now= can override the trusted clock ===")
exp = copy.deepcopy(b)
exp["manifest"]["context"]["expires_at"] = "2000-01-01T00:00:00Z"
exp["manifest"]["context"]["issued_at"] = "1999-01-01T00:00:00Z"
sig = Q.mldsa65.sign(Q.canonical_json(exp["manifest"]), Q.unb64(kr.signer["dsa_sk"]))
exp["signature"] = base64.b64encode(sig).decode()
try:
    Q.verify_manifest(exp, trust, now=datetime.datetime(1999,6,1,tzinfo=datetime.timezone.utc))
    print("  EXPIRED (2000) bundle ACCEPTED with now=1999-06-01 -> the clock is caller-supplied, no trusted time source")
except Exception as e:
    print("  rejected:", e)
