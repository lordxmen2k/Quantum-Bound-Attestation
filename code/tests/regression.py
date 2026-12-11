#!/usr/bin/env python3
"""Regression test for every finding in the adversarial review."""
import copy, json, os, sys, tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import qbap

fails = []
def check(name, ok, detail=""):
    print("[%s] %s%s" % ("ok" if ok else "FAIL", name,
                          (" - " + detail) if detail and not ok else ""))
    if not ok:
        fails.append(name)

def rejects(fn, exc=(qbap.QbapError, ValueError)):
    try:
        fn()
        return False
    except exc:
        return True

kr = qbap.Keyring.generate("s1")
trust = kr.trust_anchor()
tmp = tempfile.mkdtemp()

# Real artifact files so the digests are computed by the same code path.
SWP = os.path.join(tmp, "agent.so")
MDP = os.path.join(tmp, "m.bin")
BADP = os.path.join(tmp, "bad.bin")
open(SWP, "wb").write(b"software bytes")
open(MDP, "wb").write(b"model bytes")
open(BADP, "wb").write(b"other bytes")

SW = {"name": "agent.so", "digest": "sha384:" + "11" * 48}
MD = {"name": "m.bin", "digest": "sha384:" + "22" * 48}


def seal(software=SW, model=MD, origin="spiffe://x/y", **kw):
    return qbap.seal(b"secret", software=software, model=model, origin=origin,
                     keyring=kr, signer_id="s1", **kw)


print("=== F1: in-toto export must never emit an unsigned envelope ===")
b = seal()
check("F1 to_in_toto without a signer key is refused",
      rejects(lambda: qbap.to_in_toto(b)))
env = qbap.to_in_toto(b, sign_sk=qbap.unb64(kr.signer["dsa_sk"]), trust=trust)
check("F1 signed envelope carries a signature", len(env["signatures"]) == 1)
check("F1 DSSE signature verifies",
      qbap.verify_in_toto(env, qbap.unb64(kr.signer["dsa_pk"])))

print()
print("=== F2: the four-way binding must be enforced, not merely intact ===")
check("F2 sealing without the model subject is refused",
      rejects(lambda: qbap.seal(b"x", software=SW, origin="o", keyring=kr,
                                signer_id="s1")))
check("F2 sealing without any subject is refused",
      rejects(lambda: qbap.seal(b"x", origin="o", keyring=kr, signer_id="s1")))
check("F2 sealing with only software is refused",
      rejects(lambda: qbap.seal(b"x", software=SW, origin="o", keyring=kr,
                                signer_id="s1")))

print()
print("=== F3: the exporter must not be a signing oracle ===")
bad = copy.deepcopy(b)
bad["manifest"]["context"]["origin"] = "spiffe://ATTACKER/evil"
check("F3 export of an unverified bundle is refused",
      rejects(lambda: qbap.to_in_toto(bad, sign_sk=qbap.unb64(kr.signer["dsa_sk"]),
                                      trust=trust)))

print()
print("=== F4: the signed algs must be validated ===")
down = copy.deepcopy(b)
down["manifest"]["algs"]["aead"] = "AES-128-GCM"
check("F4 a downgraded algs field is rejected",
      rejects(lambda: qbap.verify_manifest(down, trust, ledger=qbap.NonceLedger())))

print()
print("=== F5/F6: the export must faithfully represent what was signed ===")
multi = copy.deepcopy(b)
multi["manifest"]["subjects"]["dataset"] = {"name": "d.csv",
                                            "digest": "sha384:" + "33" * 48}
env2 = qbap.to_in_toto(multi, sign_sk=qbap.unb64(kr.signer["dsa_sk"]))
st2 = json.loads(qbap.unb64(env2["payload"]))
names2 = [s["name"] for s in st2["subject"]]
check("F5 every bound subject appears in the export",
      any("dataset" in n for n in names2), str(names2))
check("F5 software and model still present",
      any("software" in n for n in names2) and any("model" in n for n in names2))

md5b = copy.deepcopy(b)
md5b["manifest"]["subjects"]["model"]["digest"] = "md5:" + "44" * 16
check("F6 a non-sha384 digest is rejected by the exporter",
      rejects(lambda: qbap.to_in_toto(md5b, sign_sk=qbap.unb64(kr.signer["dsa_sk"]))))

print()
print("=== F7: a failed artifact check must not burn the nonce ===")
bb = seal(software=SWP, model=MDP)
ledger = qbap.NonceLedger()
check("F7 a wrong local artifact is detected",
      rejects(lambda: qbap.verify_manifest(bb, trust, ledger=ledger,
                                           software=SWP, model=BADP)))
check("F7 the nonce was NOT recorded after the failed artifact check",
      bb["manifest"]["context"]["nonce"] not in ledger.seen)
ok2 = qbap.verify_manifest(bb, trust, ledger=ledger, software=SWP, model=MDP)
check("F7 the legitimate bundle still verifies afterwards", ok2[1] == b"secret")

print()
print("=== F9: extra_context must not override the core bindings ===")
check("F9 extra_context cannot override origin",
      rejects(lambda: seal(extra_context={"origin": "spiffe://ATTACKER/evil"})))
check("F9 extra_context cannot override expires_at",
      rejects(lambda: seal(extra_context={"expires_at": "9999-01-01T00:00:00Z"})))
check("F9 extra_context cannot override nonce",
      rejects(lambda: seal(extra_context={"nonce": "AAAA"})))
bb2 = seal(extra_context={"tenant": "acme"})
check("F9 a legitimate extra_context key is still accepted",
      bb2["manifest"]["context"]["tenant"] == "acme")

print()
print("=== F11: duplicate JSON keys must be rejected ===")
check("F11 duplicate keys are rejected by the strict loader",
      rejects(lambda: qbap.loads_strict('{"a":1,"a":2}'), exc=ValueError))
dup = ('{"qbap_version":"QBAP-v1","manifest":{"version":"QBAP-v1",'
       '"context":{"origin":"spiffe://ATTACKER/evil","origin":"spiffe://good/y"}}}')
check("F11 a bundle with duplicate keys is rejected at parse time",
      rejects(lambda: qbap.loads_strict(dup), exc=ValueError))

print()
print("=== F12: the bundle envelope version must be checked ===")
envb = copy.deepcopy(b)
envb["qbap_version"] = "QBAP-v0"
check("F12 a mismatched bundle envelope version is rejected",
      rejects(lambda: qbap.verify_manifest(envb, trust, ledger=qbap.NonceLedger())))

print()
print("=== F15: a partial artifact check must be refused ===")
check("F15 checking only the software while a model is bound is refused",
      rejects(lambda: qbap.verify_manifest(bb, trust, ledger=qbap.NonceLedger(),
                                           software=SWP, model=None)))

print()
print("=== regression: the core binding still works ===")
m, p = qbap.verify_manifest(b, trust, ledger=qbap.NonceLedger())
check("core: a good bundle verifies", p == b"secret")
for label, mutate in [
    ("software digest",
     lambda x: x["manifest"]["subjects"]["software"].update(digest="sha384:" + "99" * 48)),
    ("model digest",
     lambda x: x["manifest"]["subjects"]["model"].update(digest="sha384:" + "99" * 48)),
    ("origin", lambda x: x["manifest"]["context"].update(origin="spiffe://evil")),
    ("expires_at",
     lambda x: x["manifest"]["context"].update(expires_at="2000-01-01T00:00:00Z")),
    ("nonce", lambda x: x["manifest"]["context"].update(nonce="AAAA")),
    ("algs", lambda x: x["manifest"]["algs"].update(sig="ML-DSA-44")),
]:
    t2 = copy.deepcopy(b)
    mutate(t2)
    check("core: tampering with the %s is rejected" % label,
          rejects(lambda: qbap.verify_manifest(t2, trust,
                                               ledger=qbap.NonceLedger())))

print()
print("=" * 60)
if fails:
    print("REGRESSION FAILURES (%d): %s" % (len(fails), ", ".join(fails)))
    sys.exit(1)
print("ALL FINDING REGRESSIONS PASS")
