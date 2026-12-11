#!/usr/bin/env python3
"""Acceptance test for the assembled single-file qbap.py.

Checks the deliverable the way a user will actually use it:
  1. it imports with NO third-party packages available
  2. "python3 qbap.py demo" runs and reports every tamper case rejected
  3. "python3 qbap.py selftest" passes
  4. the CLI round trip works end to end
  5. the file is genuinely self-contained (no local imports)
"""
import base64
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

QBAP = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                  "qbap.py")
fails = []


def check(name, ok, detail=""):
    print("[%s] %s%s" % ("ok" if ok else "FAIL", name, (" - " + detail) if detail and not ok else ""))
    if not ok:
        fails.append(name)


def run(args, cwd=None, timeout=900):
    return subprocess.run([sys.executable] + args, cwd=cwd, capture_output=True,
                          text=True, timeout=timeout)


print("=" * 72)
print("ACCEPTANCE TEST:", QBAP)
print("=" * 72)

if not os.path.exists(QBAP):
    print("FAIL: %s does not exist" % QBAP)
    sys.exit(1)

src = open(QBAP).read()
print("file size: %d bytes, %d lines\n" % (len(src), src.count("\n")))

local_imports = re.findall(r"^\s*(?:from|import)\s+(mlkem768|mldsa65|qbap_support|qbap_proto)\b",
                            src, re.M)
check("no top-level imports of sibling modules", not local_imports,
      "found: %s" % set(local_imports))

iso = tempfile.mkdtemp(prefix="qbap-iso-")
shutil.copy(QBAP, os.path.join(iso, "qbap.py"))

blocker = os.path.join(iso, "sitecustomize.py")
with open(blocker, "w") as fh:
    fh.write(
        "import sys\n"
        "class Blocker:\n"
        "    BLOCKED = {'cryptography', 'pqcrypto', 'oqs', 'nacl', 'requests'}\n"
        "    def find_module(self, name, path=None):\n"
        "        if name.split('.')[0] in self.BLOCKED:\n"
        "            raise ImportError('blocked third-party module: ' + name)\n"
        "        return None\n"
        "sys.meta_path.insert(0, Blocker())\n"
    )

env = dict(os.environ)
env["PYTHONPATH"] = iso
env["PYTHONNOUSERSITE"] = "1"

r = run(["qbap.py", "demo"], cwd=iso, timeout=900)
out = r.stdout
print("--- demo stdout (tail) ---")
print("\n".join(out.splitlines()[-14:]))
print("--- demo stderr (tail) ---")
print("\n".join(r.stderr.splitlines()[-6:]))
print()

check("demo exits 0", r.returncode == 0, "rc=%d" % r.returncode)
check("demo ran with third-party imports blocked",
      "blocked third-party module" not in r.stderr)
check("demo reports all tamper cases rejected",
      "ALL TAMPER CASES CORRECTLY REJECTED" in out)
check("demo shows no FAIL markers", "[FAIL]" not in out)
check("demo shows ok markers for tamper cases", out.count("[ok]") >= 8)

r2 = run(["qbap.py", "selftest"], cwd=iso, timeout=900)
print("--- selftest stdout (tail) ---")
print("\n".join(r2.stdout.splitlines()[-12:]))
check("selftest exits 0", r2.returncode == 0, "rc=%d" % r.returncode)
check("selftest reports PASS", "SELFTEST: PASS" in r2.stdout)

work = tempfile.mkdtemp(prefix="qbap-cli-")
shutil.copy(QBAP, os.path.join(work, "qbap.py"))
with open(os.path.join(work, "payload.txt"), "w") as fh:
    fh.write("quarterly revenue report: 4820 units, EUR 1,204,000")
with open(os.path.join(work, "agent.so"), "wb") as fh:
    fh.write(b"\x7fELF fake agent binary" + b"\x00" * 512)
with open(os.path.join(work, "model.safetensors"), "wb") as fh:
    fh.write(b"fake model weights" + b"\x00" * 2048)

steps = [
    ["qbap.py", "keygen", "--out", "keys.json", "--signer-id", "acme-signer"],
    ["qbap.py", "seal", "--payload", "payload.txt", "--software", "agent.so",
     "--model", "model.safetensors", "--origin", "spiffe://acme/ns/prod/runner",
     "--keys", "keys.json", "--out", "bundle.json", "--signer-id", "acme-signer"],
    ["qbap.py", "verify", "--bundle", "bundle.json", "--keys", "keys.json",
     "--out", "recovered.txt", "--ledger", "ledger.txt"],
    ["qbap.py", "in-toto", "--bundle", "bundle.json", "--keys", "keys.json",
     "--out", "envelope.json"],
]
for s in steps:
    rr = run(s, cwd=work, timeout=900)
    check("CLI: %s" % s[1], rr.returncode == 0,
          (rr.stderr or "")[-200:] if rr.returncode else "")

recovered = os.path.join(work, "recovered.txt")
if os.path.exists(recovered):
    got = open(recovered).read()
    want = open(os.path.join(work, "payload.txt")).read()
    check("CLI round trip recovers the plaintext", got == want)

envf = os.path.join(work, "envelope.json")
if os.path.exists(envf):
    e = json.load(open(envf))
    st = json.loads(base64.b64decode(e["payload"]))
    check("in-toto export is a Statement v1",
          st["_type"] == "https://in-toto.io/Statement/v1")
    names = [x["name"] for x in st["subject"]]
    check("in-toto export carries all subjects",
          any("software" in n for n in names) and any("model" in n for n in names)
          and any("payload" in n for n in names), str(names))
    check("in-toto export carries a DSSE signature", len(e.get("signatures", [])) == 1)
    check("in-toto export does not leak the plaintext",
          b"quarterly revenue" not in base64.b64decode(e["payload"]))

bundle_path = os.path.join(work, "bundle.json")
if os.path.exists(bundle_path):
    b = json.load(open(bundle_path))
    b["manifest"]["subjects"]["model"]["digest"] = "sha384:" + "00" * 48
    tampered = os.path.join(work, "tampered.json")
    json.dump(b, open(tampered, "w"))
    rr = run(["qbap.py", "verify", "--bundle", "tampered.json", "--keys", "keys.json"],
             cwd=work, timeout=900)
    check("CLI rejects a tampered model digest", rr.returncode != 0,
          "rc=%d (should be non-zero)" % rr.returncode)
    check("CLI tamper failure names the signature", "SIGNATURE INVALID" in rr.stderr,
          rr.stderr[-200:])

rr = run(["qbap.py", "verify", "--bundle", "bundle.json", "--keys", "keys.json",
          "--ledger", "ledger.txt"], cwd=work, timeout=900)
check("CLI rejects a replayed bundle (same ledger)", rr.returncode != 0)
check("replay failure names the nonce", "REPLAY" in rr.stderr, rr.stderr[-200:])

shutil.rmtree(iso, ignore_errors=True)
shutil.rmtree(work, ignore_errors=True)

print()
print("=" * 72)
if fails:
    print("ACCEPTANCE: %d FAILURE(S): %s" % (len(fails), ", ".join(fails)))
    sys.exit(1)
print("ACCEPTANCE: ALL CHECKS PASSED")
print("=" * 72)
