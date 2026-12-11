# The oracle

An independent implementation of the two post-quantum primitives the book
specifies, used to cross-check `code/qbap.py`. It is
[`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum),
which is audited separately from anything in this repository.

The point of the cross-check is that the two implementations share no code.
`qbap.py` is written from FIPS 203 and FIPS 204 line by line, for
auditability; the oracle is written for speed and correctness by someone else.
A byte-exact agreement between them is evidence that neither has misread the
standard in the same way.

## Setup

```sh
npm install
```

That installs `@noble/post-quantum` into `node_modules/`, which is not
committed. Node 20 or newer is required.

## The scripts

| Script | What it does |
|---|---|
| `gen.mjs` | Writes the known-answer vectors in `../vectors.json` |
| `kem_chk.mjs` | One ML-KEM-768 operation: keygen, encapsulate or decapsulate |
| `dsa_chk.mjs` | One ML-DSA-65 operation: keygen, sign or verify |
| `dsa_xcheck.mjs` | Cross-checks an ML-DSA-65 signature produced elsewhere |

Each takes the path of a JSON file holding the inputs and writes a JSON
object with the outputs to standard output.

## Running the harness

```sh
cd ..
python3 tests/conformance.py
```

The harness checks the implementation under test against the recorded vectors
first, and then against this oracle running live. The live checks are skipped
with a notice if `node` or the package is not installed; the vector checks
always run.
