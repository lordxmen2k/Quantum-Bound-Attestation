import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { readFileSync } from 'fs';
const inp = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const h = (b) => Buffer.from(b).toString('hex');
const u = (s) => Uint8Array.from(Buffer.from(s, 'hex'));
const out = {};
if (inp.mode === 'decaps') {
  out.ss = h(ml_kem768.decapsulate(u(inp.ct), u(inp.dk)));
} else if (inp.mode === 'encaps') {
  const e = ml_kem768.encapsulate(u(inp.ek), u(inp.msg));
  out.ct = h(e.cipherText); out.ss = h(e.sharedSecret);
} else if (inp.mode === 'keygen') {
  const k = ml_kem768.keygen(u(inp.seed));
  out.ek = h(k.publicKey); out.dk = h(k.secretKey);
}
process.stdout.write(JSON.stringify(out));
