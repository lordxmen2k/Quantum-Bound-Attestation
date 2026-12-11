import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { readFileSync } from 'fs';
const inp = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const u = (s) => Uint8Array.from(Buffer.from(s, 'hex'));
const out = {};
if (inp.mode === 'keygen') {
  const k = ml_dsa65.keygen(u(inp.seed));
  out.pk = Buffer.from(k.publicKey).toString('hex');
  out.sk = Buffer.from(k.secretKey).toString('hex');
} else if (inp.mode === 'sign') {
  const opts = inp.rnd === undefined ? { extraEntropy: false } : { extraEntropy: u(inp.rnd) };
  out.sig = Buffer.from(ml_dsa65.sign(u(inp.msg), u(inp.sk), opts)).toString('hex');
} else if (inp.mode === 'verify') {
  out.ok = ml_dsa65.verify(u(inp.sig), u(inp.msg), u(inp.pk));
}
process.stdout.write(JSON.stringify(out));
