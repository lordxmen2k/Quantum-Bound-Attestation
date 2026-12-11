import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { writeFileSync } from 'fs';

const h = (b) => Buffer.from(b).toString('hex');
const out = { kem: [], dsa: [] };

for (let i = 0; i < 3; i++) {
  const seed = new Uint8Array(64);          // FIPS 203 d(32) || z(32)
  seed[0] = 0xa0; seed[32] = 0x50; seed[63] = i;
  const k = ml_kem768.keygen(seed);
  const msg = new Uint8Array(32);
  msg[0] = 0xb0; msg[31] = i;
  const e = ml_kem768.encapsulate(k.publicKey, msg);
  out.kem.push({ seed: h(seed), ek: h(k.publicKey), dk: h(k.secretKey),
                 msg: h(msg), ct: h(e.cipherText), ss: h(e.sharedSecret) });
}

for (let i = 0; i < 3; i++) {
  const seed = new Uint8Array(32);
  seed[0] = 0xc0; seed[31] = i;
  const d = ml_dsa65.keygen(seed);
  const msg = new Uint8Array([0xde, 0xad, 0xbe, 0xef, i]);
  const sig = ml_dsa65.sign(msg, d.secretKey, { extraEntropy: false });
  out.dsa.push({ seed: h(seed), pk: h(d.publicKey), sk: h(d.secretKey),
                 msg: h(msg), sig: h(sig) });
}

writeFileSync('vectors.json', JSON.stringify(out, null, 1));
console.log('KEM vectors:', out.kem.length, '| DSA vectors:', out.dsa.length);
console.log('KEM sizes ek/dk/ct/ss:', out.kem[0].ek.length/2, out.kem[0].dk.length/2, out.kem[0].ct.length/2, out.kem[0].ss.length/2);
console.log('DSA sizes pk/sk/sig   :', out.dsa[0].pk.length/2, out.dsa[0].sk.length/2, out.dsa[0].sig.length/2);
