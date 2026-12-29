// ECDSA / Schnorr verification vectors. Fails until Crypto implements verify.
'use strict';
const path = require('path');
require(path.join(__dirname, '../js/crypto.js'));
require(path.join(__dirname, '../js/bytes.js'));
const { Crypto, Bytes } = globalThis;
let fails = 0;
function eq(name, a, b) { if (a !== b) { fails++; console.log('FAIL', name, '\n got', a, '\n exp', b); } else console.log('ok  ', name); }
function ok(name, cond) { if (!cond) { fails++; console.log('FAIL', name); } else console.log('ok  ', name); }

ok('ecdsaVerify exported', typeof Crypto.ecdsaVerify === 'function');
ok('schnorrVerify exported', typeof Crypto.schnorrVerify === 'function');

if (typeof Crypto.schnorrVerify === 'function') {
  // BIP340 test vector 0
  const pk = Bytes.hexToBytes('F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9');
  const msg = Bytes.hexToBytes('0000000000000000000000000000000000000000000000000000000000000000');
  const sig = Bytes.hexToBytes('E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0');
  eq('bip340 v0 valid', Crypto.schnorrVerify(msg, sig, pk), true);
  const bad = Uint8Array.from(sig); bad[0] ^= 1;
  eq('bip340 v0 tampered', Crypto.schnorrVerify(msg, bad, pk), false);
}

if (typeof Crypto.ecdsaVerify === 'function') {
  // Signature from the finalized P2WPKH fixture witness (filled after fixture regen if needed).
  // BIP143-style: verify rejects junk DER.
  const junk = Bytes.hexToBytes('302500' + '00'.repeat(0x25));
  const pk = Bytes.hexToBytes('0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798');
  const msg = Crypto.sha256(new TextEncoder().encode('psbt-decoder test'));
  eq('ecdsa junk rejected', Crypto.ecdsaVerify(msg, junk, pk), false);
}

process.exit(fails ? 1 : 0);
