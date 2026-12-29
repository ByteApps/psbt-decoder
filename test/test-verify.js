// ECDSA / Schnorr verification vectors (BIP340 + independently generated ECDSA).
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

// BIP340 test vectors (subset of the BIP CSV: valid + invalid)
const bip340 = [
  {
    name: 'v0',
    pk: 'F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9',
    msg: '0000000000000000000000000000000000000000000000000000000000000000',
    sig: 'E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0',
    ok: true,
  },
  {
    name: 'v1',
    pk: 'DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659',
    msg: '243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89',
    sig: '6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE33418906D11AC976ABCCB20B091292BFF4EA897EFCB639EA871CFA95F6DE339E4B0A',
    ok: true,
  },
  {
    name: 'v2',
    pk: 'DD308AFEC5777E13121FA72B9CC1B7CC0139715309B086C960E18FD969774EB8',
    msg: '7E2D58D8B3BCDF1ABADEC7829054F90DDA9805AAB56C77333024B9D0A508B75C',
    sig: '5831AAEED7B44BB74E5EAB94BA9D4294C49BCF2A60728D8B4C200F50DD313C1BAB745879A5AD954A72C45A91C3A51D3C7ADEA98D82F8481E0E1E03674A6F3FB7',
    ok: true,
  },
  {
    name: 'v3',
    pk: '25D1DFF95105F5253C4022F628A996AD3A0D95FBF21D468A1B33F8C160D8F517',
    msg: 'FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF',
    sig: '7EB0509757E246F19449885651611CB965ECC1A187DD51B64FDA1EDC9637D5EC97582B9CB13DB3933705B32BA982AF5AF25FD78881EBB32771FC5922EFC66EA3',
    ok: true,
  },
  {
    name: 'v4 no secret',
    pk: 'D69C3509BB99E412E68B0FE8544E72837DFA30746D8BE2AA65975F29D22DC7B9',
    msg: '4DF3C3F68FCC83B27E9D42C90431A72499F17875C81A599B566C9889B9696703',
    sig: '00000000000000000000003B78CE563F89A0ED9414F5AA28AD0D96D6795F9C6376AFB1548AF603B3EB45C9F8207DEE1060CB71C04E80F593060B07D28308D7F4',
    ok: true,
  },
  {
    name: 'v5 pubkey not on curve',
    pk: 'EEFDEA4CDB677750A420FEE807EACF21EB9898AE79B9768766E4FAA04A2D4A34',
    msg: '243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89',
    sig: '6CFF5C3BA86C69EA4B7376F31A9BCB4F74C1976089B2D9963DA2E5543E17776969E89B4C5564D00349106B8497785DD7D1D713A8AE82B32FA79D5F7FC407D39B',
    ok: false,
  },
  {
    name: 'v6 R not even y',
    pk: 'DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659',
    msg: '243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89',
    sig: 'FFF97BD5755EEEA420453A14355235D382F6472F8568A18B2F057A14602975563CC27944640AC607CD107AE10923D9EF7A73C643E166BE5EBEAFA34B1AC553E2',
    ok: false,
  },
];

if (typeof Crypto.schnorrVerify === 'function') {
  for (const v of bip340) {
    eq('bip340 ' + v.name, Crypto.schnorrVerify(Bytes.hexToBytes(v.msg), Bytes.hexToBytes(v.sig), Bytes.hexToBytes(v.pk)), v.ok);
  }
  const v0 = bip340[0];
  const bad = Uint8Array.from(Bytes.hexToBytes(v0.sig)); bad[0] ^= 1;
  eq('bip340 v0 tampered', Crypto.schnorrVerify(Bytes.hexToBytes(v0.msg), bad, Bytes.hexToBytes(v0.pk)), false);
}

if (typeof Crypto.ecdsaVerify === 'function') {
  // Independently generated with embit (privkey=1, message = SHA256("psbt-decoder ecdsa vector")).
  const pk = Bytes.hexToBytes('0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798');
  const msg1 = Bytes.hexToBytes('b5acb32ec5670075539b0e5cd042b012ba77a7a0dfc81f88385fe0c715e04606');
  const sig1 = Bytes.hexToBytes('304402202676e853041ee8da6837d405d81eb8ec4931b99eaedb88dc7bd38af0ca3416a702202bf9fb787dd1f01c89c76959b0c25ac1f62d5f939524e76b9721a87341cbd6e1');
  eq('ecdsa vector 1 valid', Crypto.ecdsaVerify(msg1, sig1, pk), true);
  const msg2 = Bytes.hexToBytes('2fa5b8f312ff92ec2af1dcf3e18f055daddfd24fa909e7143f0f2006605f7705');
  const sig2 = Bytes.hexToBytes('304402200672e9da48cab3b69fb56a3f132d0102e5304cf8be683a43cd4dfc9c17e8654c0220408d4d8b6932ce110bc055385fc98d2ecd9b17968e5edf8898818eb275b53a31');
  eq('ecdsa vector 2 valid', Crypto.ecdsaVerify(msg2, sig2, pk), true);
  eq('ecdsa cross-msg rejected', Crypto.ecdsaVerify(msg2, sig1, pk), false);
  const tampered = Uint8Array.from(sig1); tampered[10] ^= 1;
  eq('ecdsa tampered rejected', Crypto.ecdsaVerify(msg1, tampered, pk), false);
  const junk = Bytes.hexToBytes('302500' + '00'.repeat(0x25));
  eq('ecdsa junk rejected', Crypto.ecdsaVerify(msg1, junk, pk), false);
}

process.exit(fails ? 1 : 0);
