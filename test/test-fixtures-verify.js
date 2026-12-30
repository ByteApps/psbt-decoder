// Valid + tampered fixtures for every spend type we claim to verify.
'use strict';
const { loadModules, makeAssert } = require('./helpers');
loadModules();
const { Bytes, Psbt, Analysis } = globalThis;
const { eq, ok, exit } = makeAssert();
const fx = require('./fixtures.json');

function model(name) {
  return Psbt.buildModel(Psbt.parsePsbt(Bytes.base64ToBytes(fx[name])), 'psbt', 'mainnet');
}
function firstSig(m) {
  return m.inputs[0].signatures[0] || m.inputs[0].rawSignatures[0];
}

const cases = [
  ['p2pkh_signed', 'p2pkh_signed_tampered', 'p2pkh_finalized'],
  ['p2wpkh_signed', 'p2wpkh_signed_tampered', 'p2wpkh_finalized'],
  ['p2shp2wpkh_signed', 'p2shp2wpkh_signed_tampered', 'p2shp2wpkh_finalized'],
  ['multisig_partial', 'multisig_partial_tampered', null],
  ['taproot_signed', 'taproot_signed_tampered', null],
];

for (const [good, bad, finalized] of cases) {
  const g = model(good);
  const s = firstSig(g);
  ok(good + ' has sig', !!s);
  eq(good + ' verified', s.verified, true);
  ok(good + ' not invalid status', g.inputs[0].status !== 'invalid');
  ok(good + ' no danger from sigs', !Analysis.analyze(g).checks.some(c => c.level === 'danger' && /signature/i.test(c.title)));

  const t = model(bad);
  const ts = firstSig(t);
  ok(bad + ' has sig', !!ts);
  eq(bad + ' verified false', ts.verified, false);
  ok(bad + ' invalid or danger', t.inputs[0].status === 'invalid' || Analysis.analyze(t).verdict === 'danger');

  if (finalized) {
    const f = model(finalized);
    const fs = firstSig(f);
    ok(finalized + ' has sig', !!fs);
    eq(finalized + ' verified', fs.verified, true);
  }
}

// Non-default sighash types
{
  const none = model('p2wpkh_sighash_none');
  const s = firstSig(none);
  eq('sighash none value', s.sighash, 2);
  eq('sighash none verified', s.verified, true);
  const single = model('p2wpkh_sighash_single');
  const s2 = firstSig(single);
  eq('sighash single value', s2.sighash, 3);
  eq('sighash single verified', s2.verified, true);
}

// Finalized by embit: the final scriptSig/witness on its own must carry the whole model to verified
for (const name of ['p2pkh_finalized', 'p2wpkh_finalized', 'p2shp2wpkh_finalized', 'taproot_signed']) {
  const m = model(name);
  eq(name + ' model verified', m.signaturesVerified, true);
  eq(name + ' model finalized', m.status, 'finalized');
}

exit();
