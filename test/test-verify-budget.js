// Verification work is bounded, multisig keys are consumed like OP_CHECKMULTISIG, and scripts from
// PSBT fields only count when the locking script commits to them. Counts verifications, no timing.
'use strict';
const { loadModules, makeAssert, buildPsbtV0, witnessUtxo, partialSig, kv, testPubkey, signEcdsa, signSchnorr, mockEl } = require('./helpers');
loadModules();
const { Bytes, Tx, Psbt, Crypto, Script, Analysis, UI } = globalThis;
const { eq, ok, exit } = makeAssert();

const b = Bytes.hexToBytes, h = Bytes.bytesToHex, NONE = new Uint8Array(0);
const push = (x) => { const n = x.length / 2; return (n < 76 ? '' : n < 256 ? '4c' : '4d') + (n < 256 ? n.toString(16).padStart(2, '0') : h(Uint8Array.of(n & 255, n >> 8))) + x; };
const multisig = (m, keys) => (0x50 + m).toString(16) + keys.map(push).join('') + (0x50 + keys.length).toString(16) + 'ae';
const sh = (script) => 'a914' + h(Crypto.hash160(b(script))) + '87';
const wsh = (script) => '0020' + h(Crypto.sha256(b(script)));
const wpkh = (pk) => '0014' + h(Crypto.hash160(b(pk)));

// Count real verifications and message hashes; `stub` replaces the curve arithmetic with "valid".
const count = { verify: 0, hash: 0, stub: false };
for (const f of ['ecdsaVerify', 'schnorrVerify']) {
  const real = Crypto[f];
  Crypto[f] = (...a) => { count.verify++; return count.stub || real(...a); };
}
for (const f of ['sighashLegacy', 'sighashBip143', 'sighashTaproot']) {
  const real = Tx[f];
  Tx[f] = (...a) => { count.hash++; return real(...a); };
}
const counted = (fn) => { count.verify = count.hash = 0; const r = fn(); return { r, verify: count.verify, hash: count.hash }; };

const VALUE = 100000n;
/** Unsigned transaction with n inputs. */
const unsignedTx = (n, pad = 1) => ({
  version: 2, locktime: 0,
  inputs: Array.from({ length: n }, (_, i) => ({ txid: (i + 1).toString(16).padStart(64, '0'), vout: 0, scriptSig: NONE, sequence: 0xfffffffd, witness: [] })),
  outputs: Array.from({ length: pad }, () => ({ value: 1000n, script: b('0014' + '22'.repeat(20)) })),
});
/** Raw transaction whose inputs all spend `spk` with the final data given by final(i) = {ss, w}. */
function raw(n, spk, final, pad) {
  const tx = unsignedTx(n, pad), prevouts = {};
  tx.inputs.forEach((inp, i) => {
    const f = final(i);
    inp.scriptSig = b(f.ss || ''); inp.witness = (f.w || []).map(b);
    prevouts[inp.txid + ':0'] = { value: VALUE, script: b(spk) };
  });
  const parsed = Tx.parseTx(Tx.serializeTx(tx, tx.inputs.some(i => i.witness.length > 0)));
  return () => Psbt.buildModel(parsed, 'rawtx', 'mainnet', { prevouts });
}
const psbt = (n, entries) => {
  const bytes = buildPsbtV0({ txBytes: Tx.serializeTx(unsignedTx(n), false), inputs: Array.from({ length: n }, (_, i) => entries(i)), outputs: [[]] });
  return () => Psbt.buildModel(Psbt.parsePsbt(bytes), 'psbt', 'mainnet');
};
const finalWitness = (...items) => kv(8, NONE, Bytes.concat(Bytes.varintBytes(items.length), ...items.map(x => Bytes.concat(Bytes.varintBytes(x.length / 2), b(x)))));
const prev = (n, spk) => Array.from({ length: n }, () => ({ value: VALUE, script: b(spk) }));

const D = Array.from({ length: 16 }, (_, i) => BigInt(0x5000 + i));
const K = D.map(testPubkey);
const JUNK = D.map((_, i) => signEcdsa(Crypto.sha256(Uint8Array.of(i)), 0x9999n));

// How each multisig shape carries its script. msg() is what its keys sign.
const SHAPES = {
  p2wsh: (s) => ({ spk: wsh(s), final: (sigs) => ({ w: ['', ...sigs, s] }), segwit: true }),
  'p2sh-p2wsh': (s) => ({ spk: sh(wsh(s)), final: (sigs) => ({ ss: push(wsh(s)), w: ['', ...sigs, s] }), segwit: true }),
  p2sh: (s) => ({ spk: sh(s), final: (sigs) => ({ ss: '00' + sigs.map(push).join('') + push(s) }) }),
};
const msgFor = (shape, s, type = 1) => shape.segwit
  ? Tx.sighashBip143(unsignedTx(1), 0, b(s), type, prev(1, shape.spk), null)
  : Tx.sighashLegacy(unsignedTx(1), 0, b(s), type);

// ---- 1. Keys are consumed on every attempt -------------------------------------------------------
for (const [name, make] of Object.entries(SHAPES)) {
  const n = name === 'p2sh' ? 15 : 16; // a P2SH push is at most 520 bytes
  const s = multisig(n, K.slice(0, n)), shape = make(s);
  const { r, verify, hash } = counted(raw(1, shape.spk, () => shape.final(JUNK.slice(0, n))));
  eq(`${name} ${n}-of-${n} junk: one attempt per key`, verify, n);
  eq(`${name} ${n}-of-${n} junk: message hashed once`, hash, 1);
  eq(`${name} ${n}-of-${n} junk: invalid`, r.signaturesVerified, false);
}

{ // Every sequence of 2 signatures over 2-of-3, by keys 0..2 or a stranger, against a walk from the end as Core does
  const coreWalk = (signers, keys) => {
    let i = signers.length, k = keys.length;
    while (i > 0) { if (i > k) return false; if (keys[k - 1] === signers[i - 1]) i--; k--; }
    return true;
  };
  for (const [name, make] of Object.entries(SHAPES)) {
    const s = multisig(2, K.slice(0, 3)), shape = make(s), msg = msgFor(shape, s);
    const sig = [...D.slice(0, 3), 0x9999n].map(d => signEcdsa(msg, d));
    for (let x = 0; x < 4; x++) for (let y = 0; y < 4; y++) {
      const { r, verify } = counted(raw(1, shape.spk, () => shape.final([sig[x], sig[y]])));
      const want = coreWalk([x, y], [0, 1, 2]);
      eq(`${name} 2-of-3 signed by ${x},${y}`, r.signaturesVerified, want);
      ok(`${name} 2-of-3 signed by ${x},${y}: at most 3 attempts`, verify <= 3);
    }
  }
  // All 3-signature sequences over 5 key slots, one key listed twice. Signature = key identity, no curve math.
  const real = Crypto.ecdsaVerify, slots = [0, 1, 1, 2, 3], s = multisig(3, slots.map(i => K[i])), shape = SHAPES.p2wsh(s);
  Crypto.ecdsaVerify = (m, der, pk) => h(der) === JUNK[K.indexOf(h(pk))].slice(0, -2);
  let wrong = 0, valid = 0;
  for (let c = 0; c < 125; c++) {
    const who = [c % 5, Math.floor(c / 5) % 5, Math.floor(c / 25)];
    const got = raw(1, shape.spk, () => shape.final(who.map(i => JUNK[i])))().signaturesVerified;
    const want = coreWalk(who, slots);
    if (want) valid++;
    if (got !== want) wrong++;
  }
  Crypto.ecdsaVerify = real;
  eq('3-of-5 with a repeated key: same verdict as Core for all 125 sequences', wrong, 0);
  eq('3-of-5 with a repeated key: valid sequences seen', valid, 7);
}

for (const [name, make] of Object.entries(SHAPES)) { // Each sighash type is its own message
  const s = multisig(2, K.slice(0, 3)), shape = make(s);
  const { r, hash } = counted(raw(1, shape.spk, () => shape.final([signEcdsa(msgFor(shape, s, 1), D[0], 1), signEcdsa(msgFor(shape, s, 2), D[2], 2)])));
  eq(`${name} 2-of-3 with ALL and NONE: valid`, r.signaturesVerified, true);
  eq(`${name} 2-of-3 with ALL and NONE: two messages`, hash, 2);
}

{ // A signature that is never tried because an earlier one failed is not called invalid
  const s = multisig(2, K.slice(0, 3)), shape = SHAPES.p2wsh(s), good = signEcdsa(msgFor(shape, s), D[2]);
  const m = raw(1, shape.spk, () => shape.final([JUNK[0], good]))();
  eq('stranger first: that signature is invalid', m.inputs[0].rawSignatures[0].verified, false);
  eq('stranger first: the untried one is not checked', m.inputs[0].rawSignatures[1].verified, null);
  eq('stranger first: input invalid', m.inputs[0].signaturesVerified, false);
}

// ---- 2. Budget per buildModel call ---------------------------------------------------------------
const LIMIT = Psbt.MAX_SIG_CHECKS || 1000;
ok('limit is exposed', Psbt.MAX_SIG_CHECKS > 0);
ok('limit covers a sweep of 1000 single-signature inputs', LIMIT >= 1000);
ok('limit is bounded', LIMIT <= 2000);
const notFullyVerified = (name, m, last) => {
  eq(`${name}: last signature not checked`, last.verified, null);
  eq(`${name}: input not verified`, m.inputs[m.inputs.length - 1].signaturesVerified, null);
  eq(`${name}: model not verified`, m.signaturesVerified, null);
  ok(`${name}: not invalid`, m.status !== 'invalid' && m.inputs.every(i => i.status !== 'invalid'));
  const text = JSON.stringify(Analysis.analyze(m), (k, v) => typeof v === 'bigint' ? String(v) : v);
  ok(`${name}: analysis says not every signature was verified`, text.includes('not every signature was verified') && text.includes('Some signatures could not be checked'));
  ok(`${name}: analysis never says verified`, !/signatures verified/.test(text));
};
{
  count.stub = true;
  const DER = JUNK[0], P = K[0], XO = K[0].slice(2);
  const partial = (n, extra = () => []) => psbt(n, () => [witnessUtxo(VALUE, wpkh(P)), partialSig(P, DER), ...extra()]);
  const sweeps = {
    'p2wpkh partial': partial,
    'p2wpkh final': (n) => raw(n, wpkh(P), () => ({ w: [DER, P] })),
    'p2pkh final': (n) => raw(n, '76a914' + h(Crypto.hash160(b(P))) + '88ac', () => ({ ss: push(DER) + push(P) })),
    'p2tr key path': (n) => raw(n, '5120' + XO, () => ({ w: ['11'.repeat(64)] })),
    'p2wpkh partial and final copy': (n) => partial(n, () => [finalWitness(DER, P)]),
  };
  for (const [name, make] of Object.entries(sweeps)) {
    const full = counted(make(1000));
    eq(`${name} x1000: all verified`, full.r.signaturesVerified, true);
    eq(`${name} x1000: one verification each`, full.verify, 1000);
    const build = make(LIMIT + 1), over = counted(build);
    ok(`${name} over limit: at most the limit`, over.verify <= LIMIT);
    ok(`${name} over limit: no message hashed for nothing`, over.hash <= LIMIT);
    const last = over.r.inputs[LIMIT];
    notFullyVerified(`${name} over limit`, over.r, last.signatures[0] || last.rawSignatures[0]);
    eq(`${name} over limit: the next call gets a fresh budget`, counted(build).verify, over.verify);
  }
  { // The UI row of an unchecked input
    const m = partial(LIMIT + 1)(), el = mockEl();
    m.inputs = m.inputs.slice(-1);
    UI.renderInputs(el, m);
    ok('over limit: UI row says not checked', el.innerHTML.includes('not checked') && !el.innerHTML.includes('>verified<'));
  }
  { // Free verdicts survive: type 0 and a wrong key need no curve math
    const m = psbt(LIMIT + 1, (i) => [witnessUtxo(VALUE, wpkh(P)), partialSig(i < LIMIT ? P : K[1], DER)])();
    eq('over limit: wrong key still invalid', m.inputs[LIMIT].signatures[0].verified, false);
  }
  count.stub = false;
}
{ // Hostile multisig: partial and final signatures draw on one budget
  const real = Crypto.ecdsaVerify; let n = 0;
  Crypto.ecdsaVerify = () => { n++; return false; };
  const s = multisig(16, K);
  const junk = (i) => [witnessUtxo(VALUE, wsh(s)), kv(5, NONE, b(s)), ...K.map((k, j) => partialSig(k, JUNK[j])), finalWitness('', ...JUNK.slice().reverse(), s)];
  const m = psbt(100, junk)();
  eq('100 hostile 16-of-16 inputs: exactly the limit', n, LIMIT);
  eq('100 hostile 16-of-16 inputs: checked ones make it invalid', m.signaturesVerified, false);
  eq('100 hostile 16-of-16 inputs: last not checked', m.inputs[99].signaturesVerified, null);
  // A legacy message hashes the whole transaction, so a big one uses up the budget faster.
  n = 0;
  const pkh = '76a914' + h(Crypto.hash160(b(K[0]))) + '88ac';
  const big = raw(120, pkh, () => ({ ss: push(JUNK[0]) + push(K[0]) }), 30000)();
  ok('legacy inputs in a 0.9 MB transaction: fewer checks', n > 0 && n < 120);
  eq('legacy inputs in a 0.9 MB transaction: last not checked', big.inputs[119].rawSignatures[0].verified, null);
  Crypto.ecdsaVerify = real;
}
{ // A script is read a fixed number of times, however many partial signatures the input carries
  const ws = '51'.repeat(200), real = Script.disassemble;
  const reads = (n) => {
    const build = psbt(1, () => [witnessUtxo(VALUE, wsh(ws)), kv(5, NONE, b(ws)), ...K.slice(0, n).map(k => partialSig(k, JUNK[0]))]);
    let c = 0;
    Script.disassemble = (x) => { if (x.length === 200) c++; return real(x); };
    build();
    Script.disassemble = real;
    return c;
  };
  eq('custom script reads do not grow with partial signatures', reads(16), reads(1));
}
{ // Budget running out inside a multisig leaves it unchecked, neither valid nor invalid
  count.stub = true;
  const s = multisig(3, K.slice(0, 3)), shape = SHAPES.p2wsh(s), n = Math.floor(LIMIT / 3) + 1;
  const m = raw(n, shape.spk, () => shape.final(JUNK.slice(0, 3)))();
  if (LIMIT % 3) eq('cut inside a multisig: first part verified', m.inputs[n - 1].rawSignatures[0].verified, true);
  notFullyVerified('cut inside a multisig', m, m.inputs[n - 1].rawSignatures[2]);
  count.stub = false;
}

// ---- 3. Scripts from PSBT fields must match the locking script -----------------------------------
{
  const fake = push(K[0]) + 'ac', honest = push(K[1]) + 'ac', legacyMsg = Tx.sighashLegacy(unsignedTx(1), 0, b(fake), 1);
  const segMsg = (script, spk) => Tx.sighashBip143(unsignedTx(1), 0, script, 1, prev(1, spk), null);
  const redeem = (x) => kv(4, NONE, b(x)), witness = (x) => kv(5, NONE, b(x));
  const code = Tx.p2wpkhScriptCode(Crypto.hash160(b(K[0])));
  const one = (spk, msg, ...e) => counted(psbt(1, () => [witnessUtxo(VALUE, spk), partialSig(K[0], signEcdsa(msg, D[0])), ...e]));
  const cases = {
    p2wsh: [(spk) => one(spk, segMsg(b(fake), spk), witness(fake)), wsh(honest), wsh(fake), /witness_script hash does not match/],
    p2sh: [(spk) => one(spk, legacyMsg, redeem(fake)), sh(honest), sh(fake), /redeem_script hash does not match/],
    'p2sh-p2wpkh': [(spk) => one(spk, segMsg(code, spk), redeem(wpkh(K[0]))), sh(wpkh(K[1])), sh(wpkh(K[0])), /redeem_script hash does not match/],
    'p2sh-p2wsh fake redeem': [(spk) => one(spk, segMsg(b(fake), spk), redeem(wsh(fake)), witness(fake)), sh(wsh(honest)), sh(wsh(fake)), /redeem_script hash does not match/],
  };
  const inner = sh(wsh(honest));
  const checkFake = (name, { r, verify }, re) => {
    eq(`${name}: fake script, signature not checked`, r.inputs[0].signatures[0].verified, null);
    eq(`${name}: fake script, model not verified`, r.signaturesVerified, null);
    eq(`${name}: fake script, nothing computed`, verify, 0);
    ok(`${name}: problem line kept`, r.inputs[0].problems.some(p => p.level === 'danger' && re.test(p.text)));
  };
  for (const [name, [run, bad, good, re]] of Object.entries(cases)) {
    checkFake(name, run(bad), re);
    eq(`${name}: matching script verifies`, run(good).r.signaturesVerified, true);
  }
  checkFake('p2sh-p2wsh fake witness script', one(inner, segMsg(b(fake), inner), redeem(wsh(honest)), witness(fake)), /witness_script hash does not match/);
  { // A fake script cannot make a real signature look invalid either
    const spk = wsh(honest);
    const m = psbt(1, () => [witnessUtxo(VALUE, spk), witness(fake), partialSig(K[1], signEcdsa(segMsg(b(honest), spk), D[1]))])();
    eq('p2wsh: real signature next to a fake script is not checked', m.inputs[0].signatures[0].verified, null);
  }
  for (const [name, e] of Object.entries({ redeem: [redeem(fake)], witness: [witness(fake)], both: [redeem(wsh(fake)), witness(fake)] })) {
    const m = psbt(1, () => [partialSig(K[0], signEcdsa(legacyMsg, D[0])), ...e])();
    eq(`prevout unknown, ${name} script: not checked`, m.inputs[0].signatures[0].verified, null);
  }
}

exit();
