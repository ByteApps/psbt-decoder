// Signature verification must not false-invalid unsupported/incomplete spends.
// These assertions fail against the pre-hardening verifier.
'use strict';
const {
  loadModules, makeAssert, buildPsbtV0, witnessUtxo, bip32Deriv, partialSig, sighashType, kv, u32le,
  testPubkey, signEcdsa, signSchnorr, mockEl,
} = require('./helpers');
loadModules();
const { Bytes, Tx, Psbt, Crypto, Script, Analysis, UI } = globalThis;
const { eq, ok, exit } = makeAssert();

const PK = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'; // G
const PK2 = '02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5'; // 2G
const h160 = (pk) => Bytes.bytesToHex(Crypto.hash160(Bytes.hexToBytes(pk)));
const p2wpkh = (pk) => '0014' + h160(pk);
// Structurally valid DER + SIGHASH_ALL (not a real signature for these txs)
const DER_ALL = '304402206bda0995cd7f386b59f878b12aaea25918614ddd343c6a023ddcc9eaea05d85902200b13db07de80c902cd8fc2a96695c551e92fc32a31b28766818e79618ea1a1b801';

function oneIn({ spkHex, valueIn = 100000n, valueOut = 99000n, entries }) {
  const unsigned = {
    version: 2, locktime: 0,
    inputs: [{ txid: '11'.repeat(32), vout: 0, scriptSig: new Uint8Array(0), sequence: 0xfffffffd, witness: [] }],
    outputs: [{ value: valueOut, script: Bytes.hexToBytes(p2wpkh(PK2)) }],
  };
  const txBytes = Tx.serializeTx(unsigned, false);
  const inEntries = [witnessUtxo(valueIn, spkHex), ...entries];
  const bytes = buildPsbtV0({ txBytes, inputs: [inEntries], outputs: [[]] });
  return Psbt.buildModel(Psbt.parsePsbt(bytes), 'psbt', 'mainnet');
}

// --- Incomplete / unsupported → not checked (null), never false ---
{
  const redeem = Bytes.hexToBytes(p2wpkh(PK));
  const p2sh = 'a914' + Bytes.bytesToHex(Crypto.hash160(redeem)) + '87';
  const m = oneIn({ spkHex: p2sh, entries: [partialSig(PK, DER_ALL)] });
  eq('p2sh without redeem: verified is null', m.inputs[0].signatures[0].verified, null);
  ok('p2sh without redeem: not invalid status', m.inputs[0].status !== 'invalid');
}

{
  // Nonstandard / unknown spend must not go through the guessing verifier.
  const weird = '51'; // OP_1
  const m = oneIn({ spkHex: weird, entries: [partialSig(PK, DER_ALL)] });
  eq('unknown spend: verified null', m.inputs[0].signatures[0].verified, null);
  ok('unknown spend: not invalid', m.inputs[0].status !== 'invalid');
}

{
  // Unusual sighash flag (not ALL/NONE/SINGLE/ACP variants)
  const m = oneIn({
    spkHex: p2wpkh(PK),
    entries: [partialSig(PK, DER_ALL.slice(0, -2) + '40')],
  });
  eq('unusual sighash: verified null', m.inputs[0].signatures[0].verified, null);
}

{
  // Script with OP_CODESEPARATOR — we do not implement codesep positions.
  const ws = Bytes.concat(
    Uint8Array.of(0x21), Bytes.hexToBytes(PK), Uint8Array.of(0xab, 0xac), // OP_CODESEPARATOR OP_CHECKSIG
  );
  const p2wsh = '0020' + Bytes.bytesToHex(Crypto.sha256(ws));
  const m = oneIn({
    spkHex: p2wsh,
    entries: [
      kv(5, new Uint8Array(0), ws), // witness_script
      partialSig(PK, DER_ALL),
    ],
  });
  eq('OP_CODESEPARATOR script: verified null', m.inputs[0].signatures[0].verified, null);
}

{
  // Finalized Taproot script-path shape: [schnorrSig, script, controlBlock]
  const xo = 'cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115';
  const out = Bytes.bytesToHex(Crypto.taprootOutputKey(Bytes.hexToBytes(xo), new Uint8Array(0)));
  const sig = Bytes.hexToBytes('5fbc0b0698597c7f0a23f0526ab72775b7aa4a6f4cf4cc152206e7c201eb656e363f66df6497def7bd578132051c7d6c661a05024e20a7d6a0d79dc14b5d11e2');
  const script = Uint8Array.of(0x51); // OP_1
  const control = Bytes.concat(Uint8Array.of(0xc0), Bytes.hexToBytes(xo)); // leaf version + internal key
  const witStack = Bytes.concat(
    Bytes.varintBytes(3),
    Bytes.varintBytes(sig.length), sig,
    Bytes.varintBytes(script.length), script,
    Bytes.varintBytes(control.length), control,
  );
  const unsigned = {
    version: 2, locktime: 0,
    inputs: [{ txid: '11'.repeat(32), vout: 0, scriptSig: new Uint8Array(0), sequence: 0xfffffffd, witness: [] }],
    outputs: [{ value: 99000n, script: Bytes.hexToBytes(p2wpkh(PK2)) }],
  };
  const txBytes = Tx.serializeTx(unsigned, false);
  const bytes = buildPsbtV0({
    txBytes,
    inputs: [[
      witnessUtxo(100000n, '5120' + out),
      kv(8, new Uint8Array(0), witStack), // final_scriptwitness
    ]],
    outputs: [[]],
  });
  const m = Psbt.buildModel(Psbt.parsePsbt(bytes), 'psbt', 'mainnet');
  ok('tap script-path finalized: raw sigs not false', m.inputs[0].rawSignatures.every(s => s.verified !== false));
  ok('tap script-path: not invalid status', m.inputs[0].status !== 'invalid');
}

{
  // Taproot key-path with annex (0x50…) — must not false-invalid.
  const xo = 'cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115';
  const out = Bytes.bytesToHex(Crypto.taprootOutputKey(Bytes.hexToBytes(xo), new Uint8Array(0)));
  const sig = Bytes.hexToBytes('5fbc0b0698597c7f0a23f0526ab72775b7aa4a6f4cf4cc152206e7c201eb656e363f66df6497def7bd578132051c7d6c661a05024e20a7d6a0d79dc14b5d11e2');
  const annex = Bytes.hexToBytes('50010203');
  const witStack = Bytes.concat(
    Bytes.varintBytes(2),
    Bytes.varintBytes(sig.length), sig,
    Bytes.varintBytes(annex.length), annex,
  );
  const unsigned = {
    version: 2, locktime: 0,
    inputs: [{ txid: '11'.repeat(32), vout: 0, scriptSig: new Uint8Array(0), sequence: 0xfffffffd, witness: [] }],
    outputs: [{ value: 99000n, script: Bytes.hexToBytes(p2wpkh(PK2)) }],
  };
  const txBytes = Tx.serializeTx(unsigned, false);
  const bytes = buildPsbtV0({
    txBytes,
    inputs: [[
      witnessUtxo(100000n, '5120' + out),
      kv(8, new Uint8Array(0), witStack),
    ]],
    outputs: [[]],
  });
  const m = Psbt.buildModel(Psbt.parsePsbt(bytes), 'psbt', 'mainnet');
  ok('tap annex: not verified false', m.inputs[0].rawSignatures.every(s => s.verified !== false));
  ok('tap annex: not invalid status', m.inputs[0].status !== 'invalid');
}

{
  // Malformed / hostile values must not throw out of buildModel.
  let threw = false;
  try {
    const m = oneIn({
      spkHex: p2wpkh(PK),
      entries: [partialSig(PK, '30ff')], // truncated DER
    });
    ok('truncated DER handled', m.inputs[0].signatures[0].verified === false || m.inputs[0].signatures[0].verified === null);
  } catch (e) {
    threw = true;
  }
  ok('truncated DER does not throw', !threw);
}

// --- Single-key: pubkey must commit to locking script for verified:true ---
{
  const m = oneIn({
    spkHex: p2wpkh(PK),
    entries: [partialSig(PK2, DER_ALL)], // wrong pubkey for this witness program
  });
  ok('wrong pubkey never verified true', m.inputs[0].signatures[0].verified !== true);
  // Wrong key for a supported single-key type is invalid (or at least not verified).
  eq('wrong pubkey is invalid', m.inputs[0].signatures[0].verified, false);
}

// --- Taproot output change: without BIP371 fields needed to check, stay unknown ---
{
  const fp = 'deadbeef';
  const internal = 'cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115';
  const outHash = Bytes.bytesToHex(Crypto.taprootOutputKey(Bytes.hexToBytes(internal), new Uint8Array(0)));
  const unsigned = {
    version: 2, locktime: 0,
    inputs: [{ txid: 'aa'.repeat(32), vout: 0, scriptSig: new Uint8Array(0), sequence: 0xffffffff, witness: [] }],
    outputs: [{ value: 1000n, script: Bytes.hexToBytes('5120' + outHash) }],
  };
  const txBytes = Tx.serializeTx(unsigned, false);
  const leafCount = Bytes.varintBytes(0);
  const deriv = Bytes.concat(Bytes.hexToBytes(fp), u32le(0x80000056), u32le(0x80000000), u32le(0x80000000), u32le(0), u32le(0));
  const tapDeriv = kv(7, Bytes.hexToBytes(internal), Bytes.concat(leafCount, deriv));
  const bytes = buildPsbtV0({
    txBytes,
    inputs: [[
      witnessUtxo(2000n, p2wpkh(PK)),
      bip32Deriv(6, PK, fp, [0x80000054, 0x80000000, 0x80000000, 0, 0]),
    ]],
    outputs: [[tapDeriv]], // tap_bip32 only — no tap_internal_key / tap_tree; merkle root is an INPUT field
  });
  const m = Psbt.buildModel(Psbt.parsePsbt(bytes), 'psbt', 'mainnet');
  eq('tap out without checkable fields: not change', m.outputs[0].isChange, false);
  ok('tap out: no mismatch warn', !m.outputs[0].problems.some(p => /does not match/.test(p.text)));
  const a = Analysis.analyze(m);
  ok('tap out: analysis no mismatch warn', !a.checks.some(c => /does not match the locking script/.test(c.title)));
}

// --- Fixtures for claimed types must exist (populated after generator update) ---
{
  const fx = require('./fixtures.json');
  for (const name of [
    'p2pkh_signed', 'p2pkh_finalized', 'p2pkh_signed_tampered',
    'p2wpkh_signed', 'p2wpkh_finalized', 'p2wpkh_signed_tampered',
    'p2shp2wpkh_signed', 'p2shp2wpkh_finalized', 'p2shp2wpkh_signed_tampered',
    'multisig_partial', 'multisig_partial_tampered',
    'taproot_signed', 'taproot_signed_tampered',
    'p2wpkh_sighash_none', 'p2wpkh_sighash_single',
  ]) {
    ok('fixture present: ' + name, typeof fx[name] === 'string' && fx[name].length > 20);
  }
}

// ---------------------------------------------------------------------------------------
// Real signatures over one input: 65-byte SIGHASH_DEFAULT, and final data next to partial sigs
// ---------------------------------------------------------------------------------------
{
  const D1 = 0x1111n, D2 = 0x2222n, D3 = 0x3333n; // throwaway test keys
  const K1 = testPubkey(D1), K2 = testPubkey(D2), K3 = testPubkey(D3);
  const X1 = K1.slice(2);
  const b = Bytes.hexToBytes, h = Bytes.bytesToHex;
  const push = (x) => (x.length / 2).toString(16).padStart(2, '0') + x; // up to 75 bytes
  const NONE = new Uint8Array(0);
  const stack = (items) => Bytes.concat(Bytes.varintBytes(items.length), ...items.flatMap(x => [Bytes.varintBytes(x.length / 2), b(x)]));
  const finalWitness = (...items) => kv(8, NONE, stack(items));
  const finalScriptSig = (x) => kv(7, NONE, b(x));
  const tapKeySig = (x) => kv(0x13, NONE, b(x));
  const VALUE = 100000n;
  const txWith = (scriptSig = '', witness = []) => ({
    version: 2, locktime: 0,
    inputs: [{ txid: '11'.repeat(32), vout: 0, scriptSig: b(scriptSig), sequence: 0xfffffffd, witness: witness.map(b) }],
    outputs: [{ value: 99000n, script: b(p2wpkh(PK2)) }],
  });
  const tx = txWith();
  const prev = (spk) => [{ value: VALUE, script: b(spk) }];
  // spk === null: no prevout data at all
  const psbt = (spk, ...entries) => {
    const utxo = spk === null ? [] : [witnessUtxo(VALUE, spk)];
    return Psbt.buildModel(Psbt.parsePsbt(buildPsbtV0({ txBytes: Tx.serializeTx(tx, false), inputs: [[...utxo, ...entries]], outputs: [[]] })), 'psbt', 'mainnet');
  };
  const raw = (spk, scriptSig, witness) => Psbt.buildModel(Tx.parseTx(Tx.serializeTx(txWith(scriptSig, witness), true)), 'rawtx', 'mainnet',
    spk === null ? {} : { prevouts: { ['11'.repeat(32) + ':0']: { value: VALUE, script: b(spk) } } });
  const dangers = (m) => m.inputs[0].problems.filter(p => p.level === 'danger').length;
  const isValid = (name, m) => {
    eq(name + ': verified', m.signaturesVerified, true);
    ok(name + ': not invalid', m.inputs[0].status !== 'invalid');
    eq(name + ': no problems', m.inputs[0].problems.filter(p => !/non-SegWit/.test(p.text)).length, 0);
  };
  const isInvalid = (name, m) => {
    eq(name + ': verified false', m.signaturesVerified, false);
    eq(name + ': input status', m.inputs[0].status, 'invalid');
    eq(name + ': model status', m.status, 'invalid');
    eq(name + ': one danger message', dangers(m), 1);
  };
  const isUnchecked = (name, m) => {
    eq(name + ': unchecked', m.signaturesVerified, null);
    eq(name + ': input unchecked', m.inputs[0].signaturesVerified, null);
    ok(name + ': not invalid', m.inputs[0].status !== 'invalid');
    eq(name + ': no danger', dangers(m), 0);
  };
  const corrupt = (sig) => sig.slice(0, -4) + (parseInt(sig.slice(-4, -2), 16) ^ 1).toString(16).padStart(2, '0') + sig.slice(-2);

  // --- Taproot: 64 bytes, or 65 with a non-zero hash_type. Never 65 ending in 0x00 ---
  const TR = '5120' + X1;
  const tapMsg = (type) => Tx.sighashTaproot(tx, 0, type, prev(TR), { cache: Tx.createSighashCache() });
  const s64 = signSchnorr(tapMsg(0), D1);
  const s65 = (type) => signSchnorr(tapMsg(type), D1) + type.toString(16).padStart(2, '0');
  const s00 = s64 + '00';

  isValid('tapKeySig 64B', psbt(TR, tapKeySig(s64)));
  isValid('tap final 64B', psbt(TR, finalWitness(s64)));
  isValid('tap raw tx 64B', raw(TR, '', [s64]));
  for (const type of [0x01, 0x02, 0x03, 0x81, 0x82, 0x83]) {
    isValid('tapKeySig 65B 0x' + type.toString(16), psbt(TR, tapKeySig(s65(type))));
    isValid('tap final 65B 0x' + type.toString(16), psbt(TR, finalWitness(s65(type))));
  }
  isValid('tapKeySig + same final', psbt(TR, tapKeySig(s64), finalWitness(s64)));

  isInvalid('tapKeySig 65B 0x00', psbt(TR, tapKeySig(s00)));
  isInvalid('tapKeySig 65B 0x00, no prevout', psbt(null, tapKeySig(s00)));
  isInvalid('tap final 65B 0x00', psbt(TR, finalWitness(s00)));
  isInvalid('tap final 65B 0x00, no prevout', psbt(null, finalWitness(s00)));
  isInvalid('tap final 65B 0x00 + annex', psbt(TR, finalWitness(s00, '50010203')));
  isInvalid('tap raw tx 65B 0x00', raw(TR, '', [s00]));
  isInvalid('tap raw tx 65B 0x00, no prevout', raw(null, '', [s00]));
  isInvalid('good tapKeySig + 65B 0x00 final', psbt(TR, tapKeySig(s64), finalWitness(s00)));
  isInvalid('65B 0x00 in both: one message', psbt(TR, tapKeySig(s00), finalWitness(s00)));
  isInvalid('real fixture + 0x00', (() => {
    const p = Psbt.parsePsbt(Bytes.base64ToBytes(require('./fixtures.json').taproot_signed));
    const inputs = p.inputs.map(i => i.raw.map(e => kv(e.type, e.keyData, e.type === 8 ? stack([h(Tx.parseWitnessStack(e.value)[0]) + '00']) : e.value)));
    return Psbt.buildModel(Psbt.parsePsbt(buildPsbtV0({ txBytes: p.global.unsignedTx.bytes, inputs, outputs: p.outputs.map(() => []) })), 'psbt', 'mainnet');
  })());
  isUnchecked('tap raw tx 64B, no prevout', raw(null, '', [s64]));
  isUnchecked('tap raw tx 65B 0x01, no prevout', raw(null, '', [s65(1)]));

  // Script path: the signature positions are known for CHECKSIG scripts only
  const leaf = '20' + X1 + 'ac';
  const control = 'c0' + X1;
  const control65 = control + 'ab'.repeat(31) + '00'; // one merkle step: 65 bytes, ends in 0x00
  const tapScriptSig = (x) => kv(0x14, b(X1 + 'cd'.repeat(32)), b(x));
  isInvalid('tapScriptSig 65B 0x00', psbt(TR, tapScriptSig(s00)));
  isUnchecked('tapScriptSig 64B', psbt(TR, tapScriptSig(s64)));
  isInvalid('tapscript final 65B 0x00', psbt(TR, finalWitness(s00, leaf, control65)));
  isInvalid('tapscript raw tx 65B 0x00, no prevout', raw(null, '', [s00, leaf, control]));
  isInvalid('CHECKSIGADD final 65B 0x00', psbt(TR, finalWitness(s00, '', `20${X1}ac20${K2.slice(2)}ba519c`, control)));
  isUnchecked('tapscript final 64B, 65B control block ending 0x00', psbt(TR, finalWitness(s64, leaf, control65)));
  // <hash preimage check> leaf: a 65-byte item ending in 0x00 may be data, not a signature
  isUnchecked('tapscript 65B data ending 0x00', psbt(TR, finalWitness(s64, s00, 'a820' + 'ee'.repeat(32) + '88' + leaf, control)));
  {
    const ws = 'a820' + 'ee'.repeat(32) + '87';
    isUnchecked('P2WSH 65B data ending 0x00', psbt('0020' + h(Crypto.sha256(b(ws))), kv(5, NONE, b(ws)), finalWitness(s00, ws)));
  }

  // --- A valid partialSig must not hide what the final scriptSig/witness carries ---
  const WPKH = p2wpkh(K1);
  const e143 = (d, code, spk, type = 1) => signEcdsa(Tx.sighashBip143(tx, 0, code, type, prev(spk), Tx.createSighashCache()), d, type);
  const sig = e143(D1, Tx.p2wpkhScriptCode(Crypto.hash160(b(K1))), WPKH);
  const wrongKeySig = e143(D2, Tx.p2wpkhScriptCode(Crypto.hash160(b(K1))), WPKH);
  const good = partialSig(K1, sig);

  isValid('p2wpkh partial only', psbt(WPKH, good));
  isValid('p2wpkh partial + good final', psbt(WPKH, good, finalWitness(sig, K1)));
  isValid('p2wpkh raw tx', raw(WPKH, '', [sig, K1]));
  isInvalid('p2wpkh partial + corrupted final', psbt(WPKH, good, finalWitness(corrupt(sig), K1)));
  { // The Signatures row must show a bad final signature next to a good partial one.
    const notes = (model) => {
      const el = mockEl();
      UI.renderInputs(el, model);
      return (el.innerHTML.match(/muted">(verified|invalid|not checked)</g) || []).map(x => x.slice(7, -1)).join();
    };
    eq('ui: good partial + bad final', notes(psbt(WPKH, good, finalWitness(corrupt(sig), K1))), 'verified,invalid');
    eq('ui: identical final listed once', notes(psbt(WPKH, good, finalWitness(sig, K1))), 'verified');
  }
  isInvalid('p2wpkh partial + final by another key', psbt(WPKH, good, finalWitness(wrongKeySig, K1)));
  isInvalid('p2wpkh partial + final naming another key', psbt(WPKH, good, finalWitness(sig, K2)));
  isInvalid('p2wpkh corrupted partial + good final', psbt(WPKH, partialSig(K1, corrupt(sig)), finalWitness(sig, K1)));
  isInvalid('p2wpkh corrupted in both: one message', psbt(WPKH, partialSig(K1, corrupt(sig)), finalWitness(corrupt(sig), K1)));
  ok('p2wpkh good final: analysis says verified', Analysis.analyze(psbt(WPKH, good, finalWitness(sig, K1))).checks.some(c => /signatures verified/.test(c.detail || '')));
  for (const [name, ...entries] of [
    ['unusual sighash in final', finalWitness(sig.slice(0, -2) + '40', K1)],
    ['no signature in final', finalWitness('', K1)],
    ['empty final witness', finalWitness()],
    ['empty final scriptSig', finalScriptSig('')],
    ['extra final witness item', finalWitness(sig, K1, K1)],
    ['unparseable final witness', kv(8, NONE, b('05'))],
    ['signature in scriptSig instead of witness', finalScriptSig(push(sig) + push(K1))],
  ]) {
    const m = psbt(WPKH, good, ...entries);
    isUnchecked('p2wpkh partial + ' + name, m);
    ok('p2wpkh partial + ' + name + ': says so', m.inputs[0].problems.some(p => p.level === 'warn' && /could not be verified/.test(p.text)));
    ok('p2wpkh partial + ' + name + ': analysis never says verified', !Analysis.analyze(m).checks.some(c => /signatures verified/.test(c.detail || '')));
  }

  // Legacy: key read from the scriptSig (P2PKH) or the locking script (P2PK)
  for (const [name, spk, key] of [['p2pkh', '76a914' + h160(K1) + '88ac', push(K1)], ['p2pk', push(K1) + 'ac', '']]) {
    const s = signEcdsa(Tx.sighashLegacy(tx, 0, b(spk), 1), D1);
    isValid(name + ' partial + good final', psbt(spk, partialSig(K1, s), finalScriptSig(push(s) + key)));
    isInvalid(name + ' partial + corrupted final', psbt(spk, partialSig(K1, s), finalScriptSig(push(corrupt(s)) + key)));
  }

  // 2-of-3 P2WSH, bare and wrapped: the final data does not name the keys
  const ws = '52' + push(K1) + push(K2) + push(K3) + '53ae';
  const program = '0020' + h(Crypto.sha256(b(ws)));
  for (const [name, spk, extra] of [
    ['p2wsh 2-of-3', program, []],
    ['p2sh-p2wsh 2-of-3', 'a914' + h(Crypto.hash160(b(program))) + '87', [kv(4, NONE, b(program)), finalScriptSig(push(program))]],
  ]) {
    const [a, c] = [D1, D3].map(d => e143(d, b(ws), spk));
    const m = (...items) => psbt(spk, kv(5, NONE, b(ws)), partialSig(K1, a), partialSig(K3, c), ...extra, finalWitness(...items, ws));
    const full = m('', a, c);
    isValid(name + ' partials + good final', full);
    eq(name + ': keys recovered', full.inputs[0].rawSignatures.map(s => s.pubkey).join(), [K1, K3].join());
    isInvalid(name + ' corrupted final', m('', a, corrupt(c)));
    isInvalid(name + ' final in wrong key order', m('', c, a));
    isInvalid(name + ' same signature twice', m('', a, a));
    isUnchecked(name + ' final one signature short', m('', a));
  }
}

exit();
