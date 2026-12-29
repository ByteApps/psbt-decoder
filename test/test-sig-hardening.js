// Signature verification must not false-invalid unsupported/incomplete spends.
// These assertions fail against the pre-hardening verifier.
'use strict';
const {
  loadModules, makeAssert, buildPsbtV0, witnessUtxo, bip32Deriv, partialSig, sighashType, kv, u32le,
} = require('./helpers');
loadModules();
const { Bytes, Tx, Psbt, Crypto, Script, Analysis } = globalThis;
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

exit();
