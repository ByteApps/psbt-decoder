// Analysis coverage that must pass on current main (fee, sighash, dust, duplicates, status).
'use strict';
const path = require('path');
const {
  loadModules, makeAssert, buildPsbtV0, witnessUtxo, bip32Deriv, sighashType, partialSig, readExampleTx, kv,
} = require('./helpers');
loadModules();
const { Bytes, Tx, Psbt, Analysis, Script, Crypto } = globalThis;
const { eq, ok, exit } = makeAssert();

const H = 0x80000000;
const fp = 'deadbeef';
const pub = (n) => '02' + n.toString(16).padStart(2, '0').repeat(32);
const spkOf = (pk) => '0014' + Bytes.bytesToHex(Crypto.hash160(Bytes.hexToBytes(pk)));
const spk = spkOf(pub(1));

function oneInOneOutPsbt({ valueIn = 100000n, valueOut = 99000n, pathIn, pathOut, fpIn = fp, fpOut = fp, sighash, sig, outScript }) {
  const { txBytes, tx } = (() => {
    const prevSpk = Bytes.hexToBytes(spk);
    const outSpk = outScript || Bytes.hexToBytes(spkOf(pub(2)));
    const unsigned = {
      version: 2, locktime: 0,
      inputs: [{ txid: '11'.repeat(32), vout: 0, scriptSig: new Uint8Array(0), sequence: 0xfffffffd, witness: [] }],
      outputs: [{ value: valueOut, script: outSpk }],
    };
    const ser = Tx.serializeTx(unsigned, false);
    return { txBytes: ser, tx: Tx.parseTx(ser) };
  })();
  const inEntries = [witnessUtxo(valueIn, spk)];
  if (pathIn) inEntries.push(bip32Deriv(6, pub(1), fpIn, pathIn));
  if (sighash !== undefined) inEntries.push(sighashType(sighash));
  if (sig) inEntries.push(partialSig(pub(1), sig));
  const outEntries = [];
  if (pathOut) outEntries.push(bip32Deriv(2, pub(2), fpOut, pathOut));
  // Pad to match tx input/output counts if building from example later — here 1/1.
  const bytes = buildPsbtV0({ txBytes, inputs: [inEntries], outputs: [outEntries] });
  const model = Psbt.buildModel(Psbt.parsePsbt(bytes), 'psbt', 'mainnet');
  return { model, analysis: Analysis.analyze(model) };
}

// Reasonable fee → ok verdict when unsigned
{
  const { model, analysis } = oneInOneOutPsbt({
    pathIn: [H + 84, H, H, 0, 0],
    pathOut: [H + 84, H, H, 1, 0],
  });
  eq('fee ok status', model.status, 'unsigned');
  eq('fee ok verdict', analysis.verdict, 'ok');
  ok('fee check present', analysis.checks.some(c => c.level === 'ok' && /Fee looks reasonable/.test(c.title)));
  ok('change claim unverified', analysis.checks.some(c => c.level === 'info' && /claimed as change/.test(c.title) && /unverified|cannot prove/i.test(c.detail)));
  ok('change not ok assurance', !analysis.checks.some(c => c.level === 'ok' && /change/.test(c.title)));
}

// SIGHASH_NONE declared → danger
{
  const { analysis } = oneInOneOutPsbt({ sighash: 2, pathIn: [H + 84, H, H, 0, 0] });
  eq('none verdict', analysis.verdict, 'danger');
  ok('none title', analysis.checks.some(c => c.level === 'danger' && /SIGHASH_NONE/.test(c.title)));
}

// SIGHASH_SINGLE → warn
{
  const { analysis } = oneInOneOutPsbt({ sighash: 3, pathIn: [H + 84, H, H, 0, 0] });
  eq('single verdict', analysis.verdict, 'caution');
  ok('single title', analysis.checks.some(c => c.level === 'warn' && /SIGHASH_SINGLE/.test(c.title)));
}

// ANYONECANPAY → warn
{
  const { analysis } = oneInOneOutPsbt({ sighash: 0x81, pathIn: [H + 84, H, H, 0, 0] });
  ok('acp title', analysis.checks.some(c => c.level === 'warn' && /ANYONECANPAY/.test(c.title)));
}

// Dust output
{
  const { analysis } = oneInOneOutPsbt({ valueIn: 1000n, valueOut: 100n, pathIn: [H + 84, H, H, 0, 0] });
  ok('dust warn', analysis.checks.some(c => c.level === 'warn' && /dust/.test(c.title)));
}

// Outputs exceed inputs
{
  const { analysis } = oneInOneOutPsbt({ valueIn: 1000n, valueOut: 5000n });
  eq('overspend verdict', analysis.verdict, 'danger');
  ok('overspend title', analysis.checks.some(c => /Outputs exceed inputs/.test(c.title)));
}

// Duplicate inputs
{
  const unsigned = {
    version: 2, locktime: 0,
    inputs: [
      { txid: 'aa'.repeat(32), vout: 0, scriptSig: new Uint8Array(0), sequence: 0xffffffff, witness: [] },
      { txid: 'aa'.repeat(32), vout: 0, scriptSig: new Uint8Array(0), sequence: 0xffffffff, witness: [] },
    ],
    outputs: [{ value: 1000n, script: Bytes.hexToBytes(spk) }],
  };
  const txBytes = Tx.serializeTx(unsigned, false);
  const bytes = buildPsbtV0({
    txBytes,
    inputs: [[witnessUtxo(2000n, spk)], [witnessUtxo(2000n, spk)]],
    outputs: [[]],
  });
  const a = Analysis.analyze(Psbt.buildModel(Psbt.parsePsbt(bytes), 'psbt', 'mainnet'));
  ok('dup input danger', a.checks.some(c => c.level === 'danger' && /Duplicate input/.test(c.title)));
}

// No BIP32 → change cannot be identified
{
  const { analysis } = oneInOneOutPsbt({});
  ok('no change warn', analysis.checks.some(c => c.level === 'warn' && /Change cannot be identified/.test(c.title)));
}

// Finalizing removes the paths: info only when EVERY input is finalized
{
  const spk = '0014' + 'aa'.repeat(20);
  const unsigned = {
    version: 2, locktime: 0,
    inputs: ['11', '22'].map(h => ({ txid: h.repeat(32), vout: 0, scriptSig: new Uint8Array(0), sequence: 0xffffffff, witness: [] })),
    outputs: [{ value: 1000n, script: Bytes.hexToBytes(spk) }],
  };
  const finalWitness = kv(0x08, new Uint8Array(0), Uint8Array.of(2, 1, 0x01, 1, 0x02));
  const run = (finalized) => Analysis.analyze(Psbt.buildModel(Psbt.parsePsbt(buildPsbtV0({
    txBytes: Tx.serializeTx(unsigned, false),
    inputs: [0, 1].map(i => i < finalized ? [witnessUtxo(2000n, spk), finalWitness] : [witnessUtxo(2000n, spk)]),
    outputs: [[]],
  })), 'psbt', 'mainnet')).checks.find(c => /Change cannot be identified/.test(c.title));
  eq('all inputs finalized: change check is info', run(2).level, 'info');
  eq('finalized detail says what to do', run(2).detail, 'A finished transaction no longer says which outputs are yours. Check every address and amount.');
  eq('one of two finalized: still a warning', run(1).level, 'warn');
  eq('unsigned without paths: still a warning', run(0).level, 'warn');
}

// Fixture: signed status wording
{
  const fx = require('./fixtures.json');
  const m = Psbt.buildModel(Psbt.parsePsbt(Bytes.base64ToBytes(fx.p2wpkh_signed)), 'psbt', 'mainnet');
  const a = Analysis.analyze(m);
  eq('signed fixture status', m.status, 'signed');
  ok('signed status language', a.checks.some(c => /Signing status: Fully signed/.test(c.title)));
  ok('signed no blanket unverified warn', !a.checks.some(c => c.level === 'warn' && /unverified|structural only|not cryptographically verified/i.test(c.title)));
}

// OP_RETURN burn
{
  const opret = Bytes.concat(Uint8Array.of(0x6a, 0x05), Bytes.hexToBytes('68656c6c6f'));
  const unsigned = {
    version: 2, locktime: 0,
    inputs: [{ txid: '11'.repeat(32), vout: 0, scriptSig: new Uint8Array(0), sequence: 0xffffffff, witness: [] }],
    outputs: [
      { value: 500n, script: opret },
      { value: 90000n, script: Bytes.hexToBytes(spk) },
    ],
  };
  const txBytes = Tx.serializeTx(unsigned, false);
  const bytes = buildPsbtV0({
    txBytes,
    inputs: [[witnessUtxo(100000n, spk)]],
    outputs: [[], []],
  });
  const a = Analysis.analyze(Psbt.buildModel(Psbt.parsePsbt(bytes), 'psbt', 'mainnet'));
  ok('opreturn burn warn', a.checks.some(c => /burns/.test(c.title)));
}

// Raw tx missing amounts → warn (not danger)
{
  const { txBytes } = readExampleTx();
  const raw = Tx.parseTx(txBytes, { segments: [] });
  raw.segments = []; raw.warnings = [];
  const a = Analysis.analyze(Psbt.buildModel(raw, 'rawtx', 'mainnet'));
  ok('raw missing amounts warn', a.checks.some(c => c.level === 'warn' && /amounts unknown/.test(c.title)));
}

exit();
