// Verification should stay responsive for Dustpan-sized sweeps (~200 / ~1000 inputs).
'use strict';
const { loadModules, makeAssert, buildPsbtV0, witnessUtxo, partialSig, u64le, kv } = require('./helpers');
loadModules();
const { Bytes, Tx, Psbt, Crypto } = globalThis;
const { ok, eq, exit } = makeAssert();

const fx = require('./fixtures.json');
const base = Psbt.parsePsbt(Bytes.base64ToBytes(fx.p2wpkh_signed));
const baseModel = Psbt.buildModel(base, 'psbt', 'mainnet');
const pk = baseModel.inputs[0].signatures[0].pubkey;
const sig = baseModel.inputs[0].signatures[0].sig;
const spk = Bytes.bytesToHex(baseModel.inputs[0].utxo.script);
const value = baseModel.inputs[0].value;
const outScript = baseModel.tx.outputs[0].script;

function buildMany(n) {
  const inputs = [];
  const psbtIns = [];
  for (let i = 0; i < n; i++) {
    const txid = Bytes.bytesToHex(Crypto.sha256(Bytes.hexToBytes(('00' + i.toString(16)).slice(-2).repeat(32)))).padEnd(64, '0').slice(0, 64);
    inputs.push({ txid, vout: 0, scriptSig: new Uint8Array(0), sequence: 0xfffffffd, witness: [] });
    // Same shape as the signed fixture: witness_utxo + partial sig (sig won't match these outpoints —
    // we time the verify path, which must still run BIP143 with cached prevout hashes).
    psbtIns.push([witnessUtxo(value, spk), partialSig(pk, sig)]);
  }
  const unsigned = {
    version: 2, locktime: 0,
    inputs,
    outputs: [{ value: 1000n, script: outScript }],
  };
  const txBytes = Tx.serializeTx(unsigned, false);
  return buildPsbtV0({ txBytes, inputs: psbtIns, outputs: [[]] });
}

function timeVerify(n) {
  const bytes = buildMany(n);
  const t0 = process.hrtime.bigint();
  const m = Psbt.buildModel(Psbt.parsePsbt(bytes), 'psbt', 'mainnet');
  const t1 = process.hrtime.bigint();
  const ms = Number(t1 - t0) / 1e6;
  return { ms, status: m.status, verified: m.signaturesVerified, n: m.inputs.length };
}

const r200 = timeVerify(200);
const r1000 = timeVerify(1000);
console.log('perf 200', r200);
console.log('perf 1000', r1000);

eq('200 inputs counted', r200.n, 200);
eq('1000 inputs counted', r1000.n, 1000);
// Generous ceilings for CI/shared VMs; with caching, 1000 inputs should stay well under this.
ok('200 inputs under 2s', r200.ms < 2000);
ok('1000 inputs under 8s', r1000.ms < 8000);
// Cache should make 1000 closer to ~5× 200 than ~25× (naive O(n²) would be much worse).
ok('1000 not quadratic blowup vs 200', r1000.ms < r200.ms * 20 + 500);

exit();
