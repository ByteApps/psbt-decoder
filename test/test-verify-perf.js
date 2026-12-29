// Sighash-cache regression: shared BIP143 fields compute once per verify pass.
// Exercises valid signatures (not failing ones). No wall-clock gates.
'use strict';
const { loadModules, makeAssert } = require('./helpers');
loadModules();
const { Bytes, Tx, Psbt, Crypto } = globalThis;
const { ok, eq, exit } = makeAssert();

const fx = require('./fixtures.json');

// --- Valid 8-input P2WPKH: every signature must verify, cache must hit ---
const multi = Psbt.buildModel(Psbt.parsePsbt(Bytes.base64ToBytes(fx.p2wpkh_multi8_signed)), 'psbt', 'mainnet');
eq('multi8 input count', multi.inputs.length, 8);
eq('multi8 signaturesVerified', multi.signaturesVerified, true);
ok('multi8 every input verified', multi.inputs.every(i => i.signaturesVerified === true));
ok('multi8 every sig verified', multi.inputs.every(i => i.signatures.every(s => s.verified === true)));

const st = multi.sighashCacheStats;
ok('multi8 exposes cache stats', !!st && !!st.bip143Prevouts);
eq('multi8 prevouts miss once', st.bip143Prevouts.miss, 1);
eq('multi8 prevouts hit 7×', st.bip143Prevouts.hit, 7);
eq('multi8 sequence miss once', st.bip143Sequence.miss, 1);
eq('multi8 sequence hit 7×', st.bip143Sequence.hit, 7);
eq('multi8 outputs miss once', st.bip143Outputs.miss, 1);
eq('multi8 outputs hit 7×', st.bip143Outputs.hit, 7);

// --- Direct BIP143 loop: 32 inputs → 1 miss + 31 hits (no ECDSA, stays quick) ---
const N = 32;
const inputs = [];
const prevouts = [];
const scriptCode = Tx.p2wpkhScriptCode(Bytes.hexToBytes('11'.repeat(20)));
for (let i = 0; i < N; i++) {
  const txid = Bytes.bytesToHex(Crypto.sha256(Bytes.hexToBytes(('00' + i.toString(16)).slice(-2).repeat(32)))).slice(0, 64);
  inputs.push({ txid, vout: 0, scriptSig: new Uint8Array(0), sequence: 0xfffffffd, witness: [] });
  prevouts.push({ value: 100000n, script: Bytes.concat(Uint8Array.of(0x00, 0x14), Bytes.hexToBytes('11'.repeat(20))) });
}
const tx = { version: 2, locktime: 0, inputs, outputs: [{ value: 1000n, script: Bytes.hexToBytes('0014' + '22'.repeat(20)) }] };
const cache = Tx.createSighashCache();
for (let i = 0; i < N; i++) {
  const h = Tx.sighashBip143(tx, i, scriptCode, 0x01, prevouts, cache);
  ok(`sighash ${i} produced`, !!h && h.length === 32);
}
eq('32-in prevouts miss once', cache.stats.bip143Prevouts.miss, 1);
eq('32-in prevouts hit 31×', cache.stats.bip143Prevouts.hit, 31);
eq('32-in sequence miss once', cache.stats.bip143Sequence.miss, 1);
eq('32-in sequence hit 31×', cache.stats.bip143Sequence.hit, 31);
eq('32-in outputs miss once', cache.stats.bip143Outputs.miss, 1);
eq('32-in outputs hit 31×', cache.stats.bip143Outputs.hit, 31);

// Without a cache, each call recomputes — prove by counting hash256 of the full prevouts blob.
let recomputes = 0;
const realHash256 = Crypto.hash256;
const prevoutsBlob = Bytes.concat(...tx.inputs.map(inp =>
  Bytes.concat(Bytes.reverse(Bytes.hexToBytes(inp.txid)), Bytes.u32le(inp.vout))
));
Crypto.hash256 = (b) => {
  if (b.length === prevoutsBlob.length && Bytes.bytesToHex(b) === Bytes.bytesToHex(prevoutsBlob)) recomputes++;
  return realHash256(b);
};
for (let i = 0; i < N; i++) Tx.sighashBip143(tx, i, scriptCode, 0x01, prevouts, null);
Crypto.hash256 = realHash256;
eq('uncached recomputes prevouts N times', recomputes, N);

exit();
