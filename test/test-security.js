// Security regression tests. These must FAIL against unfixed main behavior and PASS after hardening.
'use strict';
const {
  loadModules, makeAssert, buildPsbtV0, witnessUtxo, bip32Deriv, sighashType, partialSig, kv,
} = require('./helpers');
loadModules();
const { Bytes, Tx, Psbt, Analysis, Script, UI } = globalThis;
const { eq, ok, exit } = makeAssert();

const H = 0x80000000;
const fpWallet = 'deadbeef';
const fpOther = 'cafebabe';
const pub = (n) => '02' + n.toString(16).padStart(2, '0').repeat(32);
const spk = '0014' + 'ab'.repeat(20);

function buildModel({ valueIn = 100000n, valueOut = 99000n, pathIn, pathOut, fpIn = fpWallet, fpOut = fpWallet, sighash, sigHex, outSpk }) {
  const outScript = outSpk || Bytes.hexToBytes(spk);
  const unsigned = {
    version: 2, locktime: 0,
    inputs: [{ txid: '11'.repeat(32), vout: 0, scriptSig: new Uint8Array(0), sequence: 0xfffffffd, witness: [] }],
    outputs: [{ value: valueOut, script: outScript }],
  };
  const txBytes = Tx.serializeTx(unsigned, false);
  const inEntries = [witnessUtxo(valueIn, spk)];
  if (pathIn) inEntries.push(bip32Deriv(6, pub(1), fpIn, pathIn));
  if (sighash !== undefined) inEntries.push(sighashType(sighash));
  if (sigHex) inEntries.push(partialSig(pub(1), sigHex));
  const outEntries = [];
  if (pathOut) outEntries.push(bip32Deriv(2, pub(2), fpOut, pathOut));
  const bytes = buildPsbtV0({ txBytes, inputs: [inEntries], outputs: [outEntries] });
  const model = Psbt.buildModel(Psbt.parsePsbt(bytes), 'psbt', 'mainnet');
  return { model, analysis: Analysis.analyze(model) };
}

// ---------------------------------------------------------------------------
// M2: fingerprint-only "change" must not get ok status / isChange=true
// ---------------------------------------------------------------------------
{
  // Attacker forges payment output bip32Derivation with the victim's fingerprint
  // but an unrelated path that does not share the account prefix.
  const { model, analysis } = buildModel({
    pathIn: [H + 84, H, H, 0, 0],          // m/84'/0'/0'/0/0
    pathOut: [H + 999, H + 1, H + 2, 0, 0], // unrelated purpose/coin/account
    fpOut: fpWallet,
  });
  eq('forge: isChange false', model.outputs[0].isChange, false);
  ok('forge: no ok change check', !analysis.checks.some(c => c.level === 'ok' && /change output/.test(c.title)));
  ok('forge: warn about fingerprint-only', analysis.checks.some(c =>
    (c.level === 'warn' || c.level === 'danger') && /fingerprint/i.test(c.title + c.detail)));
}

// Legitimate change (same account prefix, change chain) still identified
{
  const { model, analysis } = buildModel({
    pathIn: [H + 84, H, H, 0, 5],
    pathOut: [H + 84, H, H, 1, 0],
  });
  eq('legit change isChange', model.outputs[0].isChange, true);
  ok('legit change ok check', analysis.checks.some(c => c.level === 'ok' && /change output/.test(c.title)));
}

// ---------------------------------------------------------------------------
// M3: junk DER-shaped partial sig must not look cryptographically signed
// ---------------------------------------------------------------------------
{
  // Minimal bytes that pass the loose isDERSig shape check: 0x30, len, padding
  const junk = '30' + '25' + '00'.repeat(0x25) + '01'; // SEQUENCE + sighash ALL — not a real ECDSA sig
  const { model, analysis } = buildModel({
    pathIn: [H + 84, H, H, 0, 0],
    pathOut: [H + 84, H, H, 1, 0],
    sigHex: junk,
  });
  ok('junk: signatures marked verified===false', model.inputs[0].signatures.length > 0 &&
    model.inputs[0].signatures.every(s => s.verified === false));
  ok('junk: model flags unverified signatures', model.signaturesVerified === false);
  ok('junk: not treated as verified-signed for broadcast', (() => {
    const st = analysis.checks.find(c => /Signing status/.test(c.title));
    if (!st) return false;
    const text = st.title + ' ' + st.detail;
    return /unverified|not (cryptographically )?verified|structural/i.test(text);
  })());
  ok('junk: explicit unverified warning', analysis.checks.some(c =>
    /unverified|not cryptographically verified|structural only/i.test(c.title + ' ' + c.detail)));
}

// ---------------------------------------------------------------------------
// M4: ECDSA sighash type 0 is not SIGHASH_DEFAULT
// ---------------------------------------------------------------------------
{
  const { analysis } = buildModel({
    pathIn: [H + 84, H, H, 0, 0],
    sighash: 0, // declared PSBT_IN_SIGHASH_TYPE = 0 on a P2WPKH (ECDSA) input
  });
  ok('ecdsa0: warned', analysis.checks.some(c =>
    (c.level === 'warn' || c.level === 'danger') && /sighash/i.test(c.title) && (/type 0|0x0\b|DEFAULT|non-standard|invalid/i.test(c.title + c.detail))));
  ok('ecdsa0: not silently accepted as DEFAULT', !analysis.checks.every(c => {
    // Should not leave sighash 0 unmentioned for ECDSA
    return true;
  }) || analysis.checks.some(c => /sighash/i.test(c.title) && c.level !== 'ok'));
}

// Taproot / schnorr DEFAULT (0) remains acceptable — use fixture
{
  const fx = require('./fixtures.json');
  const m = Psbt.buildModel(Psbt.parsePsbt(Bytes.base64ToBytes(fx.taproot_signed)), 'psbt', 'mainnet');
  const a = Analysis.analyze(m);
  eq('tr sighash default still 0', m.inputs[0].rawSignatures[0].sighash, 0);
  ok('tr DEFAULT not flagged as ECDSA-0 danger', !a.checks.some(c =>
    c.level === 'danger' && /sighash/i.test(c.title) && /ECDSA|type 0/i.test(c.title + c.detail)));
}

// ---------------------------------------------------------------------------
// Embed CSS must hide #utxo-panel (defense for Dustpan iframe / offline srcdoc)
// ---------------------------------------------------------------------------
{
  const fs = require('fs');
  const path = require('path');
  const css = fs.readFileSync(path.join(__dirname, '../css/style.css'), 'utf8');
  ok('embed css hides utxo-panel', /body\.embed\s+#utxo-panel\s*\{[^}]*display\s*:\s*none/i.test(css.replace(/\s+/g, ' ')));
}

// ---------------------------------------------------------------------------
// postMessage load handler must ignore non-parent senders (static source check
// + behavioral coverage in e2e/security.spec.js)
// ---------------------------------------------------------------------------
{
  const fs = require('fs');
  const path = require('path');
  const app = fs.readFileSync(path.join(__dirname, '../js/app.js'), 'utf8');
  ok('app listens for psbt-decoder:load', /psbt-decoder:load/.test(app));
  ok('app checks e.source === window.parent', /e\.source\s*===\s*window\.parent|source\s*!==\s*window\.parent/.test(app));
}

exit();
