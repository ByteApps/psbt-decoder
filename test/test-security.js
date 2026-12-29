// Security regression tests for review follow-up. Fail on current PR behavior where noted.
'use strict';
const fs = require('fs');
const path = require('path');
const {
  loadModules, makeAssert, buildPsbtV0, witnessUtxo, bip32Deriv, sighashType, partialSig,
} = require('./helpers');
loadModules();
const { Bytes, Tx, Psbt, Analysis, Crypto } = globalThis;
const { eq, ok, exit } = makeAssert();

const H = 0x80000000;
const fpWallet = 'deadbeef';

function hash160hex(pubkeyHex) {
  return Bytes.bytesToHex(Crypto.hash160(Bytes.hexToBytes(pubkeyHex)));
}

// Compressed pubkeys (33 bytes). Addresses derived below.
const PK_IN = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'; // G
const PK_CHANGE = '02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5'; // 2G
const PK_PAY = '02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9';

function p2wpkh(pk) { return '0014' + hash160hex(pk); }

function buildModel({ valueIn = 100000n, valueOut = 99000n, pathIn, pathOut, fpIn = fpWallet, fpOut = fpWallet, sighash, sigHex, outPk = PK_PAY, inPk = PK_IN, changePk }) {
  const inSpk = p2wpkh(inPk);
  const outSpk = Bytes.hexToBytes(p2wpkh(outPk));
  const unsigned = {
    version: 2, locktime: 0,
    inputs: [{ txid: '11'.repeat(32), vout: 0, scriptSig: new Uint8Array(0), sequence: 0xfffffffd, witness: [] }],
    outputs: [{ value: valueOut, script: outSpk }],
  };
  const txBytes = Tx.serializeTx(unsigned, false);
  const inEntries = [witnessUtxo(valueIn, inSpk)];
  if (pathIn) inEntries.push(bip32Deriv(6, inPk, fpIn, pathIn));
  if (sighash !== undefined) inEntries.push(sighashType(sighash));
  if (sigHex) inEntries.push(partialSig(inPk, sigHex));
  const outEntries = [];
  if (pathOut) outEntries.push(bip32Deriv(2, changePk || outPk, fpOut, pathOut));
  const bytes = buildPsbtV0({ txBytes, inputs: [inEntries], outputs: [outEntries] });
  const model = Psbt.buildModel(Psbt.parsePsbt(bytes), 'psbt', 'mainnet');
  return { model, analysis: Analysis.analyze(model) };
}

// --- Change: ownership cannot be proven; never an ok assurance ---
{
  const { model, analysis } = buildModel({
    pathIn: [H + 84, H, H, 0, 0],
    pathOut: [H + 999, H + 1, H + 2, 0, 0],
    fpOut: fpWallet,
    changePk: PK_PAY, // payment key matches the output script
  });
  ok('forge path: no ok change check', !analysis.checks.some(c => c.level === 'ok' && /change/i.test(c.title)));
}

{
  // Attacker copies fingerprint AND a common account prefix, pubkey matches their payment script.
  const { analysis } = buildModel({
    pathIn: [H + 84, H, H, 0, 0],
    pathOut: [H + 84, H, H, 1, 0],
    fpOut: fpWallet,
    changePk: PK_PAY,
  });
  ok('copied prefix: no ok change assurance', !analysis.checks.some(c => c.level === 'ok' && /change/i.test(c.title)));
  ok('copied prefix: claim is unverified', analysis.checks.some(c =>
    /unverified|claim|cannot be proven|not proven/i.test(c.title + ' ' + c.detail)));
}

{
  // Derivation pubkey that does not hash to the locking script is not change.
  const { model, analysis } = buildModel({
    pathIn: [H + 84, H, H, 0, 0],
    pathOut: [H + 84, H, H, 1, 0],
    changePk: PK_CHANGE,
    outPk: PK_PAY, // output pays PK_PAY, derivation claims PK_CHANGE
  });
  eq('mismatched pubkey is not change', model.outputs[0].isChange, false);
  ok('mismatched pubkey warned', analysis.checks.some(c =>
    (c.level === 'warn' || c.level === 'danger') && /public key|locking script|does not match/i.test(c.title + c.detail)));
}

{
  // Consistent claim: pubkey matches output, fingerprint matches an input. Still not ok.
  const { model, analysis } = buildModel({
    pathIn: [H + 84, H, H, 0, 5],
    pathOut: [H + 84, H, H, 1, 0],
    changePk: PK_CHANGE,
    outPk: PK_CHANGE,
  });
  eq('consistent claim isChange', model.outputs[0].isChange, true);
  ok('consistent claim not ok-level', !analysis.checks.some(c => c.level === 'ok' && /change/i.test(c.title)));
  ok('consistent claim described as unverified', analysis.checks.some(c =>
    /claim/i.test(c.title + c.detail) && /unverified|not proven|cannot/i.test(c.title + c.detail)));
  ok('unsigned consistent claim can still be verdict ok if nothing else warns', analysis.verdict === 'ok' || analysis.verdict === 'caution');
}

// Fixture change output: key must be checked against the locking script once fixtures use compressed keys.
{
  const fx = require('./fixtures.json');
  const m = Psbt.buildModel(Psbt.parsePsbt(Bytes.base64ToBytes(fx.p2wpkh_unsigned)), 'psbt', 'mainnet');
  const a = Analysis.analyze(m);
  ok('fixture change not ok assurance', !a.checks.some(c => c.level === 'ok' && /change output/.test(c.title)));
}

// --- Signatures: real verification when data is present ---
{
  ok('ecdsaVerify exists', typeof Crypto.ecdsaVerify === 'function');
  ok('schnorrVerify exists', typeof Crypto.schnorrVerify === 'function');
}

{
  const fx = require('./fixtures.json');
  const m = Psbt.buildModel(Psbt.parsePsbt(Bytes.base64ToBytes(fx.p2wpkh_signed)), 'psbt', 'mainnet');
  const a = Analysis.analyze(m);
  ok('signed fixture sig verified', m.inputs[0].signatures.length > 0 && m.inputs[0].signatures.every(s => s.verified === true));
  ok('signed fixture no blanket unverified warn', !a.checks.some(c => c.level === 'warn' && /structural only|not cryptographically verified/i.test(c.title)));
  ok('signed fixture status signed', m.status === 'signed');
}

{
  const junk = '30' + '25' + '00'.repeat(0x25) + '01';
  const { model, analysis } = buildModel({
    pathIn: [H + 84, H, H, 0, 0],
    changePk: PK_CHANGE,
    pathOut: [H + 84, H, H, 1, 0],
    sigHex: junk,
  });
  ok('junk sig not verified', model.inputs[0].signatures.every(s => s.verified === false));
  ok('junk sig flagged danger', analysis.checks.some(c => c.level === 'danger' && /signature/i.test(c.title + c.detail)));
  ok('junk input not cleanly signed', model.inputs[0].status !== 'signed' && model.status !== 'signed');
}

{
  const fx = require('./fixtures.json');
  const m = Psbt.buildModel(Psbt.parsePsbt(Bytes.base64ToBytes(fx.taproot_signed)), 'psbt', 'mainnet');
  ok('taproot fixture schnorr verified', (m.inputs[0].rawSignatures.length ? m.inputs[0].rawSignatures : m.inputs[0].signatures).every(s => s.verified === true));
}

// Normal signed tx must not become caution solely because signatures exist
{
  const fx = require('./fixtures.json');
  const m = Psbt.buildModel(Psbt.parsePsbt(Bytes.base64ToBytes(fx.p2wpkh_signed)), 'psbt', 'mainnet');
  const a = Analysis.analyze(m);
  ok('signed fixture caution only from broadcast status if at all', !a.checks.some(c =>
    c.level === 'warn' && /unverified|structural only/i.test(c.title)));
}

// --- ECDSA sighash 0 is danger; input does not look cleanly signed ---
{
  const { model, analysis } = buildModel({
    pathIn: [H + 84, H, H, 0, 0],
    sighash: 0,
  });
  ok('ecdsa0 danger', analysis.checks.some(c => c.level === 'danger' && /sighash/i.test(c.title) && /0|DEFAULT|ECDSA/i.test(c.title + c.detail)));
  eq('ecdsa0 verdict danger', analysis.verdict, 'danger');
}

{
  const junkAll0 = '30' + '25' + '11'.repeat(0x25) + '00'; // shape-ish, sighash byte 0
  const { model } = buildModel({
    pathIn: [H + 84, H, H, 0, 0],
    sigHex: junkAll0,
    changePk: PK_CHANGE,
    pathOut: [H + 84, H, H, 1, 0],
  });
  ok('ecdsa0 sig input not cleanly signed', model.inputs[0].status !== 'signed');
}

// Taproot DEFAULT remains acceptable
{
  const fx = require('./fixtures.json');
  const m = Psbt.buildModel(Psbt.parsePsbt(Bytes.base64ToBytes(fx.taproot_signed)), 'psbt', 'mainnet');
  const a = Analysis.analyze(m);
  ok('tr DEFAULT not ECDSA-0 danger', !a.checks.some(c =>
    c.level === 'danger' && /ECDSA/i.test(c.title + c.detail)));
}

// Embed CSS
{
  const css = fs.readFileSync(path.join(__dirname, '../css/style.css'), 'utf8');
  ok('embed css hides utxo-panel', /body\.embed\s+#utxo-panel/.test(css));
}

// postMessage load belongs to Dustpan, not this repo
{
  const app = fs.readFileSync(path.join(__dirname, '../js/app.js'), 'utf8');
  ok('app does not listen for psbt-decoder:load', !/psbt-decoder:load/.test(app));
}

// No decoder CSP that would break Dustpan srcdoc inlining / host framing
{
  const html = fs.readFileSync(path.join(__dirname, '../index.html'), 'utf8');
  ok('no meta CSP on decoder page', !/Content-Security-Policy/.test(html));
  ok('no frame-ancestors on decoder page', !/frame-ancestors/.test(html));
  ok('source link is ByteApps/psbt-decoder', /https:\/\/github\.com\/ByteApps\/psbt-decoder/.test(html));
  ok('no ObjSal source link', !/github\.com\/ObjSal\/psbt-decoder/.test(html));
}

exit();
