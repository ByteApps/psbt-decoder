// Shared helpers for node unit tests. Loads the decoder modules onto globalThis.
'use strict';
const path = require('path');
const fs = require('fs');

const ROOT = path.join(__dirname, '..');
const JS = ['crypto', 'bytes', 'encoding', 'script', 'tx', 'psbt', 'analysis', 'ui'];

function loadModules(extra = []) {
  for (const f of [...JS, ...extra]) {
    require(path.join(ROOT, 'js', f + '.js'));
  }
  return globalThis;
}

function makeAssert() {
  let fails = 0;
  function eq(name, a, b) {
    if (a !== b) {
      fails++;
      console.log('FAIL', name, '\n got', a, '\n exp', b);
    } else console.log('ok  ', name);
  }
  function ok(name, cond) {
    if (!cond) {
      fails++;
      console.log('FAIL', name);
    } else console.log('ok  ', name);
  }
  function exit() {
    process.exit(fails ? 1 : 0);
  }
  return { eq, ok, fails: () => fails, exit };
}

/** Minimal PSBT builder for tests (BIP174 v0). */
function kv(type, key, value) {
  const { Bytes } = globalThis;
  const k = Bytes.concat(Uint8Array.of(type), key);
  return Bytes.concat(Bytes.varintBytes(k.length), k, Bytes.varintBytes(value.length), value);
}

function buildPsbtV0({ txBytes, inputs, outputs }) {
  const { Bytes, Psbt } = globalThis;
  const parts = [Uint8Array.from(Psbt.MAGIC), kv(0, new Uint8Array(0), txBytes), Uint8Array.of(0)];
  for (const inp of inputs) {
    for (const e of inp) parts.push(e);
    parts.push(Uint8Array.of(0));
  }
  for (const out of outputs) {
    for (const e of out) parts.push(e);
    parts.push(Uint8Array.of(0));
  }
  return Bytes.concat(...parts);
}

function u32le(n) {
  const { Bytes } = globalThis;
  return Bytes.u32le(n);
}
function u64le(n) {
  const { Bytes } = globalThis;
  return Bytes.u64le(n);
}

function witnessUtxo(value, spkHex) {
  const { Bytes } = globalThis;
  const spk = Bytes.hexToBytes(spkHex);
  return kv(1, new Uint8Array(0), Bytes.concat(u64le(value), Bytes.varintBytes(spk.length), spk));
}

function bip32Deriv(type, pubkeyHex, fingerprintHex, pathU32s) {
  const { Bytes } = globalThis;
  const pub = Bytes.hexToBytes(pubkeyHex);
  const fp = Bytes.hexToBytes(fingerprintHex);
  let deriv = fp;
  for (const p of pathU32s) deriv = Bytes.concat(deriv, u32le(p));
  return kv(type, pub, deriv);
}

function partialSig(pubkeyHex, sigHex) {
  const { Bytes } = globalThis;
  return kv(2, Bytes.hexToBytes(pubkeyHex), Bytes.hexToBytes(sigHex));
}

function sighashType(t) {
  return kv(3, new Uint8Array(0), u32le(t));
}

function readExampleTx() {
  const { Bytes, Tx } = globalThis;
  const hex = fs.readFileSync(path.join(__dirname, 'example1.hex'), 'utf8').trim();
  const txBytes = Bytes.hexToBytes(hex);
  return { txBytes, tx: Tx.parseTx(txBytes) };
}

/** Tiny mock element for UI renderers (innerHTML / textContent / style / querySelector). */
function mockEl() {
  const children = [];
  const el = {
    innerHTML: '',
    textContent: '',
    style: { display: '' },
    classList: {
      _s: new Set(),
      add(c) { this._s.add(c); },
      remove(c) { this._s.delete(c); },
      toggle(c, force) {
        if (force === undefined) {
          if (this._s.has(c)) this._s.delete(c); else this._s.add(c);
        } else if (force) this._s.add(c); else this._s.delete(c);
      },
      contains(c) { return this._s.has(c); },
    },
    querySelector(sel) {
      if (sel === 'h2') {
        const h2 = mockEl();
        h2.textContent = '';
        children.push(h2);
        return h2;
      }
      return null;
    },
    querySelectorAll() { return []; },
  };
  return el;
}

module.exports = {
  ROOT, loadModules, makeAssert, kv, buildPsbtV0, u32le, u64le,
  witnessUtxo, bip32Deriv, partialSig, sighashType, readExampleTx, mockEl,
};
