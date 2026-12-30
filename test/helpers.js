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

/**
 * Throwaway test signer (affine BigInt secp256k1, deterministic nonces). Test keys only: it is not
 * constant-time. Independent of js/crypto.js apart from hashing.
 */
const P = 2n ** 256n - 2n ** 32n - 977n;
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const G = [0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n, 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n];
const modp = (a, m) => ((a % m) + m) % m;
function inv(a, m) {
  let [r0, r1, s0, s1] = [m, modp(a, m), 0n, 1n];
  while (r1) { const q = r0 / r1; [r0, r1, s0, s1] = [r1, r0 - q * r1, s1, s0 - q * s1]; }
  return modp(s0, m);
}
function add(a, b) {
  if (!a) return b;
  if (!b) return a;
  if (a[0] === b[0] && a[1] !== b[1]) return null;
  const l = a[0] === b[0] ? 3n * a[0] * a[0] * inv(2n * a[1], P) : (b[1] - a[1]) * inv(b[0] - a[0], P);
  const x = modp(l * l - a[0] - b[0], P);
  return [x, modp(l * (a[0] - x) - a[1], P)];
}
function mul(k) { let r = null; for (let a = G; k; k >>= 1n, a = add(a, a)) if (k & 1n) r = add(r, a); return r; }
const hex32 = (n) => n.toString(16).padStart(64, '0');
const hashInt = (...hexes) => { const { Bytes, Crypto } = globalThis; return modp(BigInt('0x' + Bytes.bytesToHex(Crypto.sha256(Bytes.hexToBytes(hexes.join(''))))), N); };
function testPubkey(d) { const q = mul(d); return (q[1] & 1n ? '03' : '02') + hex32(q[0]); }

/** DER signature + sighash byte (low-S). Returns hex. */
function signEcdsa(msg, d, sighash = 1) {
  const m = globalThis.Bytes.bytesToHex(msg);
  const k = hashInt(hex32(d), m);
  const r = modp(mul(k)[0], N);
  let s = modp(inv(k, N) * (BigInt('0x' + m) + r * d), N);
  if (s > N / 2n) s = N - s;
  const int = (n) => { let h = n.toString(16); if (h.length % 2) h = '0' + h; if (parseInt(h.slice(0, 2), 16) & 0x80) h = '00' + h; return '02' + (h.length / 2).toString(16).padStart(2, '0') + h; };
  const body = int(r) + int(s);
  return '30' + (body.length / 2).toString(16).padStart(2, '0') + body + sighash.toString(16).padStart(2, '0');
}

/** 64-byte BIP340 signature by d for the x-only key of d*G. Returns hex. */
function signSchnorr(msg, d) {
  const { Bytes, Crypto } = globalThis;
  const q = mul(d);
  if (q[1] & 1n) d = N - d;
  const m = Bytes.bytesToHex(msg);
  let k = hashInt(hex32(d), m, '01');
  const R = mul(k);
  if (R[1] & 1n) k = N - k;
  const e = BigInt('0x' + Bytes.bytesToHex(Crypto.taggedHash('BIP0340/challenge', Bytes.hexToBytes(hex32(R[0]) + hex32(q[0]) + m))));
  return hex32(R[0]) + hex32(modp(k + e * d, N));
}

module.exports = {
  testPubkey, signEcdsa, signSchnorr,
  ROOT, loadModules, makeAssert, kv, buildPsbtV0, u32le, u64le,
  witnessUtxo, bip32Deriv, partialSig, sighashType, readExampleTx, mockEl,
};
