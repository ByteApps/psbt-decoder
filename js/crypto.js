// Pure-JS SHA-256 and RIPEMD-160 (synchronous, Uint8Array in / Uint8Array out).
// No dependencies so the app works from file:// with no build step.
(function (root) {
  'use strict';

  const K256 = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ];

  const rotr = (x, n) => (x >>> n) | (x << (32 - n));
  const rotl = (x, n) => (x << n) | (x >>> (32 - n));

  function sha256(data) {
    const len = data.length;
    const padded = new Uint8Array(Math.ceil((len + 9) / 64) * 64);
    padded.set(data);
    padded[len] = 0x80;
    const dv = new DataView(padded.buffer);
    const bitLen = len * 8;
    dv.setUint32(padded.length - 8, Math.floor(bitLen / 0x100000000));
    dv.setUint32(padded.length - 4, bitLen >>> 0);

    const H = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    const W = new Uint32Array(64);
    for (let i = 0; i < padded.length; i += 64) {
      for (let t = 0; t < 16; t++) W[t] = dv.getUint32(i + t * 4);
      for (let t = 16; t < 64; t++) {
        const s0 = rotr(W[t - 15], 7) ^ rotr(W[t - 15], 18) ^ (W[t - 15] >>> 3);
        const s1 = rotr(W[t - 2], 17) ^ rotr(W[t - 2], 19) ^ (W[t - 2] >>> 10);
        W[t] = (W[t - 16] + s0 + W[t - 7] + s1) >>> 0;
      }
      let [a, b, c, d, e, f, g, h] = H;
      for (let t = 0; t < 64; t++) {
        const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const ch = (e & f) ^ (~e & g);
        const t1 = (h + S1 + ch + K256[t] + W[t]) >>> 0;
        const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
      H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
    }
    const out = new Uint8Array(32);
    const ov = new DataView(out.buffer);
    for (let i = 0; i < 8; i++) ov.setUint32(i * 4, H[i]);
    return out;
  }

  // RIPEMD-160
  const R1 = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13];
  const R2 = [5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11];
  const S1 = [11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6];
  const S2 = [8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11];
  const KL = [0x00000000, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e];
  const KR = [0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0x00000000];

  function f160(j, x, y, z) {
    if (j < 16) return x ^ y ^ z;
    if (j < 32) return (x & y) | (~x & z);
    if (j < 48) return (x | ~y) ^ z;
    if (j < 64) return (x & z) | (y & ~z);
    return x ^ (y | ~z);
  }

  function ripemd160(data) {
    const len = data.length;
    const padded = new Uint8Array(Math.ceil((len + 9) / 64) * 64);
    padded.set(data);
    padded[len] = 0x80;
    const dv = new DataView(padded.buffer);
    const bitLen = len * 8;
    dv.setUint32(padded.length - 8, bitLen >>> 0, true);
    dv.setUint32(padded.length - 4, Math.floor(bitLen / 0x100000000), true);

    let h0 = 0x67452301, h1 = 0xefcdab89, h2 = 0x98badcfe, h3 = 0x10325476, h4 = 0xc3d2e1f0;
    const X = new Uint32Array(16);
    for (let i = 0; i < padded.length; i += 64) {
      for (let t = 0; t < 16; t++) X[t] = dv.getUint32(i + t * 4, true);
      let al = h0, bl = h1, cl = h2, dl = h3, el = h4;
      let ar = h0, br = h1, cr = h2, dr = h3, er = h4;
      for (let j = 0; j < 80; j++) {
        let T = (rotl((al + f160(j, bl, cl, dl) + X[R1[j]] + KL[j >> 4]) >>> 0, S1[j]) + el) >>> 0;
        al = el; el = dl; dl = rotl(cl, 10) >>> 0; cl = bl; bl = T;
        T = (rotl((ar + f160(79 - j, br, cr, dr) + X[R2[j]] + KR[j >> 4]) >>> 0, S2[j]) + er) >>> 0;
        ar = er; er = dr; dr = rotl(cr, 10) >>> 0; cr = br; br = T;
      }
      const T = (h1 + cl + dr) >>> 0;
      h1 = (h2 + dl + er) >>> 0;
      h2 = (h3 + el + ar) >>> 0;
      h3 = (h4 + al + br) >>> 0;
      h4 = (h0 + bl + cr) >>> 0;
      h0 = T;
    }
    const out = new Uint8Array(20);
    const ov = new DataView(out.buffer);
    [h0, h1, h2, h3, h4].forEach((h, i) => ov.setUint32(i * 4, h, true));
    return out;
  }

  const hash256 = (d) => sha256(sha256(d));
  const hash160 = (d) => ripemd160(sha256(d));

  // Tagged hash (BIP340) - used for taproot tweaks / TapLeaf display
  function taggedHash(tag, data) {
    const t = sha256(new TextEncoder().encode(tag));
    const buf = new Uint8Array(64 + data.length);
    buf.set(t, 0); buf.set(t, 32); buf.set(data, 64);
    return sha256(buf);
  }

  // ---- secp256k1 verification (ECDSA + BIP340 Schnorr). Verify-only, no signing. ----
  const FE = (1n << 256n) - (1n << 32n) - 977n;
  const NN = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
  const GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798n;
  const GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8n;

  function mod(a, m) { const r = a % m; return r >= 0n ? r : r + m; }
  function modPow(b, e, m) {
    let r = 1n;
    b = mod(b, m);
    while (e > 0n) {
      if (e & 1n) r = mod(r * b, m);
      b = mod(b * b, m);
      e >>= 1n;
    }
    return r;
  }
  function modInv(a, m) {
    a = mod(a, m);
    if (a === 0n) return null;
    return modPow(a, m - 2n, m);
  }
  function bytesToBig(b) {
    let n = 0n;
    for (let i = 0; i < b.length; i++) n = (n << 8n) | BigInt(b[i]);
    return n;
  }
  function concatBytes(a, b) {
    const out = new Uint8Array(a.length + b.length);
    out.set(a, 0); out.set(b, a.length);
    return out;
  }
  function jacFromAffine(x, y) { return { x, y, z: 1n }; }
  const INF = { x: 0n, y: 1n, z: 0n };
  function isInf(p) { return p.z === 0n; }
  function jacDouble(p) {
    if (isInf(p) || p.y === 0n) return INF;
    const A = mod(p.x * p.x, FE);
    const B = mod(p.y * p.y, FE);
    const C = mod(B * B, FE);
    const D = mod(2n * (mod((p.x + B) * (p.x + B), FE) - A - C), FE);
    const E = mod(3n * A, FE);
    const F = mod(E * E, FE);
    const X = mod(F - 2n * D, FE);
    const Y = mod(E * (D - X) - 8n * C, FE);
    const Z = mod(2n * p.y * p.z, FE);
    return { x: X, y: Y, z: Z };
  }
  function jacAdd(p, q) {
    if (isInf(p)) return q;
    if (isInf(q)) return p;
    const Z1Z1 = mod(p.z * p.z, FE);
    const Z2Z2 = mod(q.z * q.z, FE);
    const U1 = mod(p.x * Z2Z2, FE);
    const U2 = mod(q.x * Z1Z1, FE);
    const S1 = mod(p.y * q.z * Z2Z2, FE);
    const S2 = mod(q.y * p.z * Z1Z1, FE);
    if (U1 === U2) {
      if (S1 !== S2) return INF;
      return jacDouble(p);
    }
    const H = mod(U2 - U1, FE);
    const I = mod((2n * H) * (2n * H), FE);
    const J = mod(H * I, FE);
    const r = mod(2n * (S2 - S1), FE);
    const V = mod(U1 * I, FE);
    const X = mod(r * r - J - 2n * V, FE);
    const Y = mod(r * (V - X) - 2n * S1 * J, FE);
    const Z = mod(((p.z + q.z) * (p.z + q.z) - Z1Z1 - Z2Z2) * H, FE);
    return { x: X, y: Y, z: Z };
  }
  function jacMul(p, k) {
    let r = INF;
    let a = p;
    let n = k;
    while (n > 0n) {
      if (n & 1n) r = jacAdd(r, a);
      a = jacDouble(a);
      n >>= 1n;
    }
    return r;
  }
  function toAffine(p) {
    if (isInf(p)) return null;
    const zinv = modInv(p.z, FE);
    const z2 = mod(zinv * zinv, FE);
    const z3 = mod(z2 * zinv, FE);
    return { x: mod(p.x * z2, FE), y: mod(p.y * z3, FE) };
  }
  function onCurve(x, y) {
    if (x >= FE || y >= FE) return false;
    return mod(y * y - x * x * x - 7n, FE) === 0n;
  }
  function liftXEven(x) {
    if (x >= FE) return null;
    const y2 = mod(x * x * x + 7n, FE);
    let y = modPow(y2, (FE + 1n) / 4n, FE);
    if (mod(y * y, FE) !== y2) return null;
    if (y & 1n) y = FE - y;
    return { x, y };
  }
  function parsePubkey(bytes) {
    if (!bytes) return null;
    if (bytes.length === 33 && (bytes[0] === 2 || bytes[0] === 3)) {
      const x = bytesToBig(bytes.subarray(1));
      if (x >= FE) return null;
      const y2 = mod(x * x * x + 7n, FE);
      let y = modPow(y2, (FE + 1n) / 4n, FE);
      if (mod(y * y, FE) !== y2) return null;
      const odd = (y & 1n) === 1n;
      if (odd !== (bytes[0] === 3)) y = FE - y;
      return { x, y };
    }
    if (bytes.length === 65 && bytes[0] === 4) {
      const x = bytesToBig(bytes.subarray(1, 33));
      const y = bytesToBig(bytes.subarray(33));
      if (!onCurve(x, y)) return null;
      return { x, y };
    }
    return null;
  }
  function parseDerSig(sig) {
    if (!sig || sig.length < 8 || sig[0] !== 0x30) return null;
    if (sig[1] !== sig.length - 2) return null;
    let i = 2;
    if (sig[i++] !== 0x02) return null;
    const rlen = sig[i++];
    if (!rlen || i + rlen > sig.length) return null;
    if (sig[i] & 0x80) return null;
    if (rlen > 1 && sig[i] === 0 && (sig[i + 1] & 0x80) === 0) return null;
    const r = bytesToBig(sig.subarray(i, i + rlen)); i += rlen;
    if (i >= sig.length || sig[i++] !== 0x02) return null;
    if (i >= sig.length) return null;
    const slen = sig[i++];
    if (!slen || i + slen !== sig.length) return null;
    if (sig[i] & 0x80) return null;
    if (slen > 1 && sig[i] === 0 && (sig[i + 1] & 0x80) === 0) return null;
    const s = bytesToBig(sig.subarray(i, i + slen));
    if (r <= 0n || r >= NN || s <= 0n || s >= NN) return null;
    return { r, s };
  }

  /** ECDSA verify. msg32 is 32 bytes; derSig is the DER blob without the sighash byte. */
  function ecdsaVerify(msg32, derSig, pubkeyBytes) {
    if (!msg32 || msg32.length !== 32) return false;
    const Q = parsePubkey(pubkeyBytes);
    const rs = parseDerSig(derSig);
    if (!Q || !rs) return false;
    const z = bytesToBig(msg32);
    const w = modInv(rs.s, NN);
    if (w === null) return false;
    const u1 = mod(z * w, NN);
    const u2 = mod(rs.r * w, NN);
    const G = jacFromAffine(GX, GY);
    const R = jacAdd(jacMul(G, u1), jacMul(jacFromAffine(Q.x, Q.y), u2));
    const A = toAffine(R);
    if (!A) return false;
    return mod(A.x, NN) === rs.r;
  }

  /** BIP340 Schnorr verify. sig is 64 bytes; xonly is 32 bytes. msg is typically 32 bytes. */
  function schnorrVerify(msg, sig, xonly) {
    if (!sig || sig.length < 64 || !xonly || xonly.length !== 32 || !msg) return false;
    const Ppt = liftXEven(bytesToBig(xonly));
    if (!Ppt) return false;
    const r = bytesToBig(sig.subarray(0, 32));
    const s = bytesToBig(sig.subarray(32, 64));
    if (r >= FE || s >= NN) return false;
    const eHash = taggedHash('BIP0340/challenge', concatBytes(concatBytes(sig.subarray(0, 32), xonly), msg));
    const e = mod(bytesToBig(eHash), NN);
    const G = jacFromAffine(GX, GY);
    const R = jacAdd(jacMul(G, s), jacMul(jacFromAffine(Ppt.x, Ppt.y), mod(-e, NN)));
    const A = toAffine(R);
    if (!A) return false;
    if (A.y & 1n) return false;
    return A.x === r;
  }

  /** BIP341 TapTweak: x-only output key from internal key and optional merkle root. */
  function taprootOutputKey(internalXonly, merkleRoot) {
    const internal = internalXonly && internalXonly.length === 32 ? internalXonly : null;
    if (!internal) return null;
    const Ppt = liftXEven(bytesToBig(internal));
    if (!Ppt) return null;
    const rootBytes = merkleRoot && merkleRoot.length ? merkleRoot : new Uint8Array(0);
    const t = bytesToBig(taggedHash('TapTweak', concatBytes(internal, rootBytes)));
    if (t >= NN) return null;
    const Q = jacAdd(jacFromAffine(Ppt.x, Ppt.y), jacMul(jacFromAffine(GX, GY), t));
    const A = toAffine(Q);
    if (!A) return null;
    const out = new Uint8Array(32);
    let n = A.x;
    for (let i = 31; i >= 0; i--) { out[i] = Number(n & 0xffn); n >>= 8n; }
    return out;
  }

  root.Crypto = { sha256, ripemd160, hash256, hash160, taggedHash, ecdsaVerify, schnorrVerify, taprootOutputKey };
})(typeof window !== 'undefined' ? window : globalThis);
