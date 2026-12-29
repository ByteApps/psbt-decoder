// Raw Bitcoin transaction parsing / serialization (legacy + SegWit).
(function (root) {
  'use strict';
  const { Crypto, Bytes } = root;
  const { Reader } = Bytes;

  /**
   * Parse a raw transaction. Records segments (annotated hex) into opts.segments if given.
   * @returns tx {version, inputs, outputs, locktime, hasWitness, size, weight, vsize, txid, wtxid, hex}
   */
  function parseTx(bytes, opts = {}) {
    const r = new Reader(bytes, 0, opts.segments || [], opts.base || 0);
    const tx = { inputs: [], outputs: [], hasWitness: false };
    tx.version = r.seg('Version', 'version', () => r.i32());

    // SegWit marker/flag detection
    let hasWitness = false;
    if (r.remaining >= 2 && bytes[r.pos] === 0x00 && bytes[r.pos + 1] === 0x01) {
      // Could be a legacy tx with 0 inputs (invalid anyway) — treat as segwit
      hasWitness = true;
      r.seg('SegWit marker', 'marker', () => r.u8());
      r.seg('SegWit flag', 'marker', () => r.u8());
    }
    const vin = r.seg('Input count', 'count', () => r.varint());
    if (vin > 100000) throw new Error('Unreasonable input count');
    for (let i = 0; i < vin; i++) {
      const inp = { index: i };
      inp.txid = r.seg(`Input #${i} prev txid`, 'in-txid', () => Bytes.bytesToHex(Bytes.reverse(r.bytes_(32))));
      inp.vout = r.seg(`Input #${i} prev vout`, 'in-vout', () => r.u32());
      const slen = r.seg(`Input #${i} scriptSig length`, 'len', () => r.varint());
      inp.scriptSig = r.seg(`Input #${i} scriptSig`, 'in-script', () => r.bytes_(slen));
      inp.sequence = r.seg(`Input #${i} sequence`, 'in-seq', () => r.u32());
      inp.witness = [];
      tx.inputs.push(inp);
    }
    const vout = r.seg('Output count', 'count', () => r.varint());
    if (vout > 100000) throw new Error('Unreasonable output count');
    for (let i = 0; i < vout; i++) {
      const out = { index: i };
      out.value = r.seg(`Output #${i} value`, 'out-value', () => r.u64());
      const slen = r.seg(`Output #${i} scriptPubKey length`, 'len', () => r.varint());
      out.script = r.seg(`Output #${i} scriptPubKey`, 'out-script', () => r.bytes_(slen));
      tx.outputs.push(out);
    }
    const witnessStart = r.pos;
    if (hasWitness) {
      for (let i = 0; i < vin; i++) {
        const n = r.seg(`Input #${i} witness item count`, 'count', () => r.varint());
        if (n > 10000) throw new Error('Unreasonable witness item count');
        for (let j = 0; j < n; j++) {
          const len = r.seg(`Input #${i} witness[${j}] length`, 'len', () => r.varint());
          tx.inputs[i].witness.push(r.seg(`Input #${i} witness[${j}]`, 'witness', () => r.bytes_(len)));
        }
      }
    }
    const witnessEnd = r.pos;
    tx.locktime = r.seg('Locktime', 'locktime', () => r.u32());
    if (!r.eof) throw new Error(`Trailing ${r.remaining} byte(s) after transaction`);

    tx.hasWitness = hasWitness;
    tx.bytes = bytes;
    tx.hex = Bytes.bytesToHex(bytes);
    tx.size = bytes.length;
    const stripped = serializeTx(tx, false);
    tx.strippedSize = stripped.length;
    tx.weight = hasWitness ? stripped.length * 3 + bytes.length : bytes.length * 4;
    tx.vsize = Math.ceil(tx.weight / 4);
    tx.txid = Bytes.bytesToHex(Bytes.reverse(Crypto.hash256(stripped)));
    tx.wtxid = hasWitness ? Bytes.bytesToHex(Bytes.reverse(Crypto.hash256(bytes))) : tx.txid;
    tx.witnessRange = hasWitness ? [witnessStart, witnessEnd] : null;
    return tx;
  }

  function serializeTx(tx, withWitness = true) {
    const parts = [];
    parts.push(Bytes.u32le(tx.version >>> 0));
    const useWitness = withWitness && tx.inputs.some(i => i.witness && i.witness.length);
    if (useWitness) parts.push(Uint8Array.of(0, 1));
    parts.push(Bytes.varintBytes(tx.inputs.length));
    for (const i of tx.inputs) {
      parts.push(Bytes.reverse(Bytes.hexToBytes(i.txid)));
      parts.push(Bytes.u32le(i.vout));
      parts.push(Bytes.varintBytes(i.scriptSig.length), i.scriptSig);
      parts.push(Bytes.u32le(i.sequence));
    }
    parts.push(Bytes.varintBytes(tx.outputs.length));
    for (const o of tx.outputs) {
      parts.push(Bytes.u64le(o.value));
      parts.push(Bytes.varintBytes(o.script.length), o.script);
    }
    if (useWitness) {
      for (const i of tx.inputs) {
        parts.push(Bytes.varintBytes(i.witness.length));
        for (const w of i.witness) parts.push(Bytes.varintBytes(w.length), w);
      }
    }
    parts.push(Bytes.u32le(tx.locktime));
    return Bytes.concat(...parts);
  }

  function parseWitnessStack(bytes) {
    const r = new Reader(bytes);
    const n = r.varint();
    const items = [];
    for (let i = 0; i < n; i++) items.push(r.varbytes());
    if (!r.eof) throw new Error('Trailing bytes in witness stack');
    return items;
  }

  function serOutpoint(inp) {
    return Bytes.concat(Bytes.reverse(Bytes.hexToBytes(inp.txid)), Bytes.u32le(inp.vout));
  }
  function serOutput(o) {
    return Bytes.concat(Bytes.u64le(o.value), Bytes.varintBytes(o.script.length), o.script);
  }
  function serScript(script) {
    return Bytes.concat(Bytes.varintBytes(script.length), script);
  }

  /**
   * Legacy (pre-segwit) signature hash.
   * scriptCode is the subscript being signed. Returns 32 bytes, or null if SINGLE is out of range.
   */
  function sighashLegacy(tx, nIn, scriptCode, hashType) {
    const base = hashType & 0x1f;
    const acp = hashType & 0x80;
    if (base === 3 && nIn >= tx.outputs.length) {
      const one = new Uint8Array(32); one[0] = 1; return one;
    }
    const inputs = [];
    const src = acp ? [tx.inputs[nIn]] : tx.inputs;
    for (let i = 0; i < src.length; i++) {
      const inp = src[i];
      const idx = acp ? nIn : i;
      let script = new Uint8Array(0);
      let sequence = inp.sequence;
      if (idx === nIn) script = scriptCode;
      else if (base === 2 || base === 3) sequence = 0;
      inputs.push({ txid: inp.txid, vout: inp.vout, scriptSig: script, sequence, witness: [] });
    }
    let outputs;
    if (base === 2) outputs = [];
    else if (base === 3) {
      outputs = tx.outputs.slice(0, nIn + 1).map((o, i) => i === nIn ? o : { value: 0xffffffffffffffffn, script: new Uint8Array(0) });
    } else outputs = tx.outputs;
    const copy = { version: tx.version, locktime: tx.locktime, inputs, outputs };
    const ser = serializeTx(copy, false);
    return Crypto.hash256(Bytes.concat(ser, Bytes.u32le(hashType >>> 0)));
  }

  /** Shared sighash precomputes for many-input PSBTs (Dustpan-sized sweeps). */
  function createSighashCache() {
    return {
      bip143Prevouts: null, bip143Sequence: null, bip143Outputs: null,
      tapPrevouts: null, tapAmounts: null, tapScripts: null, tapSequences: null, tapOutputs: null,
      stats: {
        bip143Prevouts: { hit: 0, miss: 0 }, bip143Sequence: { hit: 0, miss: 0 }, bip143Outputs: { hit: 0, miss: 0 },
        tapPrevouts: { hit: 0, miss: 0 }, tapAmounts: { hit: 0, miss: 0 }, tapScripts: { hit: 0, miss: 0 },
        tapSequences: { hit: 0, miss: 0 }, tapOutputs: { hit: 0, miss: 0 },
      },
    };
  }

  function cachedHash(cache, key, compute) {
    if (!cache) return compute();
    const st = cache.stats && cache.stats[key];
    if (cache[key]) {
      if (st) st.hit++;
      return cache[key];
    }
    const v = compute();
    cache[key] = v;
    if (st) st.miss++;
    return v;
  }

  /** BIP143 signature hash. prevouts[i] = {value, script}. scriptCode is the BIP143 scriptCode. */
  function sighashBip143(tx, nIn, scriptCode, hashType, prevouts, cache) {
    if (!prevouts || prevouts.length !== tx.inputs.length || prevouts.some(p => !p)) return null;
    const base = hashType & 0x1f;
    const acp = hashType & 0x80;
    let hashPrevouts = new Uint8Array(32);
    let hashSequence = new Uint8Array(32);
    let hashOutputs = new Uint8Array(32);
    if (!acp) {
      hashPrevouts = cachedHash(cache, 'bip143Prevouts', () => Crypto.hash256(Bytes.concat(...tx.inputs.map(serOutpoint))));
    }
    if (!acp && base !== 2 && base !== 3) {
      hashSequence = cachedHash(cache, 'bip143Sequence', () => Crypto.hash256(Bytes.concat(...tx.inputs.map(i => Bytes.u32le(i.sequence)))));
    }
    if (base !== 2 && base !== 3) {
      hashOutputs = cachedHash(cache, 'bip143Outputs', () => Crypto.hash256(Bytes.concat(...tx.outputs.map(serOutput))));
    } else if (base === 3 && nIn < tx.outputs.length) {
      hashOutputs = Crypto.hash256(serOutput(tx.outputs[nIn]));
    }
    const inp = tx.inputs[nIn];
    const pre = Bytes.concat(
      Bytes.u32le(tx.version >>> 0),
      hashPrevouts,
      hashSequence,
      serOutpoint(inp),
      serScript(scriptCode),
      Bytes.u64le(prevouts[nIn].value),
      Bytes.u32le(inp.sequence),
      hashOutputs,
      Bytes.u32le(tx.locktime),
      Bytes.u32le(hashType >>> 0),
    );
    return Crypto.hash256(pre);
  }

  /**
   * BIP341 taproot signature hash.
   * opts: { annex, leafHash, codesep, cache }
   * hashType 0 is SIGHASH_DEFAULT (treated as ALL).
   */
  function sighashTaproot(tx, nIn, hashType, prevouts, opts = {}) {
    if (!prevouts || prevouts.length !== tx.inputs.length || prevouts.some(p => !p)) return null;
    const base = hashType & 0x1f;
    const acp = hashType & 0x80;
    const annex = opts.annex || null;
    const leafHash = opts.leafHash || null;
    const cache = opts.cache || null;
    const parts = [];
    parts.push(Uint8Array.of(0x00, hashType & 0xff));
    parts.push(Bytes.u32le(tx.version >>> 0));
    parts.push(Bytes.u32le(tx.locktime));
    if (!acp) {
      const hp = cachedHash(cache, 'tapPrevouts', () => Crypto.sha256(Bytes.concat(...tx.inputs.map(serOutpoint))));
      const ha = cachedHash(cache, 'tapAmounts', () => Crypto.sha256(Bytes.concat(...prevouts.map(p => Bytes.u64le(p.value)))));
      const hs = cachedHash(cache, 'tapScripts', () => Crypto.sha256(Bytes.concat(...prevouts.map(p => serScript(p.script)))));
      const hq = cachedHash(cache, 'tapSequences', () => Crypto.sha256(Bytes.concat(...tx.inputs.map(i => Bytes.u32le(i.sequence)))));
      parts.push(hp, ha, hs, hq);
    }
    if (base !== 2 && base !== 3) {
      parts.push(cachedHash(cache, 'tapOutputs', () => Crypto.sha256(Bytes.concat(...tx.outputs.map(serOutput)))));
    }
    const spendType = (leafHash ? 2 : 0) + (annex ? 1 : 0);
    parts.push(Uint8Array.of(spendType));
    if (acp) {
      const inp = tx.inputs[nIn];
      parts.push(serOutpoint(inp));
      parts.push(Bytes.u64le(prevouts[nIn].value));
      parts.push(serScript(prevouts[nIn].script));
      parts.push(Bytes.u32le(inp.sequence));
    } else {
      parts.push(Bytes.u32le(nIn));
    }
    if (annex) parts.push(Crypto.sha256(serScript(annex)));
    if (leafHash) {
      parts.push(leafHash);
      parts.push(Uint8Array.of(0x00));
      parts.push(Bytes.u32le(opts.codesep !== undefined ? opts.codesep : 0xffffffff));
    }
    if (base === 3) {
      if (nIn >= tx.outputs.length) return null;
      parts.push(Crypto.sha256(serOutput(tx.outputs[nIn])));
    }
    return Crypto.taggedHash('TapSighash', Bytes.concat(...parts));
  }

  /** P2WPKH scriptCode is the P2PKH script for the same key hash. */
  function p2wpkhScriptCode(hash160) {
    return Bytes.concat(Uint8Array.of(0x76, 0xa9, 0x14), hash160, Uint8Array.of(0x88, 0xac));
  }

  root.Tx = { parseTx, serializeTx, parseWitnessStack, sighashLegacy, sighashBip143, sighashTaproot, p2wpkhScriptCode, createSighashCache };
})(typeof window !== 'undefined' ? window : globalThis);
