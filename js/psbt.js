// PSBT (BIP174 v0 / BIP370 v2) parsing into a normalized model shared with raw transactions.
(function (root) {
  'use strict';
  const { Crypto, Bytes, Encoding, Script, Tx } = root;
  const { Reader } = Bytes;

  const MAGIC = [0x70, 0x73, 0x62, 0x74, 0xff];

  const GLOBAL_TYPES = {
    0x00: 'PSBT_GLOBAL_UNSIGNED_TX', 0x01: 'PSBT_GLOBAL_XPUB', 0x02: 'PSBT_GLOBAL_TX_VERSION', 0x03: 'PSBT_GLOBAL_FALLBACK_LOCKTIME',
    0x04: 'PSBT_GLOBAL_INPUT_COUNT', 0x05: 'PSBT_GLOBAL_OUTPUT_COUNT', 0x06: 'PSBT_GLOBAL_TX_MODIFIABLE', 0xfb: 'PSBT_GLOBAL_VERSION', 0xfc: 'PSBT_GLOBAL_PROPRIETARY',
  };
  const INPUT_TYPES = {
    0x00: 'PSBT_IN_NON_WITNESS_UTXO', 0x01: 'PSBT_IN_WITNESS_UTXO', 0x02: 'PSBT_IN_PARTIAL_SIG', 0x03: 'PSBT_IN_SIGHASH_TYPE',
    0x04: 'PSBT_IN_REDEEM_SCRIPT', 0x05: 'PSBT_IN_WITNESS_SCRIPT', 0x06: 'PSBT_IN_BIP32_DERIVATION', 0x07: 'PSBT_IN_FINAL_SCRIPTSIG',
    0x08: 'PSBT_IN_FINAL_SCRIPTWITNESS', 0x09: 'PSBT_IN_POR_COMMITMENT', 0x0a: 'PSBT_IN_RIPEMD160', 0x0b: 'PSBT_IN_SHA256',
    0x0c: 'PSBT_IN_HASH160', 0x0d: 'PSBT_IN_HASH256', 0x0e: 'PSBT_IN_PREVIOUS_TXID', 0x0f: 'PSBT_IN_OUTPUT_INDEX', 0x10: 'PSBT_IN_SEQUENCE',
    0x11: 'PSBT_IN_REQUIRED_TIME_LOCKTIME', 0x12: 'PSBT_IN_REQUIRED_HEIGHT_LOCKTIME', 0x13: 'PSBT_IN_TAP_KEY_SIG', 0x14: 'PSBT_IN_TAP_SCRIPT_SIG',
    0x15: 'PSBT_IN_TAP_LEAF_SCRIPT', 0x16: 'PSBT_IN_TAP_BIP32_DERIVATION', 0x17: 'PSBT_IN_TAP_INTERNAL_KEY', 0x18: 'PSBT_IN_TAP_MERKLE_ROOT',
    0x19: 'PSBT_IN_MUSIG2_PARTICIPANT_PUBKEYS', 0x1a: 'PSBT_IN_MUSIG2_PUB_NONCE', 0x1b: 'PSBT_IN_MUSIG2_PARTIAL_SIG', 0xfc: 'PSBT_IN_PROPRIETARY',
  };
  const OUTPUT_TYPES = {
    0x00: 'PSBT_OUT_REDEEM_SCRIPT', 0x01: 'PSBT_OUT_WITNESS_SCRIPT', 0x02: 'PSBT_OUT_BIP32_DERIVATION', 0x03: 'PSBT_OUT_AMOUNT',
    0x04: 'PSBT_OUT_SCRIPT', 0x05: 'PSBT_OUT_TAP_INTERNAL_KEY', 0x06: 'PSBT_OUT_TAP_TREE', 0x07: 'PSBT_OUT_TAP_BIP32_DERIVATION',
    0x08: 'PSBT_OUT_MUSIG2_PARTICIPANT_PUBKEYS', 0xfc: 'PSBT_OUT_PROPRIETARY',
  };

  const SIGHASH_NAMES = { 0: 'SIGHASH_DEFAULT', 1: 'SIGHASH_ALL', 2: 'SIGHASH_NONE', 3: 'SIGHASH_SINGLE', 0x81: 'SIGHASH_ALL|ANYONECANPAY', 0x82: 'SIGHASH_NONE|ANYONECANPAY', 0x83: 'SIGHASH_SINGLE|ANYONECANPAY' };
  /** Human-readable sighash. Pass { ecdsa: true } so type 0 is not labelled as Taproot SIGHASH_DEFAULT. */
  const sighashName = (t, opts) => {
    if (t === 0 && opts && opts.ecdsa) return 'sighash type 0 (not valid SIGHASH_DEFAULT for ECDSA)';
    return SIGHASH_NAMES[t] || `unknown (0x${t.toString(16)})`;
  };

  function xonlyHex(keyHex) {
    if (!keyHex) return null;
    if (keyHex.length === 64) return keyHex;
    if (keyHex.length === 66) return keyHex.slice(2);
    return null;
  }

  /**
   * Whether a claimed derivation key actually locks this output.
   * true / false when the script can be checked; null when the PSBT does not
   * contain enough script data to decide.
   */
  function keyCommitsToOutput(keyHex, out, network) {
    if (!keyHex || !out || !out.spkClass) return null;
    let key;
    try { key = Bytes.hexToBytes(keyHex); } catch (e) { return false; }
    const t = out.type;
    const h160 = (k) => Bytes.bytesToHex(Crypto.hash160(k));
    const scriptContains = (script) => {
      const sh = Bytes.bytesToHex(script);
      if (sh.includes(keyHex)) return true;
      const xo = xonlyHex(keyHex);
      return !!(xo && sh.includes(xo));
    };

    if (t === 'p2wpkh' || t === 'p2pkh') {
      if (key.length !== 33 && key.length !== 65) return false;
      return h160(key) === out.spkClass.hash;
    }
    if (t === 'p2pk') return keyHex === out.spkClass.pubkey;
    if (t === 'p2tr') {
      // BIP371 stores tap_internal_key / tap_tree / tap_bip32 on outputs.
      // tapMerkleRoot is an INPUT field — do not invent one for outputs.
      const xo = xonlyHex(keyHex);
      if (!xo) return false;
      if (xo === out.spkClass.hash) return true;
      const internal = out.psbt && out.psbt.tapInternalKey;
      if (!internal) return null; // cannot check without BIP371 tap_internal_key
      if (out.psbt.tapTree) return null; // script tree present — merkle not computed here
      const tweaked = Crypto.taprootOutputKey(Bytes.hexToBytes(internal), new Uint8Array(0));
      if (!tweaked) return null;
      if (Bytes.bytesToHex(tweaked) !== out.spkClass.hash) return false;
      return xo === internal || xo === Bytes.bytesToHex(tweaked);
    }
    if (t === 'p2sh') {
      if (!out.redeemScript) return null;
      const inner = Script.classifyInner(out.redeemScript, network);
      if (inner.type === 'p2wpkh' || inner.type === 'p2pkh') {
        if (key.length !== 33 && key.length !== 65) return false;
        return h160(key) === inner.hash;
      }
      if (inner.type === 'p2pk') return keyHex === inner.pubkey;
      return scriptContains(out.redeemScript);
    }
    if (t === 'p2wsh') {
      if (!out.witnessScript) return null;
      return scriptContains(out.witnessScript);
    }
    return null;
  }

  function isPsbt(bytes) { return bytes.length >= 5 && MAGIC.every((b, i) => bytes[i] === b); }

  /** Read one key-value map. Returns array of {type, typeName, key(Uint8Array keydata), value, raw} */
  function readMap(r, typeNames, scope, idx) {
    const entries = [];
    const seen = new Set();
    const label = scope === 'global' ? 'Global' : `${scope === 'input' ? 'Input' : 'Output'} #${idx}`;
    for (;;) {
      if (r.eof) throw new Error(`${label} map is not terminated (missing 0x00 separator)`);
      const keyStart = r.pos;
      const keyLen = r.varint();
      if (keyLen === 0) {
        r.segments.push({ start: keyStart + r.base, end: r.pos + r.base, label: `${label} map separator`, cls: 'sep' });
        break;
      }
      const keyBytes = r.bytes_(keyLen);
      const kr = new Reader(keyBytes);
      const type = kr.varint();
      const keyData = keyBytes.slice(kr.pos);
      const typeName = typeNames[type] || `UNKNOWN_0x${type.toString(16)}`;
      const dedupe = Bytes.bytesToHex(keyBytes);
      if (seen.has(dedupe)) throw new Error(`${label}: duplicate key ${typeName} (invalid PSBT)`);
      seen.add(dedupe);
      r.segments.push({ start: keyStart + r.base, end: r.pos + r.base, label: `${label} key: ${typeName}`, cls: 'psbt-key', value: keyData.length ? Bytes.bytesToHex(keyData) : '' });
      const valStart = r.pos;
      const value = r.varbytes();
      r.segments.push({ start: valStart + r.base, end: r.pos + r.base, label: `${label} value: ${typeName}`, cls: 'psbt-val', value: Bytes.bytesToHex(value), valueStart: valStart + (r.pos - valStart - value.length) + r.base });
      entries.push({ type, typeName, keyData, value, valueOffset: r.pos - value.length + r.base });
    }
    return entries;
  }

  const u32 = (b) => { if (b.length !== 4) throw new Error('expected 4 bytes'); return new DataView(b.buffer, b.byteOffset, 4).getUint32(0, true); };
  const u64 = (b) => { if (b.length !== 8) throw new Error('expected 8 bytes'); return new DataView(b.buffer, b.byteOffset, 8).getBigUint64(0, true); };
  const i64 = (b) => { if (b.length !== 8) throw new Error('expected 8 bytes'); return new DataView(b.buffer, b.byteOffset, 8).getBigInt64(0, true); };
  const hex = Bytes.bytesToHex;

  function parseProprietary(keyData) {
    const r = new Reader(keyData);
    const id = r.varbytes();
    const subtype = r.varint();
    const data = r.bytes_(r.remaining);
    let idText = null;
    try { idText = new TextDecoder('utf-8', { fatal: true }).decode(id); } catch (e) { /* */ }
    return { identifier: hex(id), identifierText: idText, subtype, keyData: hex(data) };
  }

  function parsePsbt(bytes) {
    if (!isPsbt(bytes)) throw new Error('Missing PSBT magic bytes (psbt\\xff)');
    const segments = [];
    const r = new Reader(bytes, 0, segments, 0);
    r.seg('PSBT magic', 'magic', () => r.bytes_(5));

    const warnings = [];
    const psbt = { version: 0, global: { xpubs: [], unknown: [], proprietary: [] }, inputs: [], outputs: [], segments, warnings, bytes };
    const g = psbt.global;
    const gEntries = readMap(r, GLOBAL_TYPES, 'global');
    for (const e of gEntries) {
      switch (e.type) {
        case 0x00: {
          const txSegs = [];
          g.unsignedTx = Tx.parseTx(e.value, { segments: txSegs, base: e.valueOffset });
          segments.push(...txSegs.map(s => ({ ...s, cls: 'tx-' + s.cls, label: 'Unsigned tx: ' + s.label })));
          if (g.unsignedTx.inputs.some(i => i.scriptSig.length || i.witness.length)) warnings.push('Unsigned transaction has non-empty scriptSig/witness (invalid per BIP174)');
          break;
        }
        case 0x01: {
          const x = Encoding.decodeXpub(e.keyData);
          const d = Encoding.parseDerivation(e.value);
          g.xpubs.push({ ...x, masterFingerprint: d.fingerprint, path: d.pathStr, pathArr: d.path });
          break;
        }
        case 0x02: g.txVersion = new DataView(e.value.buffer, e.value.byteOffset, 4).getInt32(0, true); break;
        case 0x03: g.fallbackLocktime = u32(e.value); break;
        case 0x04: g.inputCount = new Reader(e.value).varint(); break;
        case 0x05: g.outputCount = new Reader(e.value).varint(); break;
        case 0x06: g.txModifiable = e.value[0]; break;
        case 0xfb: psbt.version = u32(e.value); break;
        case 0xfc: g.proprietary.push({ ...parseProprietary(e.keyData), value: hex(e.value) }); break;
        default: g.unknown.push({ type: e.type, key: hex(e.keyData), value: hex(e.value) });
      }
    }
    if (psbt.version === 0 && !g.unsignedTx) throw new Error('PSBT v0 is missing PSBT_GLOBAL_UNSIGNED_TX');
    if (psbt.version === 2 && g.unsignedTx) warnings.push('PSBT v2 must not contain PSBT_GLOBAL_UNSIGNED_TX');
    if (psbt.version !== 0 && psbt.version !== 2) warnings.push(`Unusual PSBT version ${psbt.version}`);

    const nIn = g.unsignedTx ? g.unsignedTx.inputs.length : g.inputCount;
    const nOut = g.unsignedTx ? g.unsignedTx.outputs.length : g.outputCount;
    if (nIn === undefined || nOut === undefined) throw new Error('Cannot determine input/output count');

    for (let i = 0; i < nIn; i++) psbt.inputs.push(parseInputMap(readMap(r, INPUT_TYPES, 'input', i), i, warnings));
    for (let i = 0; i < nOut; i++) psbt.outputs.push(parseOutputMap(readMap(r, OUTPUT_TYPES, 'output', i), i, warnings));
    if (!r.eof) warnings.push(`${r.remaining} trailing byte(s) after the last output map`);
    return psbt;
  }

  function parseInputMap(entries, index, warnings) {
    const inp = { index, partialSigs: [], bip32: [], preimages: [], tapScriptSigs: [], tapLeafScripts: [], tapBip32: [], unknown: [], proprietary: [], raw: entries };
    for (const e of entries) {
      try {
        switch (e.type) {
          case 0x00: inp.nonWitnessUtxo = Tx.parseTx(e.value); break;
          case 0x01: { const r = new Reader(e.value); inp.witnessUtxo = { value: r.u64(), script: r.varbytes() }; if (!r.eof) warnings.push(`Input #${index}: trailing bytes in witness_utxo`); break; }
          case 0x02: inp.partialSigs.push({ pubkey: hex(e.keyData), sig: hex(e.value), sighash: e.value[e.value.length - 1] }); break;
          case 0x03: inp.sighashType = u32(e.value); break;
          case 0x04: inp.redeemScript = e.value; break;
          case 0x05: inp.witnessScript = e.value; break;
          case 0x06: inp.bip32.push({ pubkey: hex(e.keyData), ...Encoding.parseDerivation(e.value) }); break;
          case 0x07: inp.finalScriptSig = e.value; break;
          case 0x08: inp.finalScriptWitness = Tx.parseWitnessStack(e.value); break;
          case 0x09: inp.porCommitment = new TextDecoder().decode(e.value); break;
          case 0x0a: inp.preimages.push({ algo: 'RIPEMD160', hash: hex(e.keyData), preimage: hex(e.value) }); break;
          case 0x0b: inp.preimages.push({ algo: 'SHA256', hash: hex(e.keyData), preimage: hex(e.value) }); break;
          case 0x0c: inp.preimages.push({ algo: 'HASH160', hash: hex(e.keyData), preimage: hex(e.value) }); break;
          case 0x0d: inp.preimages.push({ algo: 'HASH256', hash: hex(e.keyData), preimage: hex(e.value) }); break;
          case 0x0e: inp.previousTxid = hex(Bytes.reverse(e.value)); break;
          case 0x0f: inp.outputIndex = u32(e.value); break;
          case 0x10: inp.sequence = u32(e.value); break;
          case 0x11: inp.requiredTimeLocktime = u32(e.value); break;
          case 0x12: inp.requiredHeightLocktime = u32(e.value); break;
          case 0x13: inp.tapKeySig = { sig: hex(e.value), sighash: e.value.length === 65 ? e.value[64] : 0 }; break;
          case 0x14: inp.tapScriptSigs.push({ xonly: hex(e.keyData.slice(0, 32)), leafHash: hex(e.keyData.slice(32, 64)), sig: hex(e.value), sighash: e.value.length === 65 ? e.value[64] : 0 }); break;
          case 0x15: inp.tapLeafScripts.push({ controlBlock: hex(e.keyData), script: e.value.slice(0, -1), leafVersion: e.value[e.value.length - 1] }); break;
          case 0x16: {
            const r = new Reader(e.value); const n = r.varint(); const hashes = [];
            for (let k = 0; k < n; k++) hashes.push(hex(r.bytes_(32)));
            inp.tapBip32.push({ xonly: hex(e.keyData), leafHashes: hashes, ...Encoding.parseDerivation(e.value.slice(r.pos)) });
            break;
          }
          case 0x17: inp.tapInternalKey = hex(e.value); break;
          case 0x18: inp.tapMerkleRoot = hex(e.value); break;
          case 0xfc: inp.proprietary.push({ ...parseProprietary(e.keyData), value: hex(e.value) }); break;
          default: inp.unknown.push({ type: e.type, typeName: e.typeName, key: hex(e.keyData), value: hex(e.value) });
        }
      } catch (err) {
        if (e.type === 0x07 || e.type === 0x08) inp.finalUnparsed = true;
        warnings.push(`Input #${index}: could not parse ${e.typeName}: ${err.message}`);
      }
    }
    return inp;
  }

  function parseOutputMap(entries, index, warnings) {
    const out = { index, bip32: [], tapBip32: [], unknown: [], proprietary: [], raw: entries };
    for (const e of entries) {
      try {
        switch (e.type) {
          case 0x00: out.redeemScript = e.value; break;
          case 0x01: out.witnessScript = e.value; break;
          case 0x02: out.bip32.push({ pubkey: hex(e.keyData), ...Encoding.parseDerivation(e.value) }); break;
          case 0x03: out.amount = i64(e.value); break;
          case 0x04: out.script = e.value; break;
          case 0x05: out.tapInternalKey = hex(e.value); break;
          case 0x06: out.tapTree = hex(e.value); break;
          case 0x07: {
            const r = new Reader(e.value); const n = r.varint(); const hashes = [];
            for (let k = 0; k < n; k++) hashes.push(hex(r.bytes_(32)));
            out.tapBip32.push({ xonly: hex(e.keyData), leafHashes: hashes, ...Encoding.parseDerivation(e.value.slice(r.pos)) });
            break;
          }
          case 0xfc: out.proprietary.push({ ...parseProprietary(e.keyData), value: hex(e.value) }); break;
          default: out.unknown.push({ type: e.type, typeName: e.typeName, key: hex(e.keyData), value: hex(e.value) });
        }
      } catch (err) {
        warnings.push(`Output #${index}: could not parse ${e.typeName}: ${err.message}`);
      }
    }
    return out;
  }

  // ---------------------------------------------------------------------------------------
  // Normalized model (shared by PSBT and raw tx) used by analysis + UI
  // ---------------------------------------------------------------------------------------

  const NO_BYTES = new Uint8Array(0);
  const isSchnorrLen = (d) => d.length === 64 || d.length === 65;

  /**
   * How many signatures a tapscript takes when every stack item it reads is a signature
   * (single key, CHECKSIGVERIFY chains, CHECKSIGADD k-of-n, optional timelocks), else null.
   */
  function tapscriptSigCount(script) {
    const shape = Script.disassemble(script).map(t => {
      if (t.error) return '?';
      if (t.data && t.data.length === 32) return 'K';
      if (t.num !== undefined || (t.data && t.data.length <= 5)) return 'N';
      return { 0xac: 'S', 0xad: 'V', 0xba: 'A', 0xb1: 'L', 0xb2: 'L', 0x75: 'D', 0x69: 'D', 0x9c: 'Q' }[t.op] || '?';
    }).join('');
    return /^(?:NLD|KV)*KS(?:(?:KA)*NQ)?$/.test(shape) ? shape.split('K').length - 1 : null;
  }

  /**
   * Signatures of a final Taproot witness, or null when the items cannot be told to be signatures.
   * By position, not by looks: a control block, script or preimage can also be 64/65 bytes long, and
   * a real signature can look like a public key or DER. Works without the prevout when there is an
   * annex or control block, because a P2WSH script starting with 0x50 or 0xc0/0xc1 can never be spent.
   * A lone item says nothing without the prevout: it can also be a P2WSH script that takes no arguments.
   */
  function findTaprootSignatures(witness, scriptSig, spkClass) {
    if (!witness.length || scriptSig.length || (spkClass && spkClass.type !== 'p2tr')) return null;
    const make = (d, extra) => ({ kind: 'schnorr', sig: hex(d), sighash: d.length === 65 ? d[64] : 0, ...extra });
    const { path, items, annex } = splitTapWitness(witness);
    if (path === 'key' && !spkClass && !annex) return null;
    if (path === 'key') return isSchnorrLen(items[0]) ? [make(items[0], { tapKeyPath: true })] : null;
    const control = items[items.length - 1], args = items.slice(0, -2);
    if (!isControlBlock(control) || (control[0] & 0xfe) !== 0xc0) return null;
    if (tapscriptSigCount(items[items.length - 2]) !== args.length) return null;
    return args.filter(isSchnorrLen).map(d => make(d, { tapScriptPath: true }));
  }
  const isControlBlock = (d) => d.length >= 33 && d.length <= 33 + 32 * 128 && (d.length - 33) % 32 === 0;

  /**
   * Signatures, and items that look like one, in the final scriptSig/witness. `positioned` tells whether
   * an ECDSA item sits where its script takes a signature; anywhere else it may just be data.
   */
  function findFinalSignatures(inp) {
    const w = inp.witness || [], scriptSig = inp.scriptSig || NO_BYTES, { slots, pushes } = inp.final;
    const tap = findTaprootSignatures(w, scriptSig, inp.spkClass);
    if (tap) return tap;
    const schnorrLike = (items) => items.filter(d => isSchnorrLen(d) && !Script.isPubkey(d))
      .map(d => ({ kind: 'schnorr', sig: hex(d), sighash: d.length === 65 ? d[64] : 0 }));
    // A Taproot witness never holds ECDSA signatures, and its script and control block are not signatures.
    const split = splitTapWitness(w), last = split.items[split.items.length - 1];
    if (inp.spkClass ? inp.spkClass.type === 'p2tr' : (!scriptSig.length && split.path === 'script' && isControlBlock(last) && (last[0] & 0xfe) === 0xc0)) {
      return schnorrLike(split.path === 'script' ? split.items.slice(0, -2) : split.items);
    }
    const sigs = [...w, ...pushes].filter(Script.isDERSig)
      .map(d => ({ kind: 'ecdsa', sig: hex(d), sighash: d[d.length - 1], positioned: !!slots && slots.includes(d) }))
      .filter(s => s.positioned || s.sighash !== 0 || !inp.spkClass);
    return inp.spkClass || scriptSig.length ? sigs : [...sigs, ...schnorrLike(w)];
  }

  /** What a push-only script leaves on the stack, or null when it is malformed or does more than push. */
  function pushedItems(script) {
    const items = [];
    for (const t of Script.disassemble(script)) {
      if (t.error) return null;
      if (t.data) items.push(t.data);
      else if (t.num !== undefined) items.push(Uint8Array.of(t.num < 0 ? 0x81 : t.num));
      else return null;
    }
    return items;
  }

  /**
   * Redeem/witness script carried by the final data. Finalizers strip the PSBT fields and raw
   * transactions never have them, but the hash in the locking script proves which script is meant.
   */
  function recoverScripts(spkClass, scriptSig, witness, redeemField) {
    const out = { redeemScript: null, witnessScript: null };
    let program = spkClass.type === 'p2wsh' ? spkClass.hash : null;
    if (spkClass.type === 'p2sh') {
      const last = (pushedItems(scriptSig) || []).pop();
      if (last && hex(Crypto.hash160(last)) === spkClass.hash) out.redeemScript = last;
      const redeem = out.redeemScript || (redeemField && hex(Crypto.hash160(redeemField)) === spkClass.hash ? redeemField : null);
      const inner = redeem && Script.classifyOutput(redeem);
      if (inner && inner.type === 'p2wsh') program = inner.hash;
    }
    const script = witness[witness.length - 1];
    if (program && script && hex(Crypto.sha256(script)) === program) out.witnessScript = script;
    return out;
  }

  /** BIP141: a P2SH-wrapped witness program is spent by a scriptSig of exactly one direct push of it. */
  const isWrappedPush = (scriptSig, redeem) => scriptSig.length === redeem.length + 1 && scriptSig[0] === redeem.length;

  /**
   * Check the final scriptSig/witness against its spend type, without any cryptography on signatures.
   * `slots`: the items in signature positions, null when the script is not a standard one.
   * `reject`: why no node would accept the data, null when that is not certain. Rules that old blocks
   * did not follow (strict DER, empty multisig dummy, one-item stack) only count for SegWit spends.
   */
  function inspectFinal(inp) {
    const w = inp.witness || [], scriptSig = inp.scriptSig || NO_BYTES, spk = inp.spkClass;
    const tokens = Script.disassemble(scriptSig), stack = pushedItems(scriptSig);
    const pushes = stack || tokens.filter(t => t.data).map(t => t.data);
    const verdict = (reject, slots = null) => ({ pushes, slots, reject });
    if (!spk || (inp.psbt && inp.psbt.finalUnparsed)) return verdict(null);
    if (!w.length && !scriptSig.length && !inp.finalized) return verdict(null);

    const sigProblem = (d, segwit) => {
      if (!d.length) return 'the signature is empty';
      return (segwit ? Script.isDERSig(d) : d.length >= 9 && d[0] === 0x30) ? null : 'the item in the signature position is not a signature';
    };
    const keySpend = (items, hash, segwit) => {
      const slots = items.slice(-2, -1);
      if (!items.length) return verdict(segwit ? 'the witness is empty, so there is no signature' : 'the scriptSig is empty, so there is no signature', slots);
      if (items.length < 2 || (segwit && items.length > 2)) return verdict('the final data is not one signature and one public key', slots);
      if (hex(Crypto.hash160(items[items.length - 1])) !== hash) return verdict('the public key is not the one this address commits to', slots);
      return verdict(sigProblem(slots[0], segwit), slots);
    };
    const scriptSpend = (items, script, segwit) => {
      const inner = Script.classifyInner(script, inp.network);
      if (inner.type === 'p2pkh') return keySpend(items, inner.hash, segwit);
      if (inner.type === 'p2pk') {
        const slots = items.slice(-1);
        if (!slots.length || (segwit && items.length > 1)) return verdict('the final data is not exactly one signature', slots);
        return verdict(sigProblem(slots[0], segwit), slots);
      }
      if (inner.type !== 'multisig' || script[script.length - 1] !== 0xae) return verdict(null);
      if (items.length < inner.m + 1) return verdict(`the final data holds too few items for ${inner.m} required signature(s)`, items.slice(1));
      const slots = items.slice(-inner.m), dummy = items[items.length - inner.m - 1];
      if (segwit && (items.length > inner.m + 1 || dummy.length)) return verdict('the final data does not have the layout CHECKMULTISIG needs', slots);
      return verdict(slots.map(d => sigProblem(d, segwit)).find(Boolean) || null, slots);
    };
    const witnessSpend = (type, hash) => {
      if (type === 'p2wpkh') return keySpend(w, hash, true);
      if (!w.length) return verdict('the witness is empty', []);
      const script = w[w.length - 1];
      if (hex(Crypto.sha256(script)) !== hash) return verdict('the witness does not end with the script this address commits to', []);
      return scriptSpend(w.slice(0, -1), script, true);
    };
    const tapSpend = () => {
      const { path, items } = splitTapWitness(w), last = items[items.length - 1];
      if (path === 'empty') return verdict('the witness is empty, so there is no signature');
      if (path === 'script') return verdict(isControlBlock(last) ? null : 'the Taproot control block has an impossible length');
      if (!isSchnorrLen(last)) return verdict('a Taproot key path signature must be 64 or 65 bytes');
      return verdict(last.length === 65 && !SCHNORR_SIGHASH_OK.has(last[64]) ? 'the signature uses a sighash type BIP341 does not allow' : null);
    };

    const malformed = tokens.some(t => t.error) ? 'the scriptSig is malformed' : null;
    if (['p2wpkh', 'p2wsh', 'p2tr', 'witness_unknown'].includes(spk.type)) {
      const res = spk.type === 'p2tr' ? tapSpend() : spk.type === 'witness_unknown' ? verdict(null) : witnessSpend(spk.type, spk.hash);
      if (!scriptSig.length) return res;
      if (w.length) return { ...res, reject: 'a native SegWit input must have an empty scriptSig' };
      return { ...res, reject: pushes.some(Script.isDERSig)
        ? 'the witness is empty and the signature is in the scriptSig, which is the wrong place for a native SegWit input'
        : 'the witness is empty and the data is in the scriptSig, which must be empty for a native SegWit input' };
    }
    if (malformed) return verdict(malformed, []);
    if (spk.type === 'p2sh') {
      const script = stack && stack[stack.length - 1];
      if (!script || hex(Crypto.hash160(script)) !== spk.hash) return verdict('the scriptSig does not end with the redeem script this address commits to', []);
      const inner = Script.classifyOutput(script, inp.network);
      if (inner.type === 'p2wpkh' || inner.type === 'p2wsh') {
        const res = witnessSpend(inner.type, inner.hash);
        return isWrappedPush(scriptSig, script) ? res : { ...res, reject: 'the scriptSig of a wrapped SegWit input must be exactly one direct push of the redeem script (BIP141)' };
      }
      if (inner.type === 'p2tr' || inner.type === 'witness_unknown') return verdict(null);
      const res = scriptSpend(stack.slice(0, -1), script, false);
      return w.length ? { ...res, reject: 'it has witness data but is not a SegWit input' } : res;
    }
    const res = stack ? scriptSpend(stack, inp.utxo.script, false) : verdict(null);
    return w.length ? { ...res, reject: 'it has witness data but is not a SegWit input' } : res;
  }

  /** Work out how an input is going to be spent, from scriptPubKey + redeem/witness scripts. */
  function resolveSpendType(spkClass, redeemScript, witnessScript, tapLeafScripts, network) {
    const info = { type: spkClass ? spkClass.type : 'unknown', label: '', description: '', m: 1, n: 1, segwit: false, taproot: false, layers: [] };
    if (!spkClass) { info.label = 'Unknown (no UTXO info)'; info.description = 'The previous output script is not available, so the spend type cannot be determined.'; info.m = null; return info; }
    info.layers.push(spkClass);
    let t = spkClass.type;
    if (t === 'p2sh') {
      if (redeemScript) {
        const rs = Script.classifyInner(redeemScript, network);
        info.layers.push(rs);
        if (rs.type === 'p2wpkh') { info.type = 'p2sh-p2wpkh'; info.label = 'P2SH-P2WPKH (wrapped SegWit)'; info.segwit = true; }
        else if (rs.type === 'p2wsh') {
          info.segwit = true;
          if (witnessScript) {
            const ws = Script.classifyInner(witnessScript, network);
            info.layers.push(ws);
            info.type = 'p2sh-p2wsh'; info.label = `P2SH-P2WSH: ${ws.description}`; if (ws.m) { info.m = ws.m; info.n = ws.n; }
          } else { info.type = 'p2sh-p2wsh'; info.label = 'P2SH-P2WSH (witness script missing)'; info.m = null; }
        } else { info.type = 'p2sh'; info.label = `P2SH: ${rs.description}`; if (rs.m) { info.m = rs.m; info.n = rs.n; } }
      } else { info.label = 'P2SH (redeem script missing)'; info.m = null; }
    } else if (t === 'p2wsh') {
      info.segwit = true;
      if (witnessScript) { const ws = Script.classifyInner(witnessScript, network); info.layers.push(ws); info.label = `P2WSH: ${ws.description}`; if (ws.m) { info.m = ws.m; info.n = ws.n; } }
      else { info.label = 'P2WSH (witness script missing)'; info.m = null; }
    } else if (t === 'p2wpkh') { info.segwit = true; info.label = 'P2WPKH (native SegWit)'; }
    else if (t === 'p2tr') {
      info.segwit = true; info.taproot = true;
      if (tapLeafScripts && tapLeafScripts.length) { const ls = tapLeafScripts.map(l => Script.classifyInner(l.script, network)); info.layers.push(...ls); info.label = `P2TR script path: ${ls.map(l => l.description).join('; ')}`; const ms = ls.find(l => l.m); if (ms) { info.m = ms.m; info.n = ms.n; } }
      else info.label = 'P2TR key path (Taproot)';
    } else if (t === 'p2pkh') info.label = 'P2PKH (legacy)';
    else if (t === 'p2pk') info.label = 'P2PK (legacy bare key)';
    else if (t === 'multisig') { info.label = `Bare ${spkClass.m}-of-${spkClass.n} multisig`; info.m = spkClass.m; info.n = spkClass.n; }
    else info.label = spkClass.description;
    info.description = info.label;
    return info;
  }

  /** Estimated virtual size contribution of one input once fully signed. */
  function estimateInputVsize(spend) {
    switch (spend.type) {
      case 'p2pkh': return 148;
      case 'p2pk': return 114;
      case 'p2wpkh': return 68;
      case 'p2sh-p2wpkh': return 91;
      case 'p2tr': return spend.layers.length > 1 ? 41 + (65 * (spend.m || 1) + 100) / 4 : 57.5;
      case 'p2wsh': case 'p2sh-p2wsh': { const m = spend.m || 1, n = spend.n || 1; const wit = 1 + m * 73 + 3 + n * 34 + 2; return 41 + (spend.type === 'p2sh-p2wsh' ? 35 : 0) + wit / 4; }
      case 'p2sh': case 'multisig': { const m = spend.m || 1, n = spend.n || 1; return 41 + m * 73 + 3 + n * 34 + 2; }
      default: return 110;
    }
  }
  function estimateOutputVsize(script) { return 9 + script.length; }

  /** Build a prevout map ("txid:vout" -> {value, script, source}) from parsed previous transactions. */
  function prevoutsFromTxs(txs, source = 'previous tx (pasted)') {
    const map = {};
    for (const t of txs) t.outputs.forEach((o, i) => { map[`${t.txid}:${i}`] = { value: o.value, script: o.script, source }; });
    return map;
  }
  /** Same, from a mempool.space-style /api/tx/:txid JSON object. */
  function prevoutsFromExplorer(txid, json, source = 'mempool.space') {
    const map = {};
    (json.vout || []).forEach((o, i) => { map[`${txid}:${i}`] = { value: BigInt(o.value), script: Bytes.hexToBytes(o.scriptpubkey), source }; });
    return map;
  }

  function bytesFromHex(h) {
    try { return h ? Bytes.hexToBytes(h) : null; } catch (e) { return null; }
  }

  function prevoutList(model) {
    return model.inputs.map(i => i.utxo ? { value: i.value, script: i.utxo.script } : null);
  }

  const ECDSA_SIGHASH_OK = new Set([1, 2, 3, 0x81, 0x82, 0x83]);
  const SCHNORR_SIGHASH_OK = new Set([0, 1, 2, 3, 0x81, 0x82, 0x83]);

  function scriptHasCodeSeparator(script) {
    if (!script) return false;
    for (const t of Script.disassemble(script)) if (t.op === 0xab) return true;
    return false;
  }

  /** Split a Taproot witness into key-path / script-path (+ optional annex). */
  function splitTapWitness(witness) {
    if (!witness || !witness.length) return { path: 'empty', items: [], annex: null };
    const items = witness.slice();
    let annex = null;
    if (items.length >= 2 && items[items.length - 1].length && items[items.length - 1][0] === 0x50) {
      annex = items.pop();
    }
    if (items.length >= 2) return { path: 'script', items, annex };
    return { path: 'key', items, annex };
  }

  function recoverRawPubkey(inp, sig) {
    if (sig.pubkey) return sig.pubkey;
    const w = inp.witness || [];
    const t = inp.spend && inp.spend.type;
    if ((t === 'p2wpkh' || t === 'p2sh-p2wpkh') && w.length >= 2 && Script.isPubkey(w[1])) return hex(w[1]);
    if (t === 'p2pkh' && inp.scriptSig) {
      const pushes = Script.disassemble(inp.scriptSig).filter(x => x.data);
      const pk = pushes[pushes.length - 1]; // P2PKH hashes the top stack item
      if (pk && Script.isPubkey(pk.data)) return hex(pk.data);
    }
    if (t === 'p2pk' && inp.spkClass && inp.spkClass.pubkey) return inp.spkClass.pubkey;
    if ((t === 'p2tr' || (inp.spend && inp.spend.taproot)) && inp.spkClass && inp.spkClass.hash) return inp.spkClass.hash;
    return null;
  }

  /**
   * Whether a redeem/witness script checks a signature by this key. Only standard forms say so for
   * certain: a custom script may push a key, or its HASH160, without ever checking it, so that is null.
   */
  function scriptChecksKey(script, pkHex, keyHash, inp) {
    // Read the script once per input, not once per signature: both can be large.
    if (!inp.scriptKeys || inp.scriptKeys.script !== script) {
      inp.scriptKeys = { script, inner: Script.classifyInner(script, inp.network), pushes: new Set(Script.disassemble(script).filter(t => t.data).map(t => hex(t.data))) };
    }
    const { inner, pushes } = inp.scriptKeys;
    if (inner.type === 'p2pk') return pkHex === inner.pubkey;
    if (inner.type === 'p2pkh') return keyHash === inner.hash;
    if (inner.type === 'multisig' && script[script.length - 1] === 0xae) return inner.pubkeys.includes(pkHex);
    return pushes.has(pkHex) || pushes.has(keyHash) ? null : false;
  }

  /**
   * Whether the signing public key is the one this input's locking script commits to.
   * true / false when checkable; null when incomplete.
   */
  function pubkeyCommitsToInput(pkHex, inp) {
    if (!pkHex || !inp || !inp.spend) return null;
    const pk = bytesFromHex(pkHex);
    if (!pk) return false;
    const t = inp.spend.type;
    const h = hex(Crypto.hash160(pk));
    if (t === 'p2wpkh') return !!(inp.spkClass && h === inp.spkClass.hash);
    if (t === 'p2pkh') return !!(inp.spkClass && h === inp.spkClass.hash);
    if (t === 'p2pk') return pkHex === (inp.spkClass && inp.spkClass.pubkey);
    if (t === 'p2sh-p2wpkh') {
      if (!inp.redeemScript) return null;
      const inner = Script.classifyInner(inp.redeemScript, inp.network);
      return inner.type === 'p2wpkh' && h === inner.hash;
    }
    if (t === 'p2wsh' || t === 'p2sh-p2wsh') {
      if (!inp.witnessScript) return null;
      return scriptChecksKey(inp.witnessScript, pkHex, h, inp);
    }
    if (t === 'p2sh') {
      if (!inp.redeemScript) return null;
      return scriptChecksKey(inp.redeemScript, pkHex, h, inp);
    }
    if (t === 'p2tr') {
      const xo = xonlyHex(pkHex);
      return !!(inp.spkClass && xo && xo === inp.spkClass.hash);
    }
    return null;
  }

  /**
   * Check that a final scriptSig/witness has exactly the items its spend type needs.
   * @returns {null|{sigs: number, pubkeys?: string[]}} null when it does not, or when the script is
   * not one we fully understand. `pubkeys` (script order) is set for redeem/witness scripts and
   * multisig: the keys to try each signature against.
   */
  function finalLayout(inp) {
    if (!inp.utxo || !inp.spkClass || !inp.spend) return null;
    const w = inp.witness || [];
    const ss = pushedItems(inp.scriptSig || NO_BYTES);
    if (!ss) return null;
    const t = inp.spend.type;
    const same = (a, b) => !!a && !!b && Bytes.equal(a, b);

    const sigAndKey = (items) => items.length === 2 && Script.isDERSig(items[0]) && Script.isPubkey(items[1]) ? { sigs: 1 } : null;
    const scriptSpend = (items, script) => {
      const inner = Script.classifyInner(script, inp.network);
      if (inner.type === 'p2pk') return items.length === 1 && Script.isDERSig(items[0]) ? { sigs: 1, pubkeys: [inner.pubkey] } : null;
      if (inner.type === 'p2pkh') return sigAndKey(items) && hex(Crypto.hash160(items[1])) === inner.hash ? { sigs: 1, pubkeys: [hex(items[1])] } : null;
      if (inner.type !== 'multisig' || script[script.length - 1] !== 0xae) return null;
      const [dummy, ...sigs] = items;
      if (!dummy || dummy.length || sigs.length !== inner.m || !sigs.every(Script.isDERSig)) return null;
      return { sigs: inner.m, pubkeys: inner.pubkeys };
    };
    const wrapped = () => ss.length === 1 && isWrappedPush(inp.scriptSig, ss[0]) && same(ss[0], inp.redeemScript) && hex(Crypto.hash160(ss[0])) === inp.spkClass.hash;
    const witnessScriptSpend = (program) => {
      const script = w[w.length - 1];
      return same(script, inp.witnessScript) && hex(Crypto.sha256(script)) === program ? scriptSpend(w.slice(0, -1), script) : null;
    };

    switch (t) {
      case 'p2wpkh': return ss.length ? null : sigAndKey(w);
      case 'p2sh-p2wpkh': return wrapped() ? sigAndKey(w) : null;
      case 'p2wsh': return ss.length ? null : witnessScriptSpend(inp.spkClass.hash);
      case 'p2sh-p2wsh': return wrapped() ? witnessScriptSpend(Script.classifyInner(ss[0], inp.network).hash) : null;
      case 'p2tr': {
        const split = splitTapWitness(w);
        return !ss.length && split.path === 'key' && !split.annex && isSchnorrLen(split.items[0]) ? { sigs: 1 } : null;
      }
    }
    if (w.length) return null;
    switch (t) {
      case 'p2pkh': return sigAndKey(ss);
      case 'p2pk': return ss.length === 1 && Script.isDERSig(ss[0]) ? { sigs: 1 } : null;
      case 'multisig': return scriptSpend(ss, inp.utxo.script);
      case 'p2sh': {
        const script = ss[ss.length - 1];
        return same(script, inp.redeemScript) && hex(Crypto.hash160(script)) === inp.spkClass.hash ? scriptSpend(ss.slice(0, -1), script) : null;
      }
      default: return null;
    }
  }

  /**
   * Whether the locking script commits, by hash, to the redeem/witness script this spend type uses.
   * PSBT script fields are only claims: a signature over a script the coin is not locked to proves nothing.
   */
  function scriptsAreCommitted(inp) {
    const t = inp.spend.type, nested = t.startsWith('p2sh');
    if (!nested && t !== 'p2wsh') return true; // the locking script itself is what gets signed
    if (!inp.spkClass) return false;
    let program = inp.spkClass.hash;
    if (nested) {
      if (!inp.redeemScript || hex(Crypto.hash160(inp.redeemScript)) !== program) return false;
      if (t !== 'p2sh-p2wsh') return true;
      program = Script.classifyOutput(inp.redeemScript, inp.network).hash;
    }
    return !!inp.witnessScript && hex(Crypto.sha256(inp.witnessScript)) === program;
  }

  /**
   * Signature checks one buildModel call may make. They run synchronously at about 3 ms each, so this
   * bounds how long a hostile file can freeze the page. Signatures beyond it stay "not checked".
   */
  const MAX_SIG_CHECKS = 1000;
  /** A legacy sighash hashes the whole transaction again for each input: this many bytes cost one more check. */
  const LEGACY_BYTES_PER_CHECK = 50000;

  /** Per-call verification state: the remaining budget, and results so that repeated work is free. */
  function createSigWork(tx) {
    const bytes = tx.inputs.length * 41 + tx.outputs.reduce((n, o) => n + 9 + o.script.length, 0);
    return { left: MAX_SIG_CHECKS, legacyCost: Math.floor(bytes / LEGACY_BYTES_PER_CHECK), msgs: new Map(), verdicts: new Map() };
  }

  /**
   * Run one signature check within the budget. `msgKey` identifies the signed message, `sigKey` the key and signature.
   * @returns {boolean|null} null when there is no message or the budget is used up
   */
  function checkWithinBudget(work, msgKey, sigKey, makeMsg, msgCost, verify) {
    const id = msgKey + '|' + sigKey;
    if (work.verdicts.has(id)) return work.verdicts.get(id);
    const cost = 1 + (work.msgs.has(msgKey) ? 0 : msgCost);
    if (work.left < cost) return null;
    if (!work.msgs.has(msgKey)) work.msgs.set(msgKey, makeMsg());
    const msg = work.msgs.get(msgKey);
    if (!msg) return null;
    work.left -= cost;
    const verdict = verify(msg);
    work.verdicts.set(id, verdict);
    return verdict;
  }

  /** @returns {true|false|null} true valid, false invalid, null could not check */
  function verifySignature(model, inp, sig, prevouts, cache) {
    try {
      const verdict = verifySignatureInner(model, inp, sig, prevouts, cache);
      // Outside a known signature position the item may be data, which proves nothing by not verifying.
      return verdict === false && sig.positioned === false ? null : verdict;
    } catch (e) {
      // Malformed / unexpected data must never escape the verifier.
      return null;
    }
  }

  /**
   * BIP341: SIGHASH_DEFAULT is only ever the 64-byte form, so 65 bytes ending in 0x00 is invalid
   * whatever it signs. Only for items known to be Taproot signatures: a bare 65-byte push may be data.
   */
  function isExplicitDefaultSchnorr(sig) {
    if (sig.kind !== 'schnorr' || !(sig.tapKeyPath || sig.tapScriptPath || sig.leafHash !== undefined)) return false;
    return sig.sig.length === 130 && sig.sig.endsWith('00');
  }

  /** Type 0 does not exist for ECDSA. Only for items known to be signatures: partial ones always are. */
  const isEcdsaType0 = (sig) => sig.kind === 'ecdsa' && sig.sighash === 0 && sig.positioned !== false;

  function verifySignatureInner(model, inp, sig, prevouts, cache) {
    const sigBytes = bytesFromHex(sig.sig);
    if (!sigBytes) return null;
    if (isExplicitDefaultSchnorr(sig)) return false; // needs no prevout
    const spend = inp.spend ? inp.spend.type : '';
    const taproot = sig.kind === 'schnorr' || spend === 'p2tr' || (inp.spend && inp.spend.taproot);

    // ECDSA type 0 is never a valid SIGHASH_DEFAULT — report invalid when we see it on an ECDSA sig.
    if (sig.kind === 'ecdsa' && sig.sighash === 0) return false;

    if (taproot) {
      if (!SCHNORR_SIGHASH_OK.has(sig.sighash)) return null;
      if (sigBytes.length !== 64 && sigBytes.length !== 65) return null;
      if (!inp.utxo || !prevouts || prevouts.some(p => !p)) return null;

      // Script-path and annex: only verify key-path without annex. Anything else is not checked.
      if (sig.leafHash !== undefined || sig.tapScriptPath || (sig.tapKeyPath === false)) return null;
      const wit = inp.witness || (inp.psbt && inp.psbt.finalScriptWitness) || null;
      if (wit && wit.length) {
        const split = splitTapWitness(wit);
        if (split.path === 'script') return null;
        if (split.annex) return null; // annex changes the sighash; leave unchecked rather than false-invalid
      }
      if (!inp.spkClass || inp.spkClass.type !== 'p2tr') return null;

      const xo = bytesFromHex(inp.spkClass.hash);
      if (!xo || xo.length !== 32) return null;
      return checkWithinBudget(cache.work, `${inp.index}|tap|${sig.sighash}`, sig.sig,
        () => Tx.sighashTaproot(model.tx, inp.index, sig.sighash, prevouts, { cache }), 0,
        (msg) => Crypto.schnorrVerify(msg, sigBytes.subarray(0, 64), xo));
    }

    if (!ECDSA_SIGHASH_OK.has(sig.sighash)) return null;
    if (sigBytes.length < 9) return null;
    const der = sigBytes.subarray(0, sigBytes.length - 1);

    // Only the spend types we fully implement. No guessing branch.
    const supported = new Set(['p2pkh', 'p2pk', 'p2wpkh', 'p2sh-p2wpkh', 'p2wsh', 'p2sh-p2wsh', 'p2sh', 'multisig']);
    if (!supported.has(spend)) return null;

    if (spend === 'p2sh' && !inp.redeemScript) return null;
    if ((spend === 'p2wsh' || spend === 'p2sh-p2wsh') && !inp.witnessScript) return null;
    if ((spend === 'p2wpkh' || spend === 'p2sh-p2wpkh' || spend === 'p2wsh' || spend === 'p2sh-p2wsh') && (!inp.utxo || prevouts.some(p => !p))) return null;
    if ((spend === 'p2pkh' || spend === 'p2pk' || spend === 'multisig' || spend === 'p2sh') && !inp.utxo) return null;

    if (inp.scriptsCommitted === undefined) inp.scriptsCommitted = scriptsAreCommitted(inp);
    if (!inp.scriptsCommitted) return null;

    const pkHex = recoverRawPubkey(inp, sig);
    if (!pkHex) return null;
    const commits = pubkeyCommitsToInput(pkHex, inp);
    if (commits === null) return null;
    if (commits === false) return false; // wrong key for this locking script

    const pk = bytesFromHex(pkHex);
    if (!pk) return null;

    let scriptCode;
    const segwit = spend !== 'p2sh' && inp.spend.segwit;
    if (spend === 'p2wpkh' || spend === 'p2sh-p2wpkh') {
      scriptCode = Tx.p2wpkhScriptCode(Crypto.hash160(pk));
    } else if (spend === 'p2wsh' || spend === 'p2sh-p2wsh') {
      scriptCode = inp.witnessScript;
    } else if (spend === 'p2sh') {
      scriptCode = inp.redeemScript;
    } else {
      scriptCode = inp.utxo.script;
    }
    if (scriptHasCodeSeparator(scriptCode)) return null;
    // The key commits to this input, so the input fixes scriptCode and the message varies by sighash type only.
    return checkWithinBudget(cache.work, `${inp.index}|ecdsa|${sig.sighash}`, `${pkHex}|${sig.sig}`,
      () => segwit
        ? Tx.sighashBip143(model.tx, inp.index, scriptCode, sig.sighash, prevouts, cache)
        : Tx.sighashLegacy(model.tx, inp.index, scriptCode, sig.sighash),
      segwit ? 0 : cache.work.legacyCost,
      (msg) => Crypto.ecdsaVerify(msg, der, pk));
  }

  /**
   * Verify what the final scriptSig/witness carries, on its own: which key signed comes from the
   * final data or the script, never from a partialSig.
   * @returns {boolean} true when it is complete and every signature in it verified
   */
  function verifyFinal(model, inp, prevouts, cache) {
    const raws = inp.rawSignatures;
    const layout = finalLayout(inp);
    const fits = !!layout && layout.sigs === raws.length;
    if (!fits || !layout.pubkeys) {
      for (const s of raws) s.verified = verifySignature(model, inp, s, prevouts, cache);
    } else {
      // Like OP_CHECKMULTISIG: signatures must follow the key order, and every attempt uses up its key, so
      // there are at most as many attempts as keys. Script order finds a match whenever Core's walk from
      // the end does. Once a signature matched no key the input has failed, and later ones are not tried.
      let next = 0, failed = false;
      for (const s of raws) {
        let verdict = failed ? null : false;
        for (let k = next; k < layout.pubkeys.length && verdict === false; k++) {
          verdict = verifySignature(model, inp, { ...s, pubkey: layout.pubkeys[k] }, prevouts, cache);
          if (verdict !== null) next = k + 1;
          if (verdict === true) s.pubkey = layout.pubkeys[k];
        }
        if (verdict === false) failed = true;
        s.verified = verdict;
      }
    }
    return fits && !(inp.psbt && inp.psbt.finalUnparsed) && raws.every(s => s.verified === true);
  }

  function verifyModelSignatures(model) {
    const prevouts = prevoutList(model);
    const cache = Tx.createSighashCache();
    cache.work = createSigWork(model.tx);
    let any = false, anyBad = false, anyUnchecked = false;
    for (const inp of model.inputs) {
      inp.network = model.network;
      const all = [...inp.signatures, ...inp.rawSignatures];
      const hasFinal = !!(inp.finalized || (inp.psbt && inp.psbt.finalUnparsed) || (inp.scriptSig && inp.scriptSig.length) || (inp.witness && inp.witness.length));
      for (const s of inp.signatures) s.verified = verifySignature(model, inp, s, prevouts, cache);
      // The final data is what reaches the network, so partial signatures cannot vouch for it.
      const finalOk = hasFinal ? verifyFinal(model, inp, prevouts, cache) : true;

      const failed = all.filter(s => s.verified === false);
      const ecdsa0Sig = all.some(isEcdsaType0);
      const trusted = inp.signatures.some(s => s.verified === true);
      // Next to a partial signature that verified, unusable final data stays a warning: it can be redone.
      const reject = hasFinal && !finalOk ? inp.final.reject : null;
      const bad = failed.length > 0 || ecdsa0Sig || (!!reject && !trusted);
      const unchecked = !finalOk || all.some(s => s.verified == null);
      const present = all.length > 0 || hasFinal;
      if (present) any = true;
      if (bad) anyBad = true;
      else if (present && unchecked) anyUnchecked = true;

      // One message per cause, however many copies of the signature the input holds.
      const danger = (text) => inp.problems.push({ level: 'danger', text });
      if (ecdsa0Sig) danger('ECDSA sighash type 0 is not valid SIGHASH_DEFAULT; this input is not cleanly signed.');
      if (failed.some(isExplicitDefaultSchnorr)) danger('A 65-byte Schnorr signature ends in sighash byte 0x00, which BIP341 forbids; this input is not validly signed.');
      if (!ecdsa0Sig && failed.some(s => !isExplicitDefaultSchnorr(s))) danger('A signature on this input failed cryptographic verification.');
      if (reject && !trusted && !failed.length && !ecdsa0Sig) danger(`This input is not validly signed: ${reject}. A node would reject this transaction.`);
      const warn = (text) => inp.problems.push({ level: 'warn', text });
      if (bad) inp.status = 'invalid';
      else if (!finalOk && trusted) {
        warn('A partial signature verified, but the final scriptSig/witness, which is what would be broadcast, could not be verified.' + (reject ? ` A node would reject it: ${reject}.` : ''));
      } else if (!finalOk && inp.utxo) {
        warn('The final scriptSig/witness could not be verified' + (prevouts.some(p => !p) ? ', because UTXO data is missing for another input or this one.' : ': this decoder cannot check this script, sighash type or data layout.'));
      } else if (!finalOk && !inp.utxo) {
        if (inp.rawSignatures.some(s => s.kind === 'ecdsa' && s.sighash === 0)) warn('An item that looks like an ECDSA signature ends in sighash type 0, which nodes do not relay. Without the previous output it cannot be told whether it is a signature.');
        if (inp.rawSignatures.some(s => s.kind === 'schnorr' && s.sig.length === 130 && s.sighash === 0)) warn('The witness is one 65-byte item ending in 0x00. If this is a Taproot input, BIP341 forbids that signature; without the previous output it cannot be told.');
      }
      inp.signaturesVerified = !present ? null : (bad ? false : (unchecked ? null : true));
    }
    model.signaturesVerified = !any ? null : (anyBad ? false : (anyUnchecked ? null : true));
    model.sighashCacheStats = cache.stats;
  }

  function buildModel(parsed, kind, network, opts = {}) {
    const prevouts = opts.prevouts || {};
    const model = { kind, network, inputs: [], outputs: [], warnings: parsed.warnings || [], segments: parsed.segments, bytes: parsed.bytes, externalUtxos: 0 };
    let tx;
    if (kind === 'psbt') {
      model.psbt = parsed;
      model.psbtVersion = parsed.version;
      const g = parsed.global;
      if (g.unsignedTx) tx = g.unsignedTx;
      else {
        // PSBT v2: build tx from per-input/output fields
        tx = {
          version: g.txVersion !== undefined ? g.txVersion : 2, locktime: g.fallbackLocktime || 0, hasWitness: false,
          inputs: parsed.inputs.map((i, k) => ({ index: k, txid: i.previousTxid || '00'.repeat(32), vout: i.outputIndex || 0, sequence: i.sequence !== undefined ? i.sequence : 0xffffffff, scriptSig: new Uint8Array(0), witness: [] })),
          outputs: parsed.outputs.map((o, k) => ({ index: k, value: o.amount !== undefined ? o.amount : 0n, script: o.script || new Uint8Array(0) })),
        };
        const ser = Tx.serializeTx(tx, false);
        tx.bytes = ser; tx.hex = hex(ser); tx.size = ser.length; tx.strippedSize = ser.length; tx.weight = ser.length * 4; tx.vsize = ser.length; tx.txid = hex(Bytes.reverse(Crypto.hash256(ser))); tx.wtxid = tx.txid;
      }
    } else {
      tx = parsed;
    }
    model.tx = tx;

    const pIns = kind === 'psbt' ? parsed.inputs : tx.inputs.map(() => ({ partialSigs: [], bip32: [], preimages: [], tapScriptSigs: [], tapLeafScripts: [], tapBip32: [], unknown: [], proprietary: [] }));
    const pOuts = kind === 'psbt' ? parsed.outputs : tx.outputs.map(() => ({ bip32: [], tapBip32: [], unknown: [], proprietary: [] }));

    let estVsize = 10.5;
    const fingerprints = new Set();

    tx.inputs.forEach((txin, i) => {
      const p = pIns[i];
      const inp = { index: i, txid: txin.txid, vout: txin.vout, sequence: txin.sequence, psbt: p, problems: [] };
      // UTXO resolution
      let utxo = null, utxoSource = null;
      if (p.witnessUtxo) { utxo = { value: p.witnessUtxo.value, script: p.witnessUtxo.script }; utxoSource = 'witness_utxo'; }
      if (p.nonWitnessUtxo) {
        const prev = p.nonWitnessUtxo;
        if (prev.txid !== txin.txid) inp.problems.push({ level: 'danger', text: `non_witness_utxo txid ${prev.txid.slice(0, 16)}… does not match the input's prevout txid ${txin.txid.slice(0, 16)}…` });
        else if (txin.vout >= prev.outputs.length) inp.problems.push({ level: 'danger', text: `non_witness_utxo has only ${prev.outputs.length} outputs but vout is ${txin.vout}` });
        else {
          const o = prev.outputs[txin.vout];
          if (utxo) {
            if (utxo.value !== o.value || !Bytes.equal(utxo.script, o.script)) inp.problems.push({ level: 'danger', text: 'witness_utxo and non_witness_utxo disagree on amount/script' });
          }
          utxo = { value: o.value, script: o.script };
          utxoSource = utxoSource ? 'both' : 'non_witness_utxo';
        }
      }
      const pv = prevouts[`${txin.txid}:${txin.vout}`];
      if (!utxo && pv) { utxo = { value: pv.value, script: pv.script }; utxoSource = pv.source || 'provided'; inp.utxoExternal = true; model.externalUtxos++; }
      inp.utxo = utxo; inp.utxoSource = utxoSource;
      inp.value = utxo ? utxo.value : null;
      inp.spkClass = utxo ? Script.classifyOutput(utxo.script, network) : null;
      inp.address = inp.spkClass ? inp.spkClass.address : null;
      inp.network = network;
      inp.finalized = !!(p.finalScriptSig || p.finalScriptWitness);
      inp.scriptSig = kind === 'psbt' ? (p.finalScriptSig || null) : txin.scriptSig;
      inp.witness = kind === 'psbt' ? (p.finalScriptWitness || null) : txin.witness;
      const recovered = utxo ? recoverScripts(inp.spkClass, inp.scriptSig || NO_BYTES, inp.witness || [], p.redeemScript) : {};
      inp.redeemScript = recovered.redeemScript || p.redeemScript || null;
      inp.witnessScript = recovered.witnessScript || p.witnessScript || null;
      inp.spend = resolveSpendType(inp.spkClass, inp.redeemScript, inp.witnessScript, p.tapLeafScripts, network);
      inp.final = inspectFinal(inp);

      // script hash consistency
      if (utxo && p.redeemScript && inp.spkClass.type === 'p2sh') {
        if (Script.scriptHashes(p.redeemScript).hash160 !== inp.spkClass.hash) inp.problems.push({ level: 'danger', text: 'redeem_script hash does not match the P2SH scriptPubKey' });
      }
      if (utxo && p.witnessScript) {
        const sh = Script.scriptHashes(p.witnessScript).sha256;
        let expect = null;
        if (inp.spkClass.type === 'p2wsh') expect = inp.spkClass.hash;
        else if (p.redeemScript) { const rs = Script.classifyOutput(p.redeemScript, network); if (rs.type === 'p2wsh') expect = rs.hash; }
        if (expect && sh !== expect) inp.problems.push({ level: 'danger', text: 'witness_script hash does not match the P2WSH program' });
      }
      if (utxoSource === 'witness_utxo' && inp.spkClass && !inp.spend.segwit) inp.problems.push({ level: 'warn', text: 'witness_utxo provided for a non-SegWit input (a full non_witness_utxo is required to sign legacy inputs safely)' });

      // signatures — verified later once every input UTXO is known
      const sigs = [];
      for (const s of p.partialSigs) sigs.push({ kind: 'ecdsa', pubkey: s.pubkey, sig: s.sig, sighash: s.sighash, verified: null });
      if (p.tapKeySig) sigs.push({ kind: 'schnorr', pubkey: p.tapInternalKey || null, sig: p.tapKeySig.sig, sighash: p.tapKeySig.sighash, tapKeyPath: true, verified: null });
      for (const s of p.tapScriptSigs) sigs.push({ kind: 'schnorr', pubkey: s.xonly, sig: s.sig, sighash: s.sighash, leafHash: s.leafHash, verified: null });
      const finalized = inp.finalized;
      const rawSigs = findFinalSignatures(inp);
      for (const s of rawSigs) s.verified = null;
      inp.rawSignatures = rawSigs;
      const rawSigned = kind === 'rawtx' && (txin.scriptSig.length > 0 || (txin.witness && txin.witness.length > 0));
      inp.signatures = sigs;
      inp.need = inp.spend.m;
      inp.have = Math.max(sigs.length, (inp.final.slots ? rawSigs.filter(s => s.positioned) : rawSigs).length);
      if (finalized) inp.status = 'finalized';
      else if (rawSigned) inp.status = rawSigs.length ? 'signed' : 'signed?';
      else if (sigs.length === 0) inp.status = 'unsigned';
      else if (inp.need !== null && sigs.length >= inp.need) inp.status = 'signed';
      else inp.status = 'partial';
      inp.sighashes = [...new Set([...sigs.map(s => s.sighash), ...rawSigs.filter(s => s.kind !== 'ecdsa' || s.sighash !== 0 || isEcdsaType0(s)).map(s => s.sighash)])];
      if (p.sighashType !== undefined) inp.declaredSighash = p.sighashType;

      // without the prevout, guess the redeem/witness scripts of a signed raw tx for display
      if (kind === 'rawtx' && !utxo && txin.scriptSig.length) {
        const pushes = Script.disassemble(txin.scriptSig).filter(t => t.data && t.data.length);
        const last = pushes[pushes.length - 1];
        if (last && last.data.length > 33 && !Script.isDERSig(last.data)) inp.redeemScript = last.data;
        else if (last && (last.data.length === 22 || last.data.length === 34) && (last.data[0] === 0x00) && pushes.length === 1) inp.redeemScript = last.data;
      }
      if (kind === 'rawtx' && !utxo && txin.witness && txin.witness.length > 2) {
        const last = txin.witness[txin.witness.length - 1];
        if (!Script.isDERSig(last) && !Script.isPubkey(last) && last.length > 33) inp.witnessScript = last;
      }
      if (kind === 'rawtx' && !utxo) {
        // Infer spend type from scriptSig/witness shape
        const w = txin.witness || [];
        const ss = txin.scriptSig;
        let guess = null;
        if (ss.length === 0 && w.length === 2 && Script.isDERSig(w[0]) && Script.isPubkey(w[1])) guess = { type: 'p2wpkh', label: 'P2WPKH (inferred from witness)', segwit: true, m: 1, n: 1, layers: [] };
        else if (ss.length === 0 && w.length === 1 && (w[0].length === 64 || (w[0].length === 65 && w[0][64] !== 0))) guess = { type: 'p2tr', label: 'P2TR key path (inferred from witness)', segwit: true, taproot: true, m: 1, n: 1, layers: [] };
        else if (ss.length === 23 && ss[0] === 0x16 && ss[1] === 0x00 && ss[2] === 0x14) guess = { type: 'p2sh-p2wpkh', label: 'P2SH-P2WPKH (inferred from scriptSig)', segwit: true, m: 1, n: 1, layers: [] };
        else if (ss.length === 0 && w.length > 2 && inp.witnessScript) { const ws = Script.classifyInner(inp.witnessScript, network); guess = { type: 'p2wsh', label: `P2WSH: ${ws.description} (inferred from witness)`, segwit: true, m: ws.m || 1, n: ws.n || 1, layers: [ws] }; }
        else if (ss.length && inp.redeemScript && inp.redeemScript.length > 34) { const rs = Script.classifyInner(inp.redeemScript, network); guess = { type: 'p2sh', label: `P2SH: ${rs.description} (inferred from scriptSig)`, segwit: false, m: rs.m || 1, n: rs.n || 1, layers: [rs] }; }
        else if (ss.length && w.length === 0) { const pushes = Script.disassemble(ss).filter(t => t.data); if (pushes.length === 2 && Script.isDERSig(pushes[0].data) && Script.isPubkey(pushes[1].data)) guess = { type: 'p2pkh', label: 'P2PKH (inferred from scriptSig)', segwit: false, m: 1, n: 1, layers: [] }; }
        if (guess) { guess.description = guess.label; guess.inferred = true; inp.spend = guess; inp.need = guess.m; if (inp.status === 'signed?') inp.status = 'signed'; }
        else { inp.spend.label = 'Unknown (raw transaction, no UTXO info)'; inp.spend.description = inp.spend.label; }
      }
      // Final data for a script we do not fully understand: how many signatures it needs is not known.
      // Same for a tapscript that takes several (sigs, script, control block): the spend type says 1.
      const multiSigLeaf = rawSigs.some(s => s.tapScriptPath) && splitTapWitness(inp.witness).items.length > 3;
      if ((finalized || rawSigned) && !inp.final.slots && !inp.final.reject && !p.finalUnparsed
        && (multiSigLeaf || (utxo ? !rawSigs.some(s => s.tapKeyPath || s.tapScriptPath) : inp.have < inp.need))) inp.need = null;
      for (const d of [...p.bip32, ...p.tapBip32]) fingerprints.add(d.fingerprint);
      estVsize += estimateInputVsize(inp.spend);
      model.inputs.push(inp);
    });

    tx.outputs.forEach((txout, i) => {
      const p = pOuts[i];
      const out = { index: i, value: txout.value, script: txout.script, psbt: p, problems: [] };
      out.spkClass = Script.classifyOutput(txout.script, network);
      out.address = out.spkClass.address;
      out.type = out.spkClass.type;
      out.bip32 = [...p.bip32, ...p.tapBip32];
      out.hasDerivation = out.bip32.length > 0;
      // Ownership cannot be proven from PSBT metadata: fingerprints and paths are
      // attacker-controlled. A change *claim* requires a matching input fingerprint
      // AND a derivation key that actually locks this output. The claim stays unverified.
      let keyMatch = null;
      let fingerprintMatch = false;
      let keyMismatch = false;
      for (const d of out.bip32) {
        if (!fingerprints.has(d.fingerprint)) continue;
        fingerprintMatch = true;
        const keyHex = d.pubkey || d.xonly;
        const commits = keyCommitsToOutput(keyHex, out, network);
        if (commits === true) keyMatch = true;
        else if (commits === false) keyMismatch = true;
      }
      if (fingerprintMatch && keyMatch) {
        out.isChange = true;
        out.changeConfidence = 'claim';
      } else {
        out.isChange = false;
        out.changeConfidence = fingerprintMatch ? (keyMismatch && keyMatch !== true ? 'mismatch' : 'unproven') : null;
      }
      if (keyMismatch && keyMatch !== true) {
        out.problems.push({ level: 'warn', text: 'A derivation public key on this output does not match the locking script, so it cannot be treated as change.' });
      }
      out.redeemScript = p.redeemScript || null;
      out.witnessScript = p.witnessScript || null;
      if (p.redeemScript && out.spkClass.type === 'p2sh' && Script.scriptHashes(p.redeemScript).hash160 !== out.spkClass.hash) out.problems.push({ level: 'danger', text: 'Output redeem_script does not match its P2SH scriptPubKey' });
      if (p.witnessScript && out.spkClass.type === 'p2wsh' && Script.scriptHashes(p.witnessScript).sha256 !== out.spkClass.hash) out.problems.push({ level: 'danger', text: 'Output witness_script does not match its P2WSH scriptPubKey' });
      estVsize += estimateOutputVsize(txout.script);
      model.outputs.push(out);
    });

    model.fingerprints = [...fingerprints];
    verifyModelSignatures(model);
    model.estimatedVsize = Math.ceil(estVsize);
    model.totalOut = model.outputs.reduce((a, o) => a + o.value, 0n);
    model.allInputsKnown = model.inputs.length > 0 && model.inputs.every(i => i.value !== null);
    model.totalIn = model.allInputsKnown ? model.inputs.reduce((a, i) => a + i.value, 0n) : null;
    model.fee = model.allInputsKnown ? model.totalIn - model.totalOut : null;

    // Status roll-up
    const statuses = model.inputs.map(i => i.status);
    if (model.inputs.length === 0) model.status = 'empty';
    else if (statuses.some(s => s === 'invalid')) model.status = 'invalid';
    else if (statuses.every(s => s === 'finalized')) model.status = 'finalized';
    else if (kind === 'rawtx' && statuses.every(s => s === 'signed' || s === 'signed?')) model.status = 'signed';
    else if (kind === 'rawtx' && statuses.every(s => s === 'unsigned')) model.status = 'unsigned';
    else if (kind === 'rawtx') model.status = 'partial';
    else if (statuses.every(s => s === 'unsigned')) model.status = 'unsigned';
    else if (statuses.every(s => s === 'signed' || s === 'finalized')) model.status = 'signed';
    else model.status = 'partial';

    // Finalized tx extraction (PSBT)
    if (kind === 'psbt' && model.status === 'finalized') {
      try {
        const ftx = {
          version: tx.version, locktime: tx.locktime,
          inputs: tx.inputs.map((ti, k) => ({ txid: ti.txid, vout: ti.vout, sequence: ti.sequence, scriptSig: pIns[k].finalScriptSig || new Uint8Array(0), witness: pIns[k].finalScriptWitness || [] })),
          outputs: tx.outputs.map(o => ({ value: o.value, script: o.script })),
        };
        const ser = Tx.serializeTx(ftx, true);
        model.finalTx = Tx.parseTx(ser);
      } catch (e) { model.warnings.push('Could not extract final transaction: ' + e.message); }
    }
    if (kind === 'rawtx' && model.status === 'signed') model.finalTx = tx;
    model.actualVsize = model.finalTx ? model.finalTx.vsize : null;
    return model;
  }

  root.Psbt = { MAGIC, MAX_SIG_CHECKS, isPsbt, parsePsbt, buildModel, prevoutsFromTxs, prevoutsFromExplorer, sighashName, SIGHASH_NAMES, GLOBAL_TYPES, INPUT_TYPES, OUTPUT_TYPES };
})(typeof window !== 'undefined' ? window : globalThis);
