"""Generate test PSBT fixtures with embit (independent implementation).

All mnemonics below are the well-known public BIP39 test vectors, and the
remaining keys are fixed dummy scalars - nothing here controls real funds.
"""
import json
from embit import bip32, bip39, script, ec
from embit.transaction import Transaction, TransactionInput, TransactionOutput
from embit.networks import NETWORKS
from embit.psbt import PSBT, DerivationPath
from embit import finalizer

net = NETWORKS['main']
seed = bip39.mnemonic_to_seed('abandon '*11 + 'about')
root = bip32.HDKey.from_seed(seed)
fp = root.my_fingerprint
def key(path): return root.derive(path)
out = {}

def prev_tx(spk, amount, prev=b'\x11'*32):
    return Transaction(vin=[TransactionInput(prev, 0)], vout=[TransactionOutput(amount, spk)])

def finalize_psbt(ps, tx):
    ftx = finalizer.finalize_psbt(ps)
    ps2 = PSBT(tx)
    # copy utxo / scripts needed for display
    for i, inp in enumerate(ps2.inputs):
        if ps.inputs[i].witness_utxo is not None:
            inp.witness_utxo = ps.inputs[i].witness_utxo
        if ps.inputs[i].non_witness_utxo is not None:
            inp.non_witness_utxo = ps.inputs[i].non_witness_utxo
        if ps.inputs[i].redeem_script is not None:
            inp.redeem_script = ps.inputs[i].redeem_script
        if ps.inputs[i].witness_script is not None:
            inp.witness_script = ps.inputs[i].witness_script
        inp.final_scriptwitness = ftx.vin[i].witness
        inp.final_scriptsig = ftx.vin[i].script_sig
    return ps2, ftx

def tamper_sig_in_psbt(psbt_str, kind='partial'):
    """Return a PSBT string with one signature byte flipped (keeps PSBT structure)."""
    import base64
    raw = bytearray(PSBT.from_string(psbt_str).serialize())
    # Flip a mid-body byte so a DER/schnorr payload changes without breaking map framing often.
    # Prefer locating the first 0x30 DER or a 64-byte-ish region after the header.
    flipped = False
    for i in range(10, len(raw) - 8):
        if raw[i] == 0x30 and 8 < raw[i + 1] < 70:
            raw[i + raw[i + 1] // 2] ^= 0x01
            flipped = True
            break
    if not flipped:
        raw[len(raw) // 2] ^= 0x01
    return base64.b64encode(bytes(raw)).decode()

# ---------------------------------------------------------------------------
# 1. P2WPKH
# ---------------------------------------------------------------------------
k0 = key("m/84h/0h/0h/0/0"); k1 = key("m/84h/0h/0h/1/0")
spk0 = script.p2wpkh(k0)
ptx = prev_tx(spk0, 150_000)
tx = Transaction(vin=[TransactionInput(ptx.txid(), 0, sequence=0xfffffffd)],
                 vout=[TransactionOutput(100_000, script.p2wpkh(ec.PrivateKey(b'\x01'*32).get_public_key())),
                       TransactionOutput(48_500, script.p2wpkh(k1))], locktime=850_000)
ps = PSBT(tx)
ps.inputs[0].witness_utxo = ptx.vout[0]
ps.inputs[0].bip32_derivations[k0.get_public_key()] = DerivationPath(fp, bip32.parse_path("m/84h/0h/0h/0/0"))
ps.outputs[1].bip32_derivations[k1.get_public_key()] = DerivationPath(fp, bip32.parse_path("m/84h/0h/0h/1/0"))
out['p2wpkh_unsigned'] = ps.to_string()
ps.sign_with(root)
out['p2wpkh_signed'] = ps.to_string()
out['p2wpkh_signed_tampered'] = tamper_sig_in_psbt(out['p2wpkh_signed'])
ps2, ftx = finalize_psbt(ps, tx)
ps2.outputs[1].bip32_derivations[k1.get_public_key()] = DerivationPath(fp, bip32.parse_path("m/84h/0h/0h/1/0"))
out['p2wpkh_finalized'] = ps2.to_string()
out['p2wpkh_final_tx'] = str(ftx)
out['p2wpkh_final_txid'] = ftx.txid().hex()

# sighash NONE / SINGLE — embit refuses these via sign_with; sign manually.
from embit.transaction import SIGHASH
for flag, name in [(SIGHASH.NONE, 'p2wpkh_sighash_none'), (SIGHASH.SINGLE, 'p2wpkh_sighash_single')]:
    ps_sh = PSBT(tx)
    ps_sh.inputs[0].witness_utxo = ptx.vout[0]
    ps_sh.inputs[0].sighash_type = flag
    ps_sh.inputs[0].bip32_derivations[k0.get_public_key()] = DerivationPath(fp, bip32.parse_path("m/84h/0h/0h/0/0"))
    # BIP143 scriptCode for P2WPKH is the P2PKH script for the same key.
    h = tx.sighash_segwit(0, script.p2pkh(k0), ptx.vout[0].value, sighash=flag)
    der = k0.key.sign(h).serialize()
    ps_sh.inputs[0].partial_sigs[k0.get_public_key()] = der + bytes([flag])
    out[name] = ps_sh.to_string()

# ---------------------------------------------------------------------------
# 2. P2PKH
# ---------------------------------------------------------------------------
k44 = key("m/44h/0h/0h/0/0")
spk_pkh = script.p2pkh(k44)
ptx_pkh = prev_tx(spk_pkh, 100_000, prev=b'\x22'*32)
tx_pkh = Transaction(vin=[TransactionInput(ptx_pkh.txid(), 0, sequence=0xfffffffd)],
                     vout=[TransactionOutput(99_000, script.p2wpkh(ec.PrivateKey(b'\x04'*32).get_public_key()))])
ps_pkh = PSBT(tx_pkh)
ps_pkh.inputs[0].non_witness_utxo = ptx_pkh
ps_pkh.inputs[0].bip32_derivations[k44.get_public_key()] = DerivationPath(fp, bip32.parse_path("m/44h/0h/0h/0/0"))
ps_pkh.sign_with(root)
out['p2pkh_signed'] = ps_pkh.to_string()
out['p2pkh_signed_tampered'] = tamper_sig_in_psbt(out['p2pkh_signed'])
ps_pkh_f, ftx_pkh = finalize_psbt(ps_pkh, tx_pkh)
out['p2pkh_finalized'] = ps_pkh_f.to_string()

# ---------------------------------------------------------------------------
# 3. P2SH-P2WPKH
# ---------------------------------------------------------------------------
k49 = key("m/49h/0h/0h/0/0")
redeem49 = script.p2wpkh(k49)
spk49 = script.p2sh(redeem49)
ptx49 = prev_tx(spk49, 100_000, prev=b'\x33'*32)
tx49 = Transaction(vin=[TransactionInput(ptx49.txid(), 0, sequence=0xfffffffd)],
                   vout=[TransactionOutput(99_000, script.p2wpkh(ec.PrivateKey(b'\x05'*32).get_public_key()))])
ps49 = PSBT(tx49)
ps49.inputs[0].witness_utxo = ptx49.vout[0]
ps49.inputs[0].redeem_script = redeem49
ps49.inputs[0].bip32_derivations[k49.get_public_key()] = DerivationPath(fp, bip32.parse_path("m/49h/0h/0h/0/0"))
ps49.sign_with(root)
out['p2shp2wpkh_signed'] = ps49.to_string()
out['p2shp2wpkh_signed_tampered'] = tamper_sig_in_psbt(out['p2shp2wpkh_signed'])
ps49f, _ = finalize_psbt(ps49, tx49)
out['p2shp2wpkh_finalized'] = ps49f.to_string()

# ---------------------------------------------------------------------------
# 4. 2-of-3 P2WSH multisig
# ---------------------------------------------------------------------------
seeds = [bip32.HDKey.from_seed(bip39.mnemonic_to_seed(m)) for m in [
    'abandon '*11+'about', 'zoo '*11+'wrong',
    'legal winner thank year wave sausage worth useful legal winner thank yellow']]
ms_path = "m/48h/0h/0h/2h"
xpubs = [s.derive(ms_path) for s in seeds]
keys = [x.derive("0/0") for x in xpubs]
pubs = sorted([k.get_public_key() for k in keys], key=lambda k: k.sec())
ws = script.multisig(2, pubs)
spk = script.p2wsh(ws)
ptx2 = prev_tx(spk, 1_000_000, prev=b'\x44'*32)
tx2 = Transaction(vin=[TransactionInput(ptx2.txid(), 0, sequence=0xffffffff)],
                  vout=[TransactionOutput(990_000, script.p2tr(ec.PrivateKey(b'\x02'*32).get_public_key()))])
ps3 = PSBT(tx2)
ps3.inputs[0].non_witness_utxo = ptx2
ps3.inputs[0].witness_utxo = ptx2.vout[0]
ps3.inputs[0].witness_script = ws
for s, x, k in zip(seeds, xpubs, keys):
    ps3.inputs[0].bip32_derivations[k.get_public_key()] = DerivationPath(s.my_fingerprint, bip32.parse_path(ms_path + "/0/0"))
    ps3.xpubs[x.to_public()] = DerivationPath(s.my_fingerprint, bip32.parse_path(ms_path))
out['multisig_unsigned'] = ps3.to_string()
ps3.sign_with(seeds[0])
out['multisig_partial'] = ps3.to_string()
out['multisig_partial_tampered'] = tamper_sig_in_psbt(out['multisig_partial'])

# ---------------------------------------------------------------------------
# 5. Taproot key-path
# ---------------------------------------------------------------------------
kt = key("m/86h/0h/0h/0/0")
spk_t = script.p2tr(kt)
ptx3 = prev_tx(spk_t, 500_000, prev=b'\x55'*32)
tx3 = Transaction(vin=[TransactionInput(ptx3.txid(), 0, sequence=0xfffffffd)],
                  vout=[TransactionOutput(0, script.Script(b'\x6a\x0dhello taproot')), TransactionOutput(490_000, script.p2wpkh(k1))])
ps4 = PSBT(tx3)
ps4.inputs[0].witness_utxo = ptx3.vout[0]
kt_pub = kt.get_public_key()
ps4.inputs[0].taproot_bip32_derivations[kt_pub] = ([], DerivationPath(fp, bip32.parse_path("m/86h/0h/0h/0/0")))
ps4.inputs[0].taproot_internal_key = kt_pub
ps4.outputs[1].bip32_derivations[k1.get_public_key()] = DerivationPath(fp, bip32.parse_path("m/84h/0h/0h/1/0"))
out['taproot_unsigned'] = ps4.to_string()
ps4.sign_with(root)
out['taproot_signed'] = ps4.to_string()
out['taproot_signed_tampered'] = tamper_sig_in_psbt(out['taproot_signed'], kind='tap')

# ---------------------------------------------------------------------------
# 6. Multi-input P2WPKH (valid signatures — cache / verify regression)
# ---------------------------------------------------------------------------
N_MULTI = 8
multi_keys = [key(f"m/84h/0h/0h/0/{i}") for i in range(N_MULTI)]
multi_ptxs = []
multi_vins = []
for i, k in enumerate(multi_keys):
    p = prev_tx(script.p2wpkh(k), 100_000, prev=bytes([i]) * 32)
    multi_ptxs.append(p)
    multi_vins.append(TransactionInput(p.txid(), 0, sequence=0xfffffffd))
multi_tx = Transaction(
    vin=multi_vins,
    vout=[TransactionOutput(N_MULTI * 100_000 - 2_000, script.p2wpkh(ec.PrivateKey(b'\x09' * 32).get_public_key()))],
    locktime=0,
)
multi_ps = PSBT(multi_tx)
for i, k in enumerate(multi_keys):
    multi_ps.inputs[i].witness_utxo = multi_ptxs[i].vout[0]
    multi_ps.inputs[i].bip32_derivations[k.get_public_key()] = DerivationPath(fp, bip32.parse_path(f"m/84h/0h/0h/0/{i}"))
assert multi_ps.sign_with(root) == N_MULTI
out['p2wpkh_multi8_signed'] = multi_ps.to_string()

# ---------------------------------------------------------------------------
# 7. Traps / edge
# ---------------------------------------------------------------------------
tx5 = Transaction(vin=[TransactionInput(ptx.txid(), 0)], vout=[TransactionOutput(10_000, script.p2wpkh(ec.PrivateKey(b'\x03'*32).get_public_key()))])
ps5 = PSBT(tx5)
ps5.inputs[0].witness_utxo = ptx.vout[0]
ps5.inputs[0].sighash_type = 2
out['trap_hugefee_sighashnone'] = ps5.to_string()

ps6 = PSBT(tx)
out['no_utxo_info'] = ps6.to_string()

json.dump(out, open('test/fixtures.json', 'w'), indent=1)
print({k: len(v) for k, v in out.items()})
