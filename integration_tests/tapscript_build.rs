//! Hand-built OP_CAT and OP_CHECKTEMPLATEVERIFY spends for the tapscript
//! submission trial: an outside tool's view of the enforcer. The leaves,
//! taptrees and witnesses are built here with rust-bitcoin alone; only the
//! opcode bytes and the BIP119 template hash come from the library, which is
//! what any such tool would import.

use bip360p_enforcer_lib::validator::tapscript::{
    OP_CAT, OP_CTV, interp::default_check_template_verify_hash,
};
use bitcoin::{
    Address, Amount, Network, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Witness,
    hashes::{Hash as _, sha256},
    opcodes::all::{OP_EQUAL, OP_SHA256},
    script::Builder,
    secp256k1::{Secp256k1, SecretKey},
    taproot::{LeafVersion, TaprootBuilder, TaprootSpendInfo},
    transaction::Version,
};

/// Fixed internal key so the addresses are deterministic across a run.
const INTERNAL_KEY_BYTES: [u8; 32] = [0x11; 32];

/// What the CAT leaf expects the two pieces to hash to.
const CAT_PREIMAGE: &[u8] = b"abcd";

/// `OP_CAT OP_SHA256 <sha256("abcd")> OP_EQUAL`: spendable by anyone who
/// supplies two pieces that concatenate to "abcd".
pub fn cat_leaf() -> ScriptBuf {
    let expected = sha256::Hash::hash(CAT_PREIMAGE).to_byte_array();
    Builder::new()
        .push_opcode(bitcoin::Opcode::from(OP_CAT))
        .push_opcode(OP_SHA256)
        .push_slice(expected)
        .push_opcode(OP_EQUAL)
        .into_script()
}

/// `<hash> OP_CHECKTEMPLATEVERIFY`: spendable only by the exact transaction
/// `hash` commits to.
pub fn ctv_leaf(hash: [u8; 32]) -> ScriptBuf {
    Builder::new()
        .push_slice(hash)
        .push_opcode(bitcoin::Opcode::from(OP_CTV))
        .into_script()
}

fn single_leaf_tree(leaf: &ScriptBuf) -> TaprootSpendInfo {
    let secp = Secp256k1::new();
    let internal = SecretKey::from_slice(&INTERNAL_KEY_BYTES)
        .unwrap()
        .keypair(&secp);
    TaprootBuilder::new()
        .add_leaf(0, leaf.clone())
        .unwrap()
        .finalize(&secp, internal.x_only_public_key().0)
        .unwrap()
}

/// The P2TR output committing to `leaf` alone, and its regtest address.
pub fn leaf_output(leaf: &ScriptBuf) -> (ScriptBuf, Address) {
    let info = single_leaf_tree(leaf);
    let spk = ScriptBuf::new_p2tr_tweaked(info.output_key());
    let address = Address::from_script(&spk, Network::Regtest).unwrap();
    (spk, address)
}

fn script_path_witness(leaf: &ScriptBuf, stack: Vec<Vec<u8>>) -> Witness {
    let control = single_leaf_tree(leaf)
        .control_block(&(leaf.clone(), LeafVersion::TapScript))
        .unwrap();
    let mut witness = Witness::new();
    for item in stack {
        witness.push(item);
    }
    witness.push(leaf.as_bytes());
    witness.push(control.serialize());
    witness
}

/// One input, one output, version 2, nLockTime `lock_time` with the input
/// non-final when it is set: the shape every spend here (and every CTV
/// template) uses.
pub fn single_input_tx(
    prevout: OutPoint,
    output: TxOut,
    lock_time: bitcoin::absolute::LockTime,
) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time,
        input: vec![TxIn {
            previous_output: prevout,
            script_sig: ScriptBuf::new(),
            sequence: bip360p_enforcer_lib::types::input_sequence(lock_time),
            witness: Witness::new(),
        }],
        output: vec![output],
    }
}

/// A spend of the CAT output at `prevout`, paying `value − fee` to `to`. With
/// `valid` the pieces are "ab" and "cd"; otherwise "ax" and "cd", so the leaf
/// evaluates false and the enforcer must refuse the spend.
pub fn build_cat_spend(
    prevout: OutPoint,
    value: Amount,
    fee: Amount,
    to: &Address,
    valid: bool,
) -> Transaction {
    let leaf = cat_leaf();
    let (first, second): (&[u8], &[u8]) = if valid {
        (b"ab", b"cd")
    } else {
        (b"ax", b"cd")
    };
    let mut tx = single_input_tx(
        prevout,
        TxOut {
            value: value - fee,
            script_pubkey: to.script_pubkey(),
        },
        bitcoin::absolute::LockTime::ZERO,
    );
    tx.input[0].witness = script_path_witness(&leaf, vec![first.to_vec(), second.to_vec()]);
    tx
}

/// The CTV leaf committing to a spend that pays exactly `target` with
/// nLockTime `lock_time`. The BIP119 hash covers the version, locktime,
/// sequence, the single input's index and the outputs, but not the prevout, so
/// the leaf can be built before the funding output exists.
pub fn ctv_leaf_for(target: &TxOut, lock_time: bitcoin::absolute::LockTime) -> ScriptBuf {
    let template = single_input_tx(OutPoint::null(), target.clone(), lock_time);
    ctv_leaf(default_check_template_verify_hash(&template, 0))
}

/// The one spend `ctv_leaf_for(target, LockTime::ZERO)` permits, from
/// `prevout`.
pub fn build_ctv_spend(prevout: OutPoint, target: &TxOut) -> Transaction {
    let lock_time = bitcoin::absolute::LockTime::ZERO;
    let leaf = ctv_leaf_for(target, lock_time);
    let mut tx = single_input_tx(prevout, target.clone(), lock_time);
    tx.input[0].witness = script_path_witness(&leaf, vec![]);
    tx
}

/// A key-path spend of the output committing to `leaf`, paying
/// `value − fee` to `to`: an ordinary Taproot spend the node relays, signed
/// with the internal key. It reveals no leaf, so the enforcer has nothing to
/// say about it.
pub fn build_key_path_spend(
    leaf: &ScriptBuf,
    prevout: OutPoint,
    value: Amount,
    fee: Amount,
    to: &Address,
) -> Transaction {
    use bitcoin::{
        key::TapTweak as _,
        sighash::{Prevouts, SighashCache, TapSighashType},
    };

    let secp = Secp256k1::new();
    let info = single_leaf_tree(leaf);
    let internal = SecretKey::from_slice(&INTERNAL_KEY_BYTES)
        .unwrap()
        .keypair(&secp);
    let mut tx = single_input_tx(
        prevout,
        TxOut {
            value: value - fee,
            script_pubkey: to.script_pubkey(),
        },
        bitcoin::absolute::LockTime::ZERO,
    );
    let spent = TxOut {
        value,
        script_pubkey: ScriptBuf::new_p2tr_tweaked(info.output_key()),
    };
    let sighash = SighashCache::new(&tx)
        .taproot_key_spend_signature_hash(0, &Prevouts::All(&[spent]), TapSighashType::Default)
        .unwrap();
    let tweaked = internal.tap_tweak(&secp, info.merkle_root());
    let signature = secp.sign_schnorr_no_aux_rand(
        &bitcoin::secp256k1::Message::from_digest(sighash.to_byte_array()),
        &tweaked.to_keypair(),
    );
    tx.input[0].witness = Witness::from_slice(&[signature.as_ref()]);
    tx
}
