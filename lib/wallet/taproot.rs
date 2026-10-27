//! Taproot construction shared by the wallet's tapscript stores (vault,
//! generic tapscript trees): the NUMS internal key, leaf trees, control
//! blocks, BIP341 script-path Schnorr signatures, and the small encodings a
//! witness needs. Errors are plain reasons; each store wraps them in its own
//! error type.

use bitcoin::{
    OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
    hashes::Hash as _,
    key::Secp256k1,
    secp256k1::{Keypair, Message, XOnlyPublicKey},
    sighash::{Prevouts, SighashCache, TapSighashType},
    taproot::{LeafVersion, TapLeafHash, TaprootBuilder, TaprootSpendInfo},
    transaction::Version,
};

/// BIP341 "nothing up my sleeve" internal key: no key-path spend exists, so
/// every spend reveals a leaf.
pub(crate) const NUMS_INTERNAL_KEY: [u8; 32] = [
    0x50, 0x92, 0x9b, 0x74, 0xc1, 0xa0, 0x49, 0x54, 0xb7, 0x8b, 0x4b, 0x60, 0x35, 0xe9, 0x7a, 0x5e,
    0x07, 0x8a, 0x5a, 0x0f, 0x28, 0xec, 0x96, 0xd5, 0x47, 0xbf, 0xee, 0x9a, 0xce, 0x80, 0x3a, 0xc0,
];

/// The most leaves a wallet-built tree carries.
pub(crate) const MAX_LEAVES: usize = 8;

pub(crate) fn internal_key() -> XOnlyPublicKey {
    XOnlyPublicKey::from_slice(&NUMS_INTERNAL_KEY).expect("constant is a valid x-only key")
}

/// A tree over `leaves` under the NUMS key: one leaf at depth 0, otherwise a
/// balanced (equal-weight Huffman) tree. Two leaves land at depth 1 each.
pub(crate) fn leaf_tree(leaves: &[ScriptBuf]) -> Result<TaprootSpendInfo, String> {
    let builder = match leaves {
        [] => return Err("a tree needs at least one leaf".into()),
        [leaf] => TaprootBuilder::new()
            .add_leaf(0, leaf.clone())
            .map_err(|err| format!("taptree: {err}"))?,
        many if many.len() > MAX_LEAVES => {
            return Err(format!("a tree carries at most {MAX_LEAVES} leaves"));
        }
        many => TaprootBuilder::with_huffman_tree(many.iter().map(|leaf| (1u32, leaf.clone())))
            .map_err(|err| format!("taptree: {err}"))?,
    };
    builder
        .finalize(&Secp256k1::verification_only(), internal_key())
        .map_err(|_| "taptree finalize".to_owned())
}

/// The P2TR scriptPubKey of a finalized tree.
pub(crate) fn script_pubkey(info: &TaprootSpendInfo) -> ScriptBuf {
    ScriptBuf::new_p2tr_tweaked(info.output_key())
}

/// The serialized control block revealing `leaf` of `info`.
pub(crate) fn control_bytes(info: &TaprootSpendInfo, leaf: &ScriptBuf) -> Result<Vec<u8>, String> {
    info.control_block(&(leaf.clone(), LeafVersion::TapScript))
        .map(|cb| cb.serialize())
        .ok_or_else(|| "leaf not in taptree".to_owned())
}

/// A BIP341 script-path signature (SIGHASH_DEFAULT, 64 bytes) by `key` over
/// `tx` at `input_index`, revealing `leaf`, committing to every prevout.
pub(crate) fn script_path_signature(
    tx: &Transaction,
    input_index: usize,
    prevouts: &[TxOut],
    leaf: &ScriptBuf,
    key: &Keypair,
) -> Result<Vec<u8>, String> {
    let leaf_hash = TapLeafHash::from_script(leaf, LeafVersion::TapScript);
    let sighash = SighashCache::new(tx)
        .taproot_script_spend_signature_hash(
            input_index,
            &Prevouts::All(prevouts),
            leaf_hash,
            TapSighashType::Default,
        )
        .map_err(|err| format!("sighash: {err}"))?;
    let sig = Secp256k1::new().sign_schnorr(&Message::from_digest(sighash.to_byte_array()), key);
    Ok(bitcoin::taproot::Signature {
        signature: sig,
        sighash_type: TapSighashType::Default,
    }
    .to_vec())
}

/// Minimal script-number encoding of a witness stack integer.
pub(crate) fn scriptnum(n: i64) -> Vec<u8> {
    let mut buf = [0u8; 8];
    let len = bitcoin::script::write_scriptint(&mut buf, n);
    buf[..len].to_vec()
}

/// A version-2 transaction with one input and the given outputs.
#[cfg_attr(not(test), expect(dead_code))]
pub(crate) fn single_input_tx(
    prevout: OutPoint,
    outputs: Vec<TxOut>,
    lock_time: bitcoin::absolute::LockTime,
    sequence: Sequence,
) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time,
        input: vec![TxIn {
            previous_output: prevout,
            script_sig: ScriptBuf::new(),
            sequence,
            witness: Witness::new(),
        }],
        output: outputs,
    }
}

/// A block carrying `txdata` under a dummy header.
#[cfg(test)]
pub(crate) fn test_block(txdata: Vec<Transaction>) -> bitcoin::Block {
    bitcoin::Block {
        header: crate::validator::test_utils::test_block_header(bitcoin::BlockHash::all_zeros()),
        txdata,
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::{script::Builder, taproot::ControlBlock};

    use super::*;

    fn leaf(byte: u8) -> ScriptBuf {
        Builder::new().push_slice([byte]).into_script()
    }

    /// Every leaf of a tree of one to eight leaves reveals with a control
    /// block that verifies against the output key.
    #[test]
    fn trees_of_every_size_reveal_every_leaf() {
        let secp = Secp256k1::verification_only();
        for n in 1..=MAX_LEAVES {
            let leaves: Vec<ScriptBuf> = (0..n as u8).map(leaf).collect();
            let info = leaf_tree(&leaves).unwrap();
            for l in &leaves {
                let control = ControlBlock::decode(&control_bytes(&info, l).unwrap()).unwrap();
                assert!(control.verify_taproot_commitment(
                    &secp,
                    info.output_key().to_x_only_public_key(),
                    l
                ));
            }
        }
        assert!(leaf_tree(&[]).is_err());
        let too_many: Vec<ScriptBuf> = (0..=MAX_LEAVES as u8).map(leaf).collect();
        assert!(leaf_tree(&too_many).is_err());
    }

    /// Two leaves land at depth one each: the shape the vault relies on.
    #[test]
    fn two_leaves_are_siblings() {
        let info = leaf_tree(&[leaf(1), leaf(2)]).unwrap();
        for l in [leaf(1), leaf(2)] {
            let control = ControlBlock::decode(&control_bytes(&info, &l).unwrap()).unwrap();
            assert_eq!(control.merkle_branch.len(), 1);
        }
    }
}
