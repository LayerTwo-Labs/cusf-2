//! P2QH script-path signing helpers.
//!
//! Builds and signs P2QH spends for the four post-quantum schemes
//! ([`PqScheme`]). Every tree the wallet builds has two leaves, the signing
//! leaf `PUSH <pk> OP_CHECKSIG` and [`unspendable_sibling`]. BIP 360 (draft
//! 0.13.0) executes a depth-zero (single-leaf) leaf like any other, but says
//! wallet policy may still prefer a multi-leaf tree, and the two-leaf shape is
//! what every address handed out so far commits to, so it stays. Used by the
//! wallet's spend path (`build_p2qh_spend_from_prevout`) and by the
//! validation unit tests.

use bitcoin::{
    OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Witness,
    absolute::LockTime,
    blockdata::{
        opcodes::all::{OP_CHECKSIG, OP_RETURN},
        script::{Builder, PushBytes},
    },
    hashes::Hash as _,
    sighash::{Prevouts, SighashCache, TapSighashType},
    taproot::{LeafVersion, TapLeafHash, TapNodeHash},
    transaction::Version,
};

use super::{
    merkle::tap_leaf_hash,
    p2qh_output::P2QH_LEAF_VERSION,
    pq::{self, PqKeyPair, PqScheme},
};

/// Bytes of entropy every scheme's key derives from (the wallet derives this
/// much per key; each scheme uses its own prefix of it).
pub const ENTROPY_LEN: usize = 128;

/// Build a single-sig `PUSH <pk> OP_CHECKSIG` leaf script. Keys longer than
/// 75 bytes are pushed with `OP_PUSHDATA1`/`OP_PUSHDATA2`, as consensus
/// requires.
pub fn build_checksig_leaf(pubkey: &[u8]) -> Result<ScriptBuf, String> {
    let push: &PushBytes = pubkey
        .try_into()
        .map_err(|_| format!("pubkey too long to push: {} bytes", pubkey.len()))?;
    Ok(Builder::new()
        .push_slice(push)
        .push_opcode(OP_CHECKSIG)
        .into_script())
}

/// TapLeaf hash (leaf version 0xc0) of `leaf_script`.
fn leaf_node_hash(leaf_script: &ScriptBuf) -> TapNodeHash {
    tap_leaf_hash(P2QH_LEAF_VERSION, leaf_script).into()
}

/// The sibling every wallet-built P2QH tree carries beside its signing leaf:
/// the TapLeaf hash (version 0xc0) of the script `OP_RETURN`, which can never
/// be spent. It keeps the tree at depth one (BIP 360 draft 0.12 made a
/// depth-zero tree anyone-can-spend; 0.13 executes it, and leaves the choice
/// to wallet policy), and it is a constant, so addresses stay deterministic
/// from the signing leaf alone and every address handed out so far keeps its
/// derivation.
#[must_use]
pub fn unspendable_sibling() -> [u8; 32] {
    leaf_node_hash(&Builder::new().push_opcode(OP_RETURN).into_script()).to_byte_array()
}

/// Merkle root of the wallet's P2QH tree for `leaf_script`: the TapBranch of
/// the signing leaf and [`unspendable_sibling`] (sorted, so the order does not
/// matter).
#[must_use]
pub fn p2qh_merkle_root(leaf_script: &ScriptBuf) -> [u8; 32] {
    let sibling = TapNodeHash::assume_hidden(unspendable_sibling());
    TapNodeHash::from_node_hashes(leaf_node_hash(leaf_script), sibling).to_byte_array()
}

/// Control block for spending the signing leaf of a wallet-built P2QH tree:
/// `0xc1` (leaf version 0xc0 with the parity bit set, no internal key) followed
/// by [`unspendable_sibling`] as the one merkle-path node.
#[must_use]
pub fn p2qh_control_block() -> Vec<u8> {
    let mut control_block = vec![0xc1];
    control_block.extend_from_slice(&unspendable_sibling());
    control_block
}

/// Build P2QH `scriptPubKey` from a merkle root (`0x52 0x20 <root>`).
#[must_use]
pub fn p2qh_script_pubkey(merkle_root: [u8; 32]) -> ScriptBuf {
    let mut spk = vec![0x52, 0x20];
    spk.extend_from_slice(&merkle_root);
    ScriptBuf::from_bytes(spk)
}

/// Append the sighash type byte to `sig`, except for
/// [`TapSighashType::Default`], which a bare signature means. `All` needs its
/// `0x01` byte: without it the verifier hashes under `Default` and rejects.
#[must_use]
pub fn append_sighash(mut sig: Vec<u8>, sighash_type: TapSighashType) -> Vec<u8> {
    if sighash_type != TapSighashType::Default {
        sig.push(sighash_type as u8);
    }
    sig
}

fn generate_p2qh_keypair(scheme: PqScheme, entropy: &[u8]) -> Result<PqKeyPair, String> {
    if entropy.len() < ENTROPY_LEN {
        return Err(format!(
            "{scheme} key entropy must be at least {ENTROPY_LEN} bytes, got {}",
            entropy.len()
        ));
    }
    pq::keypair_from_entropy(scheme, entropy).map_err(|e| format!("key generation failed: {e}"))
}

/// Build and sign the spend of `prevout` by `keypair`'s leaf of the wallet's
/// P2QH tree. The outputs may not exceed the prevout's value.
fn sign_p2qh_spend(
    keypair: &PqKeyPair,
    sighash_type: TapSighashType,
    prevout: TxOut,
    spend_previous_output: OutPoint,
    outputs: Vec<TxOut>,
    lock_time: LockTime,
) -> Result<Transaction, String> {
    let output_value: u64 = outputs.iter().map(|o| o.value.to_sat()).sum();
    let prevout_value = prevout.value.to_sat();
    if output_value > prevout_value {
        return Err(format!(
            "outputs ({output_value} sats) exceed the prevout value ({prevout_value} sats)"
        ));
    }

    let leaf_script = build_checksig_leaf(&keypair.public_key)?;
    let mut spend_tx = Transaction {
        version: Version::TWO,
        lock_time,
        input: vec![TxIn {
            previous_output: spend_previous_output,
            script_sig: ScriptBuf::new(),
            sequence: crate::types::input_sequence(lock_time),
            witness: Witness::new(),
        }],
        output: outputs,
    };

    let leaf_hash = TapLeafHash::from_script(leaf_script.as_script(), LeafVersion::TapScript);
    let prevouts = Prevouts::All(std::slice::from_ref(&prevout));
    let sighash = SighashCache::new(&spend_tx)
        .taproot_script_spend_signature_hash(0, &prevouts, leaf_hash, sighash_type)
        .map_err(|e| format!("sighash computation failed: {e}"))?;
    let signature = pq::sign(keypair.scheme, &keypair.secret_key, sighash.as_byte_array())
        .map_err(|e| format!("signing failed: {e}"))?;

    let witness = &mut spend_tx.input[0].witness;
    witness.push(append_sighash(signature, sighash_type));
    witness.push(leaf_script.as_bytes());
    witness.push(p2qh_control_block());
    Ok(spend_tx)
}

/// A signed P2QH spend and the synthetic transaction funding it.
#[cfg(test)]
#[derive(Clone, Debug)]
pub(crate) struct SignedP2qhSpend {
    pub public_key: Vec<u8>,
    pub leaf_script: ScriptBuf,
    /// The message the signature covers.
    pub sighash: [u8; 32],
    /// The witness signature element, with its sighash byte if any.
    pub signature: Vec<u8>,
    pub funding_tx: Transaction,
    pub signed_spend_tx: Transaction,
}

/// Sign a P2QH script-path spend of a synthetic funding output: the wallet's
/// two-leaf tree over `<pk> OP_CHECKSIG`, funded by a transaction with no
/// inputs.
#[cfg(test)]
pub(crate) fn sign_p2qh_script_path_spend(
    scheme: PqScheme,
    entropy: &[u8],
    sighash_type: TapSighashType,
    prevout_value: u64,
    output_value: u64,
) -> Result<SignedP2qhSpend, String> {
    use bitcoin::Amount;

    let keypair = generate_p2qh_keypair(scheme, entropy)?;
    let leaf_script = build_checksig_leaf(&keypair.public_key)?;
    let prevout = TxOut {
        value: Amount::from_sat(prevout_value),
        script_pubkey: p2qh_script_pubkey(p2qh_merkle_root(&leaf_script)),
    };
    let funding_tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![],
        output: vec![prevout.clone()],
    };
    let signed_spend_tx = sign_p2qh_spend(
        &keypair,
        sighash_type,
        prevout.clone(),
        OutPoint {
            txid: funding_tx.compute_txid(),
            vout: 0,
        },
        vec![TxOut {
            value: Amount::from_sat(output_value),
            script_pubkey: ScriptBuf::new(),
        }],
        LockTime::ZERO,
    )?;
    let sighash = SighashCache::new(&signed_spend_tx)
        .taproot_script_spend_signature_hash(
            0,
            &Prevouts::All(&[prevout]),
            TapLeafHash::from_script(leaf_script.as_script(), LeafVersion::TapScript),
            sighash_type,
        )
        .map_err(|e| format!("sighash computation failed: {e}"))?
        .to_byte_array();
    let signature = signed_spend_tx.input[0].witness[0].to_vec();

    Ok(SignedP2qhSpend {
        public_key: keypair.public_key.clone(),
        leaf_script,
        sighash,
        signature,
        funding_tx,
        signed_spend_tx,
    })
}

/// Build a P2QH `scriptPubKey` and its signing leaf for `scheme`.
pub fn p2qh_output_for_scheme(
    scheme: PqScheme,
    entropy: &[u8],
) -> Result<(ScriptBuf, ScriptBuf), String> {
    let keypair = generate_p2qh_keypair(scheme, entropy)?;
    let leaf_script = build_checksig_leaf(&keypair.public_key)?;
    let script_pubkey = p2qh_script_pubkey(p2qh_merkle_root(&leaf_script));
    Ok((script_pubkey, leaf_script))
}

/// Sign a P2QH script-path spend from an existing confirmed prevout. A
/// non-zero `lock_time` comes with a non-final input, so it is enforced.
pub fn build_p2qh_spend_from_prevout(
    scheme: PqScheme,
    entropy: &[u8],
    sighash_type: TapSighashType,
    spend_previous_output: OutPoint,
    prevout: TxOut,
    outputs: Vec<TxOut>,
    lock_time: LockTime,
) -> Result<Transaction, String> {
    let keypair = generate_p2qh_keypair(scheme, entropy)?;
    sign_p2qh_spend(
        &keypair,
        sighash_type,
        prevout,
        spend_previous_output,
        outputs,
        lock_time,
    )
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use bitcoin::hashes::{Hash as _, HashEngine as _};

    use super::{
        super::schemes::{self, TapscriptVerifyContext},
        *,
    };

    #[test]
    fn control_block_is_depth_one_with_the_unspendable_sibling() {
        let cb = p2qh_control_block();
        assert_eq!(cb.len(), 33);
        assert_eq!(cb[0], 0xc1);
        assert_eq!(&cb[1..], &unspendable_sibling());
    }

    /// The root is the BIP 341 TapBranch of the signing leaf and the sibling,
    /// recomputed here from the tagged hash directly.
    #[test]
    fn merkle_root_is_tapbranch_of_leaf_and_sibling() {
        let leaf_script = build_checksig_leaf(&[0x42; 32]).unwrap();
        let leaf = leaf_node_hash(&leaf_script).to_byte_array();
        let sibling = unspendable_sibling();
        let (first, second) = if leaf < sibling {
            (leaf, sibling)
        } else {
            (sibling, leaf)
        };
        // `TapNodeHash` is the "TapBranch" tagged hash.
        let mut engine = bitcoin::taproot::TapNodeHash::engine();
        engine.input(&first);
        engine.input(&second);
        let expected = bitcoin::taproot::TapNodeHash::from_engine(engine).to_byte_array();
        assert_eq!(p2qh_merkle_root(&leaf_script), expected);
        assert_ne!(
            expected, leaf,
            "a two-leaf root must differ from the bare leaf hash"
        );
    }

    /// Long keys are pushed with OP_PUSHDATA2: the opcode, then the
    /// little-endian length, then the key.
    #[test]
    fn long_pubkeys_use_pushdata2() {
        let pubkey = vec![0xab; PqScheme::MlDsa44.pubkey_len()];
        let leaf = build_checksig_leaf(&pubkey).unwrap();
        let bytes = leaf.as_bytes();
        assert_eq!(bytes[0], 0x4d);
        assert_eq!(&bytes[1..3], &(pubkey.len() as u16).to_le_bytes());
        assert_eq!(&bytes[3..3 + pubkey.len()], &pubkey[..]);
        assert_eq!(bytes[3 + pubkey.len()], OP_CHECKSIG.to_u8());
    }

    /// BIP 341: a bare canonical-length signature means `SIGHASH_DEFAULT`
    /// (hash_type 0x00 in the preimage). Signing with `All` (0x01) and
    /// omitting the trailing byte is Core-incompatible.
    #[test]
    fn bare_signature_must_use_default_not_all_preimage() {
        const ENTROPY: [u8; 128] = [0x42; 128];
        let scheme = PqScheme::MlDsa44;
        let sig_len = scheme.sig_len();
        let signed_default =
            sign_p2qh_script_path_spend(scheme, &ENTROPY, TapSighashType::Default, 50_000, 40_000)
                .expect("sign default");
        let signed_all =
            sign_p2qh_script_path_spend(scheme, &ENTROPY, TapSighashType::All, 50_000, 40_000)
                .expect("sign all");

        // Same keys/prevout shape, different hash_type byte → different messages.
        assert_ne!(
            signed_default.sighash, signed_all.sighash,
            "TapSighashType::Default and ::All must produce different TapSighash digests"
        );

        // Default → bare canonical length (Core SIGHASH_DEFAULT path).
        assert_eq!(signed_default.signature.len(), sig_len);
        assert_eq!(
            schemes::parse_sighash_type(&signed_default.signature),
            TapSighashType::Default
        );

        // All → one more byte, the explicit 0x01 (Core SIGHASH_ALL path).
        assert_eq!(signed_all.signature.len(), sig_len + 1);
        assert_eq!(signed_all.signature[sig_len], TapSighashType::All as u8);
        assert_eq!(
            schemes::parse_sighash_type(&signed_all.signature),
            TapSighashType::All
        );

        // Fixed entropy, fixed template: re-signing must be bit-identical
        // (detects non-determinism or template drift).
        let re_signed =
            sign_p2qh_script_path_spend(scheme, &ENTROPY, TapSighashType::Default, 50_000, 40_000)
                .expect("re-sign");
        assert_eq!(re_signed.sighash, signed_default.sighash);
        assert_eq!(re_signed.signature, signed_default.signature);
        assert_ne!(signed_default.sighash, [0u8; 32]);

        // Self-verify both under the enforcer's rules.
        for signed in [&signed_default, &signed_all] {
            let prevout = &signed.funding_tx.output[0];
            let prevouts = Prevouts::All(std::slice::from_ref(prevout));
            let leaf_hash =
                TapLeafHash::from_script(signed.leaf_script.as_script(), LeafVersion::TapScript);
            let ctx = TapscriptVerifyContext {
                sighash: &RefCell::new(SighashCache::new(&signed.signed_spend_tx)),
                input_index: 0,
                prevouts: &prevouts,
                leaf_hash,
                annex: None,
            };
            schemes::verify_overloaded_checksig(&signed.public_key, &signed.signature, &ctx)
                .expect("enforcer verifies its own spend");
        }

        // An All-preimage signature without its 0x01 byte must NOT verify.
        let mut bare = signed_all.signature.clone();
        bare.truncate(sig_len);
        let prevout = &signed_all.funding_tx.output[0];
        let prevouts = Prevouts::All(std::slice::from_ref(prevout));
        let leaf_hash =
            TapLeafHash::from_script(signed_all.leaf_script.as_script(), LeafVersion::TapScript);
        let ctx = TapscriptVerifyContext {
            sighash: &RefCell::new(SighashCache::new(&signed_all.signed_spend_tx)),
            input_index: 0,
            prevouts: &prevouts,
            leaf_hash,
            annex: None,
        };
        assert_eq!(
            schemes::verify_overloaded_checksig(&signed_all.public_key, &bare, &ctx),
            Err(schemes::SchemeError::InvalidSignature(scheme))
        );
    }
}
