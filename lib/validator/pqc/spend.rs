//! P2QH script-path spend validation.

use std::{
    borrow::Borrow,
    cell::{OnceCell, RefCell},
    collections::{HashMap, HashSet},
};

use bitcoin::{
    OutPoint, Script, Transaction, TxOut,
    sighash::{Prevouts, SighashCache},
    taproot::TAPROOT_ANNEX_PREFIX,
};
use thiserror::Error;

use super::{
    leaf_script::{self, LeafScriptError},
    limits::MAX_PQC_SIG_WU_PER_INPUT,
    merkle::{self, MerkleError},
    p2qh_output::{self, P2QH_LEAF_VERSION, P2qhOutputError},
    schemes::{self, SchemeError},
};

/// BIP 341 hash-type bit for ANYONECANPAY.
const ANYONECANPAY_FLAG: u8 = 0x80;

#[derive(Debug, Error)]
pub enum SpendError {
    #[error("P2QH witness has an annex but no leaf script")]
    AnnexWithoutScript,
    #[error("P2QH witness stack is empty")]
    EmptyWitness,
    #[error("P2QH witness stack missing leaf script or control block")]
    IncompleteWitness,
    #[error(transparent)]
    LeafScript(#[from] LeafScriptError),
    #[error(transparent)]
    Merkle(#[from] MerkleError),
    #[error("prevout not available for input {input_index}")]
    MissingPrevout { input_index: usize },
    #[error(transparent)]
    Output(#[from] P2qhOutputError),
    #[error(transparent)]
    Scheme(#[from] SchemeError),
    #[error(
        "P2QH witness signature weight {sig_wu} exceeds maximum ({MAX_PQC_SIG_WU_PER_INPUT} WU)"
    )]
    SignatureWeightExceeded { sig_wu: usize },
    #[error(
        "cannot verify P2QH spend at input {input_index}: a co-input prevout required by the \
         committing sighash is unavailable"
    )]
    UnverifiableSpend { input_index: usize },
}

/// Validate a P2QH script-path spend for a single input, per BIP 360's script
/// validation rules: witness `[stack..., leaf_script, control_block, annex?]`,
/// merkle check of the leaf under the control block's leaf version, then
/// execution of a tapscript (0xc0) leaf at any depth, a single-leaf tree
/// (m = 0) included. A leaf of any other version succeeds on the merkle check
/// alone: BIP 360 reserves those for future soft forks.
///
/// `sighash` is the transaction's sighash cache, shared by all its inputs.
fn validate_input_spend<T: Borrow<TxOut>>(
    tx: &Transaction,
    sighash: &RefCell<SighashCache<&Transaction>>,
    input_index: usize,
    prevout: &TxOut,
    prevouts: &Prevouts<'_, T>,
) -> Result<(), SpendError> {
    let input = tx
        .input
        .get(input_index)
        .ok_or(SpendError::MissingPrevout { input_index })?;
    let mut elements: Vec<&[u8]> = input.witness.iter().collect();
    if elements.len() < 2 {
        return Err(SpendError::IncompleteWitness);
    }
    // An annex is a last element starting 0x50 behind at least two others;
    // with exactly two elements it would leave no leaf script.
    let annex = if elements
        .last()
        .is_some_and(|last| last.first() == Some(&TAPROOT_ANNEX_PREFIX))
    {
        if elements.len() == 2 {
            return Err(SpendError::AnnexWithoutScript);
        }
        elements.pop()
    } else {
        None
    };

    let merkle_root = p2qh_output::validate_p2qh_output(prevout.script_pubkey.as_script())?;
    let control_block_bytes = elements.pop().expect("two elements remain");
    let leaf_script = Script::from_bytes(elements.pop().expect("two elements remain"));
    let (control, leaf_hash) =
        merkle::verify_merkle_path(leaf_script, merkle_root, control_block_bytes)?;
    if control.leaf_version != P2QH_LEAF_VERSION {
        return Ok(());
    }

    // The remaining elements are the initial stack: one signature per site.
    let signatures = elements;
    if signatures.is_empty() {
        return Err(SpendError::EmptyWitness);
    }
    let sig_wu: usize = signatures.iter().map(|sig| sig.len()).sum();
    if sig_wu > MAX_PQC_SIG_WU_PER_INPUT {
        return Err(SpendError::SignatureWeightExceeded { sig_wu });
    }
    let site_pubkeys = leaf_script::validate_witness_sig_count(leaf_script, signatures.len())?;

    let verify_ctx = schemes::TapscriptVerifyContext {
        sighash,
        input_index,
        prevouts,
        leaf_hash,
        annex,
    };
    for (pubkey, signature) in site_pubkeys.iter().zip(signatures) {
        schemes::verify_overloaded_checksig(pubkey, signature, &verify_ctx)?;
    }
    Ok(())
}

/// [`validate_input_spend`] for one input on its own.
#[cfg(test)]
pub(crate) fn validate_p2qh_input_spend<T: Borrow<TxOut>>(
    tx: &Transaction,
    input_index: usize,
    prevout: &TxOut,
    prevouts: &Prevouts<'_, T>,
) -> Result<(), SpendError> {
    let sighash = RefCell::new(SighashCache::new(tx));
    validate_input_spend(tx, &sighash, input_index, prevout, prevouts)
}

/// Whether every signature on `witness`'s initial stack (all but the leaf,
/// the control block and any annex) carries an ANYONECANPAY hash type.
fn signatures_all_anyonecanpay(witness: &bitcoin::Witness) -> bool {
    let mut elements: Vec<&[u8]> = witness.iter().collect();
    if elements.len() > 2
        && elements
            .last()
            .is_some_and(|last| last.first() == Some(&TAPROOT_ANNEX_PREFIX))
    {
        elements.pop();
    }
    let Some(signatures) = elements.len().checked_sub(2).map(|n| &elements[..n]) else {
        return false;
    };
    !signatures.is_empty()
        && signatures
            .iter()
            .all(|signature| schemes::parse_sighash_type(signature) as u8 & ANYONECANPAY_FLAG != 0)
}

/// Validate all P2QH-related rules for `tx` using `available_prevouts`.
///
/// Inputs whose prevout is not present in `available_prevouts` are skipped (e.g.
/// spends of confirmed non-P2QH UTXOs from earlier blocks). When
/// `chain_p2qh_utxos` is provided (block connect), a non-empty witness spend of a
/// known chain P2QH UTXO without an available prevout is rejected. The same
/// applies to outpoints already spent as P2QH earlier in the same block
/// (`spent_p2qh_in_block`).
pub fn validate_transaction_spends(
    tx: &Transaction,
    available_prevouts: &HashMap<OutPoint, TxOut>,
    chain_p2qh_utxos: Option<&HashMap<OutPoint, TxOut>>,
    spent_p2qh_in_block: Option<&HashSet<OutPoint>>,
) -> Result<(), SpendError> {
    // Built once per transaction and shared by every P2QH input in it.
    let sighash = RefCell::new(SighashCache::new(tx));
    let all_prevouts: OnceCell<Option<Vec<TxOut>>> = OnceCell::new();
    for (input_index, input) in tx.input.iter().enumerate() {
        let prevout = match available_prevouts.get(&input.previous_output) {
            Some(prevout) => prevout,
            None => {
                if !input.witness.is_empty()
                    && (chain_p2qh_utxos
                        .is_some_and(|chain| chain.contains_key(&input.previous_output))
                        || spent_p2qh_in_block
                            .is_some_and(|spent| spent.contains(&input.previous_output)))
                {
                    return Err(SpendError::MissingPrevout { input_index });
                }
                continue;
            }
        };
        if !p2qh_output::is_p2qh_script(prevout.script_pubkey.as_script()) {
            continue;
        }
        if input.witness.is_empty() {
            return Err(SpendError::EmptyWitness);
        }

        let all = all_prevouts.get_or_init(|| {
            tx.input
                .iter()
                .map(|input| available_prevouts.get(&input.previous_output).cloned())
                .collect()
        });
        // This input spends a P2QH output with a non-empty witness, so it MUST
        // be verified. Each signature in it picks its own hash type, and
        // `Prevouts::All` serves ANYONECANPAY and committing ones alike. Without
        // every prevout only an all-ANYONECANPAY input can be checked; any
        // other must fail closed, or pairing a victim P2QH input with an
        // untracked co-input would bypass the signature check. At block
        // connect every co-input is fetched, so that is a gap in the
        // enforcer's view, not a bad block.
        let prevouts = match all.as_deref() {
            Some(all) => Prevouts::All(all),
            None if signatures_all_anyonecanpay(&input.witness) => {
                Prevouts::One(input_index, prevout.clone())
            }
            None => return Err(SpendError::UnverifiableSpend { input_index }),
        };
        validate_input_spend(tx, &sighash, input_index, prevout, &prevouts)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use bitcoin::{
        Amount, ScriptBuf, TxIn, Txid, Witness,
        blockdata::opcodes::all::{
            OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY, OP_CHECKSIG, OP_CHECKSIGADD,
            OP_CHECKSIGVERIFY,
        },
        hashes::Hash as _,
        sighash::{Prevouts, SighashCache, TapSighashType},
        taproot::{LeafVersion, TapLeafHash, TapNodeHash},
    };

    use super::{
        super::{
            leaf_script::test_leaves::{multisig_2of2_leaf, single_sig_leaf},
            merkle::tap_leaf_hash,
            pq::{self, PqKeyPair, PqScheme},
            signer::{
                append_sighash, p2qh_control_block, p2qh_merkle_root, p2qh_script_pubkey,
                sign_p2qh_script_path_spend,
            },
        },
        *,
    };

    fn prevouts_of(prevout: &TxOut) -> Prevouts<'_, TxOut> {
        Prevouts::All(std::slice::from_ref(prevout))
    }

    /// A deterministic ML-DSA-44 key pair.
    fn test_keypair(seed: u8) -> PqKeyPair {
        pq::keypair_from_entropy(PqScheme::MlDsa44, &[seed; 128]).unwrap()
    }

    fn test_sign(keypair: &PqKeyPair, message: &[u8; 32]) -> Vec<u8> {
        pq::sign(keypair.scheme, &keypair.secret_key, message).unwrap()
    }

    fn p2qh_prevout(merkle_root: [u8; 32]) -> TxOut {
        TxOut {
            value: Amount::from_sat(50_000),
            script_pubkey: p2qh_script_pubkey(merkle_root),
        }
    }

    /// An outpoint for a test's P2QH prevout.
    fn funding_outpoint() -> OutPoint {
        OutPoint {
            txid: Txid::from_byte_array([0x42; 32]),
            vout: 0,
        }
    }

    /// A transaction of `inputs` inputs with empty witnesses and no outputs.
    fn spend_tx(inputs: usize) -> Transaction {
        Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::locktime::absolute::LockTime::ZERO,
            input: vec![TxIn::default(); inputs],
            output: vec![],
        }
    }

    fn tx_spending_with(witness: Witness) -> Transaction {
        let mut tx = spend_tx(1);
        tx.input[0].witness = witness;
        tx
    }

    /// One input and two outputs, so `SIGHASH_NONE` and `SIGHASH_SINGLE` have
    /// outputs to leave out.
    fn two_output_tx() -> Transaction {
        let mut tx = spend_tx(1);
        tx.output = [40_000, 20_000]
            .map(|sats| TxOut {
                value: Amount::from_sat(sats),
                script_pubkey: ScriptBuf::new(),
            })
            .to_vec();
        tx
    }

    fn leaf_hash_of(leaf_script: &ScriptBuf) -> TapLeafHash {
        TapLeafHash::from_script(leaf_script.as_script(), LeafVersion::TapScript)
    }

    /// The witness spending `leaf_script`, in the wallet's two-leaf tree, at
    /// `input_index` of `tx`: a signature by each of `keypairs` under
    /// `sighash_type`, then the leaf and its control block.
    fn witness_for<T: Borrow<TxOut>>(
        tx: &Transaction,
        input_index: usize,
        prevouts: &Prevouts<'_, T>,
        leaf_script: &ScriptBuf,
        keypairs: &[&PqKeyPair],
        sighash_type: TapSighashType,
    ) -> Witness {
        let sighash = SighashCache::new(tx)
            .taproot_script_spend_signature_hash(
                input_index,
                prevouts,
                leaf_hash_of(leaf_script),
                sighash_type,
            )
            .expect("sighash");
        let mut witness = Witness::new();
        for keypair in keypairs {
            let signature = test_sign(keypair, sighash.as_byte_array());
            witness.push(append_sighash(signature, sighash_type));
        }
        witness.push(leaf_script.as_bytes());
        witness.push(p2qh_control_block());
        witness
    }

    /// Sign input 0 of `tx` as a spend of `leaf_script`'s P2QH output with
    /// `keypairs` under `sighash_type`, and validate the spend.
    fn spend_with(
        leaf_script: &ScriptBuf,
        keypairs: &[&PqKeyPair],
        sighash_type: TapSighashType,
        mut tx: Transaction,
    ) -> Result<(), SpendError> {
        let prevout = p2qh_prevout(p2qh_merkle_root(leaf_script));
        let prevouts = prevouts_of(&prevout);
        tx.input[0].witness = witness_for(&tx, 0, &prevouts, leaf_script, keypairs, sighash_type);
        validate_p2qh_input_spend(&tx, 0, &prevout, &prevouts)
    }

    #[test]
    fn skips_inputs_without_prevout_in_map() {
        // Not in the map, so not known to be P2QH: skipped, not rejected.
        let mut spend = spend_tx(1);
        spend.input[0].previous_output = funding_outpoint();
        validate_transaction_spends(&spend, &HashMap::new(), None, None).unwrap();
    }

    #[test]
    fn single_sig_leaves_roundtrip() {
        let keypair = test_keypair(0x11);
        for opcode in [OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKSIGADD] {
            let leaf_script = single_sig_leaf(&keypair.public_key, opcode);
            spend_with(
                &leaf_script,
                &[&keypair],
                TapSighashType::Default,
                spend_tx(1),
            )
            .unwrap_or_else(|err| panic!("{opcode}: {err}"));
        }
    }

    #[test]
    fn multisig_leaves_roundtrip() {
        let keypair1 = test_keypair(0x11);
        let keypair2 = test_keypair(0x22);
        for opcode in [OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY] {
            let leaf_script =
                multisig_2of2_leaf(&keypair1.public_key, &keypair2.public_key, opcode);
            spend_with(
                &leaf_script,
                &[&keypair1, &keypair2],
                TapSighashType::Default,
                spend_tx(1),
            )
            .unwrap_or_else(|err| panic!("{opcode}: {err}"));
        }
    }

    #[test]
    fn sighash_none_roundtrip() {
        let keypair = test_keypair(0x11);
        let leaf_script = single_sig_leaf(&keypair.public_key, OP_CHECKSIG);
        spend_with(
            &leaf_script,
            &[&keypair],
            TapSighashType::None,
            two_output_tx(),
        )
        .expect("SIGHASH_NONE P2QH spend");
    }

    #[test]
    fn slh_single_plus_anyonecanpay_roundtrip() {
        let keypair =
            pq::keypair_from_entropy(PqScheme::SlhDsaSha2_128s, &[0x7D; 128]).expect("SLH");
        let leaf_script = single_sig_leaf(&keypair.public_key, OP_CHECKSIG);
        spend_with(
            &leaf_script,
            &[&keypair],
            TapSighashType::SinglePlusAnyoneCanPay,
            two_output_tx(),
        )
        .expect("SLH SIGHASH_SINGLE|ACP P2QH spend");
    }

    /// Each signature picks its own hash type: an ANYONECANPAY signature
    /// first and a committing one after verify in either order.
    #[test]
    fn mixed_sighash_types_verify_in_any_order() {
        let keypair1 = test_keypair(0x11);
        let keypair2 = test_keypair(0x22);
        let leaf_script =
            multisig_2of2_leaf(&keypair1.public_key, &keypair2.public_key, OP_CHECKMULTISIG);
        let prevout = p2qh_prevout(p2qh_merkle_root(&leaf_script));
        let funding = funding_outpoint();
        let types = [TapSighashType::AllPlusAnyoneCanPay, TapSighashType::Default];
        for (first, second) in [(types[0], types[1]), (types[1], types[0])] {
            let mut tx = spend_tx(1);
            tx.input[0].previous_output = funding;
            let sign = |keypair: &PqKeyPair, sighash_type| {
                let msg = SighashCache::new(&tx)
                    .taproot_script_spend_signature_hash(
                        0,
                        &prevouts_of(&prevout),
                        leaf_hash_of(&leaf_script),
                        sighash_type,
                    )
                    .expect("sighash");
                append_sighash(test_sign(keypair, msg.as_byte_array()), sighash_type)
            };
            let mut witness = Witness::new();
            witness.push(sign(&keypair1, first));
            witness.push(sign(&keypair2, second));
            witness.push(leaf_script.as_bytes());
            witness.push(p2qh_control_block());
            tx.input[0].witness = witness;
            let available = HashMap::from([(funding, prevout.clone())]);
            validate_transaction_spends(&tx, &available, None, None)
                .unwrap_or_else(|err| panic!("{first:?} then {second:?}: {err}"));
        }
    }

    /// BIP 360 (draft 0.13.0): a single-leaf (depth-zero) tree executes its
    /// leaf like any other. The root is the bare TapLeaf hash and the control
    /// block is the one byte `0xc1`; the leaf must still match the grammar and
    /// its signatures must verify.
    #[test]
    fn depth_zero_tree_executes_its_leaf() {
        let keypair = test_keypair(0x11);
        let leaf_script = single_sig_leaf(&keypair.public_key, OP_CHECKSIG);
        let root = tap_leaf_hash(0xc0, leaf_script.as_script()).to_byte_array();
        let prevout = p2qh_prevout(root);
        let prevouts = prevouts_of(&prevout);

        // Signed: valid.
        let mut tx = spend_tx(1);
        let sighash = SighashCache::new(&tx)
            .taproot_script_spend_signature_hash(
                0,
                &prevouts,
                leaf_hash_of(&leaf_script),
                TapSighashType::Default,
            )
            .expect("sighash");
        let mut witness = Witness::new();
        witness.push(test_sign(&keypair, sighash.as_byte_array()));
        witness.push(leaf_script.as_bytes());
        witness.push([0xc1]);
        tx.input[0].witness = witness;
        validate_p2qh_input_spend(&tx, 0, &prevout, &prevouts)
            .expect("a signed depth-zero spend is valid");

        // The merkle check still applies.
        let other = p2qh_prevout([0x77; 32]);
        assert!(matches!(
            validate_p2qh_input_spend(&tx, 0, &other, &prevouts_of(&other)),
            Err(SpendError::Merkle(MerkleError::MerkleRootMismatch))
        ));

        // Unsigned: the leaf is executed, so the spend is not anyone's.
        let mut witness = Witness::new();
        witness.push(leaf_script.as_bytes());
        witness.push([0xc1]);
        let tx = tx_spending_with(witness);
        assert!(matches!(
            validate_p2qh_input_spend(&tx, 0, &prevout, &prevouts),
            Err(SpendError::EmptyWitness)
        ));

        // A leaf outside the grammar is unspendable at depth zero too.
        let op_return = ScriptBuf::from_bytes(vec![0x6a]);
        let prevout = p2qh_prevout(tap_leaf_hash(0xc0, op_return.as_script()).to_byte_array());
        let mut witness = Witness::new();
        witness.push([0u8; 64]);
        witness.push(op_return.as_bytes());
        witness.push([0xc1]);
        let tx = tx_spending_with(witness);
        assert!(matches!(
            validate_p2qh_input_spend(&tx, 0, &prevout, &prevouts_of(&prevout)),
            Err(SpendError::LeafScript(_))
        ));
    }

    /// BIP 360: a leaf version other than tapscript's succeeds without
    /// execution, under the root that commits to that version.
    #[test]
    fn future_leaf_version_succeeds_without_execution() {
        let leaf_script = ScriptBuf::from_bytes(vec![0x6a]);
        let sibling = [0xab; 32];
        let root = TapNodeHash::from_node_hashes(
            tap_leaf_hash(0xc2, leaf_script.as_script()).into(),
            TapNodeHash::from_byte_array(sibling),
        )
        .to_byte_array();
        let prevout = p2qh_prevout(root);

        let mut control = vec![0xc3];
        control.extend_from_slice(&sibling);
        let mut witness = Witness::new();
        witness.push(leaf_script.as_bytes());
        witness.push(&control);
        let tx = tx_spending_with(witness);
        validate_p2qh_input_spend(&tx, 0, &prevout, &prevouts_of(&prevout))
            .expect("a future leaf version passes on the merkle check alone");

        // Claiming the tapscript version for the same leaf does not match.
        let mut control = vec![0xc1];
        control.extend_from_slice(&sibling);
        let mut witness = Witness::new();
        witness.push(leaf_script.as_bytes());
        witness.push(&control);
        let tx = tx_spending_with(witness);
        assert!(matches!(
            validate_p2qh_input_spend(&tx, 0, &prevout, &prevouts_of(&prevout)),
            Err(SpendError::Merkle(MerkleError::MerkleRootMismatch))
        ));
    }

    #[test]
    fn two_element_witness_with_annex_prefix_fails() {
        let leaf_script = single_sig_leaf(&[0x42; 32], OP_CHECKSIG);
        let prevout = p2qh_prevout(p2qh_merkle_root(&leaf_script));
        let mut witness = Witness::new();
        witness.push(leaf_script.as_bytes());
        witness.push([0x50, 0x01]);
        let tx = tx_spending_with(witness);
        assert!(matches!(
            validate_p2qh_input_spend(&tx, 0, &prevout, &prevouts_of(&prevout)),
            Err(SpendError::AnnexWithoutScript)
        ));
    }

    /// The annex is stripped before the stack is read, and the signature
    /// commits to it.
    #[test]
    fn annex_is_covered_by_the_sighash() {
        let keypair = test_keypair(0x11);
        let leaf_script = single_sig_leaf(&keypair.public_key, OP_CHECKSIG);
        let prevout = p2qh_prevout(p2qh_merkle_root(&leaf_script));
        let annex = vec![0x50, 0xde, 0xad];

        let mut tx = spend_tx(1);
        let msg = SighashCache::new(&tx)
            .taproot_signature_hash(
                0,
                &prevouts_of(&prevout),
                Some(bitcoin::sighash::Annex::new(&annex).unwrap()),
                Some((leaf_hash_of(&leaf_script), 0xFFFF_FFFF)),
                TapSighashType::Default,
            )
            .expect("sighash");
        let sig = test_sign(&keypair, msg.as_byte_array());

        let mut witness = Witness::new();
        witness.push(&sig);
        witness.push(leaf_script.as_bytes());
        witness.push(p2qh_control_block());
        witness.push(&annex);
        tx.input[0].witness = witness;
        validate_p2qh_input_spend(&tx, 0, &prevout, &prevouts_of(&prevout))
            .expect("spend with an annex");

        // The same signature without its annex commits to a different message.
        let mut witness = Witness::new();
        witness.push(&sig);
        witness.push(leaf_script.as_bytes());
        witness.push(p2qh_control_block());
        tx.input[0].witness = witness;
        assert!(matches!(
            validate_p2qh_input_spend(&tx, 0, &prevout, &prevouts_of(&prevout)),
            Err(SpendError::Scheme(SchemeError::InvalidSignature(
                PqScheme::MlDsa44
            )))
        ));
    }

    /// The signature weight cap guards the executed path only: the stack
    /// elements of a spend under a future leaf version are not signatures.
    #[test]
    fn signature_weight_cap_applies_only_to_executed_leaves() {
        let leaf_script = ScriptBuf::from_bytes(vec![0x6a]);
        let sibling = [0xab; 32];
        let root = TapNodeHash::from_node_hashes(
            tap_leaf_hash(0xc2, leaf_script.as_script()).into(),
            TapNodeHash::from_byte_array(sibling),
        )
        .to_byte_array();
        let prevout = p2qh_prevout(root);
        let mut control = vec![0xc3];
        control.extend_from_slice(&sibling);
        let mut witness = Witness::new();
        witness.push(vec![0u8; 2 * MAX_PQC_SIG_WU_PER_INPUT]);
        witness.push(leaf_script.as_bytes());
        witness.push(&control);
        let tx = tx_spending_with(witness);
        validate_p2qh_input_spend(&tx, 0, &prevout, &prevouts_of(&prevout))
            .expect("not an executed leaf");
    }

    #[test]
    fn rejects_signature_weight_over_limit() {
        let leaf_script = single_sig_leaf(&test_keypair(0x11).public_key, OP_CHECKSIG);
        let prevout = p2qh_prevout(p2qh_merkle_root(&leaf_script));

        let mut witness = Witness::new();
        witness.push(vec![0u8; MAX_PQC_SIG_WU_PER_INPUT + 1]);
        witness.push(leaf_script.as_bytes());
        witness.push(p2qh_control_block());
        let tx = tx_spending_with(witness);

        let err = validate_p2qh_input_spend(&tx, 0, &prevout, &prevouts_of(&prevout)).unwrap_err();
        assert!(matches!(err, SpendError::SignatureWeightExceeded { .. }));
    }

    #[test]
    fn second_input_p2qh_spend_with_anyonecanpay_sighash() {
        let keypair = test_keypair(0x11);
        let leaf_script = single_sig_leaf(&keypair.public_key, OP_CHECKSIG);
        let prevout = p2qh_prevout(p2qh_merkle_root(&leaf_script));
        let prevouts = Prevouts::One(1, &prevout);

        let mut tx = spend_tx(2);
        tx.input[1].witness = witness_for(
            &tx,
            1,
            &prevouts,
            &leaf_script,
            &[&keypair],
            TapSighashType::AllPlusAnyoneCanPay,
        );

        validate_p2qh_input_spend(&tx, 1, &prevout, &prevouts)
            .expect("input 1 P2QH spend with ACP sighash");
    }

    #[test]
    fn validate_transaction_spends_skips_external_input_validates_intra_block_p2qh_acp() {
        let keypair = test_keypair(0x11);
        let leaf_script = single_sig_leaf(&keypair.public_key, OP_CHECKSIG);
        let prevout = p2qh_prevout(p2qh_merkle_root(&leaf_script));

        // input 0: an untracked co-input. input 1: the P2QH spend.
        let mut tx = spend_tx(2);
        tx.input[1].previous_output = funding_outpoint();
        tx.input[1].witness = witness_for(
            &tx,
            1,
            &Prevouts::One(1, &prevout),
            &leaf_script,
            &[&keypair],
            TapSighashType::AllPlusAnyoneCanPay,
        );

        let available_prevouts = HashMap::from([(funding_outpoint(), prevout)]);
        validate_transaction_spends(&tx, &available_prevouts, None, None)
            .expect("input 1 P2QH spend via validate_transaction_spends");
    }

    /// A P2QH input paired with an untracked (non-P2QH) co-input under a
    /// committing (non-ANYONECANPAY) sighash must be REJECTED, not skipped.
    /// Otherwise an attacker bypasses the signature check entirely by pairing a
    /// victim P2QH input with any co-input whose prevout the enforcer does not
    /// track.
    #[test]
    fn validate_transaction_spends_rejects_p2qh_with_untracked_non_acp_coinput() {
        let leaf_script = single_sig_leaf(&test_keypair(0x11).public_key, OP_CHECKSIG);
        let prevout = p2qh_prevout(p2qh_merkle_root(&leaf_script));

        // Any witness: the spend is rejected before it is checked.
        let mut witness = Witness::new();
        witness.push(append_sighash(vec![0u8; 64], TapSighashType::All));
        witness.push(leaf_script.as_bytes());
        witness.push(p2qh_control_block());

        // input 0: victim P2QH UTXO (tracked). input 1: attacker's untracked co-input.
        let mut tx = spend_tx(2);
        tx.input[0].previous_output = funding_outpoint();
        tx.input[0].witness = witness;

        let available_prevouts = HashMap::from([(funding_outpoint(), prevout)]);
        let err = validate_transaction_spends(&tx, &available_prevouts, None, None)
            .expect_err("multi-input P2QH spend with an untracked co-input must be rejected");
        assert!(
            matches!(err, SpendError::UnverifiableSpend { input_index: 0 }),
            "expected UnverifiableSpend at input 0, got {err:?}"
        );
    }

    /// What the signer builds validates, for a lattice and a hash-based scheme
    /// and for a non-default sighash type.
    #[test]
    fn p2qh_signer_roundtrip() {
        for (scheme, seed, sighash_type) in [
            (PqScheme::MlDsa44, 0x22, TapSighashType::Default),
            (PqScheme::SlhDsaSha2_128s, 0x42, TapSighashType::Default),
            (PqScheme::SlhDsaSha2_128s, 0x42, TapSighashType::None),
        ] {
            let signed =
                sign_p2qh_script_path_spend(scheme, &[seed; 128], sighash_type, 50_000, 40_000)
                    .expect("sign");
            let funding_outpoint = OutPoint {
                txid: signed.funding_tx.compute_txid(),
                vout: 0,
            };
            let available =
                HashMap::from([(funding_outpoint, signed.funding_tx.output[0].clone())]);
            validate_transaction_spends(&signed.signed_spend_tx, &available, None, None)
                .unwrap_or_else(|err| panic!("{scheme} {sighash_type:?}: {err}"));
        }
    }
}
