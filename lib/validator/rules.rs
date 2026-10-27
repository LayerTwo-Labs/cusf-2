//! The BIP360+ rule set: one orchestrator over two independent rule groups.
//!
//! * **P2QH** (BIP 360, witness v2, post-quantum signatures) — [`pqc`].
//! * **Tapscript opcodes** (OP_CAT, OP_CHECKTEMPLATEVERIFY, OP_VAULT,
//!   OP_VAULT_RECOVER in Taproot v1 leaves) — [`tapscript`].
//!
//! Both groups share one set of [`RuleParams`] and the same resolved-prevout
//! view of a block, and nothing else: each is called side by side and reports
//! its own [`RuleError`] variant, so a rejection names the rule group that
//! fired.

use std::collections::{HashMap, HashSet};

use bitcoin::{Block, OutPoint, Transaction, TxOut, Txid};
use thiserror::Error;

pub use crate::validator::tapscript::ValidationMode;
use crate::validator::{
    pqc::{
        p2qh_output, p2qh_utxo,
        spend::{self, SpendError},
    },
    rule_params::RuleParams,
    tapscript::{self, TapscriptError},
};

#[derive(Debug, Error)]
pub enum RuleError {
    #[error("BIP 360 P2QH validation failed for tx {txid}: {source}")]
    P2qh {
        txid: Txid,
        #[source]
        source: SpendError,
    },
    #[error("BIP360+ tapscript validation failed for tx {txid}: {source}")]
    Tapscript {
        txid: Txid,
        #[source]
        source: TapscriptError,
    },
}

/// Validate every BIP360+ rule for a single transaction: the P2QH spend rules,
/// then the tapscript opcode rules. `available_prevouts` is the resolved
/// prevout view (chain P2QH set + same-block outputs + prefetched external
/// prevouts) both groups read; a group needing a prevout that is absent fails
/// closed. `mode` is the BIP119 consensus/policy treatment of a malformed
/// CTV argument: block-connect uses `Consensus`, admission and submission
/// `Policy`.
pub fn validate_transaction(
    tx: &Transaction,
    height: u32,
    params: RuleParams,
    available_prevouts: &HashMap<OutPoint, TxOut>,
    chain_p2qh_utxos: Option<&HashMap<OutPoint, TxOut>>,
    spent_p2qh_in_block: Option<&HashSet<OutPoint>>,
    mode: ValidationMode,
) -> Result<(), RuleError> {
    if !params.is_active(height) {
        return Ok(());
    }
    spend::validate_transaction_spends(
        tx,
        available_prevouts,
        chain_p2qh_utxos,
        spent_p2qh_in_block,
    )
    .map_err(|source| RuleError::P2qh {
        txid: tx.compute_txid(),
        source,
    })?;
    tapscript::enforce_transaction(
        tx,
        available_prevouts,
        params.replay_protection_lock_time,
        mode,
    )
    .map_err(|source| RuleError::Tapscript {
        txid: tx.compute_txid(),
        source,
    })
}

/// Validate the BIP360+ rules for all non-coinbase transactions in a block
/// (dry run: no UTXO diff).
///
/// `chain_p2qh_utxos` holds confirmed P2QH outputs from prior blocks. Outputs
/// from earlier transactions in the same block are merged incrementally so
/// intra-block and cross-block spends are both validated.
///
/// Incremental map updates use [`p2qh_utxo::apply_tx_to_validation_available`]
/// rather than [`p2qh_utxo::apply_tx_to_available`]: validation must insert
/// **all** same-block outputs into the working set for `Prevouts::All` sighash,
/// while diff computation tracks P2QH-only creates/spends.
pub fn validate_block_transactions(
    block: &Block,
    height: u32,
    params: RuleParams,
    chain_p2qh_utxos: &HashMap<OutPoint, TxOut>,
) -> Result<(), RuleError> {
    if !params.is_active(height) {
        return Ok(());
    }
    let mut available_prevouts = chain_p2qh_utxos.clone();
    let mut spent_p2qh_in_block = HashSet::new();
    seed_coinbase_outputs(block, &mut available_prevouts);
    for tx in block.txdata.iter().skip(1) {
        validate_transaction(
            tx,
            height,
            params,
            &available_prevouts,
            Some(chain_p2qh_utxos),
            Some(&spent_p2qh_in_block),
            ValidationMode::Consensus,
        )?;
        p2qh_utxo::apply_tx_to_validation_available(
            tx,
            &mut available_prevouts,
            &mut HashMap::new(),
            &mut HashMap::new(),
            &mut spent_p2qh_in_block,
        );
    }
    Ok(())
}

/// Validate the BIP360+ rules for a mempool transaction.
///
/// No parent prevouts are available at mempool admission (the mempool crate's
/// `accept_tx` carries none), so the P2QH spend checks, which need prevouts,
/// cannot run here; neither can tapscript leaves with signature or OP_VAULT
/// opcodes, which fail closed. OP_CAT / OP_CHECKTEMPLATEVERIFY / timelock
/// leaves still execute. Stock Core relays none of these spends anyway: they
/// are built and queued by the wallet or submitted to the block producer, and
/// block-connect is the authoritative validator.
pub fn validate_mempool_transaction(
    tx: &Transaction,
    height: u32,
    params: RuleParams,
) -> Result<(), RuleError> {
    validate_transaction(
        tx,
        height,
        params,
        &HashMap::new(),
        None,
        None,
        ValidationMode::Policy,
    )
}

fn seed_coinbase_outputs(block: &Block, available: &mut HashMap<OutPoint, TxOut>) {
    let Some(coinbase) = block.txdata.first() else {
        return;
    };
    let txid = coinbase.compute_txid();
    for (vout, output) in coinbase.output.iter().enumerate() {
        available.insert(
            OutPoint {
                txid,
                vout: vout as u32,
            },
            output.clone(),
        );
    }
}

fn seed_coinbase_p2qh_diff(
    block: &Block,
    available: &mut HashMap<OutPoint, TxOut>,
    created: &mut HashMap<OutPoint, TxOut>,
) {
    let Some(coinbase) = block.txdata.first() else {
        return;
    };
    let txid = coinbase.compute_txid();
    for (vout, output) in coinbase.output.iter().enumerate() {
        let outpoint = OutPoint {
            txid,
            vout: vout as u32,
        };
        available.insert(outpoint, output.clone());
        if p2qh_output::is_p2qh_script(output.script_pubkey.as_script()) {
            created.insert(outpoint, output.clone());
        }
    }
}

/// Validate a block's BIP360+ rules and return the P2QH UTXO diff to persist
/// on connect.
///
/// P2QH UTXO diff indexing runs even when BIP 360 validation is inactive at
/// `height`, so pre-activation blocks still populate the persistent set and
/// cross-block spends are available once activation height is reached.
pub fn validate_and_diff_block_transactions(
    block: &Block,
    height: u32,
    params: RuleParams,
    chain_p2qh_utxos: &HashMap<OutPoint, TxOut>,
    extra_prevouts: &HashMap<OutPoint, TxOut>,
) -> Result<p2qh_utxo::P2qhUtxoBlockDiff, RuleError> {
    if !params.is_active(height) {
        return Ok(p2qh_utxo::compute_block_diff(block, chain_p2qh_utxos));
    }

    let mut available_prevouts = chain_p2qh_utxos.clone();
    let mut spent = HashMap::new();
    let mut created = HashMap::new();
    let mut spent_p2qh_in_block = HashSet::new();
    seed_coinbase_p2qh_diff(block, &mut available_prevouts, &mut created);
    // Prevouts resolved out-of-band from bitcoind (e.g. a multi-input P2QH
    // spend's non-P2QH co-input from a prior block, or a Taproot-v1 vault
    // input). Fill-only: the local chain/same-block view is authoritative, so
    // never override an entry it already provides.
    for (outpoint, txout) in extra_prevouts {
        available_prevouts
            .entry(*outpoint)
            .or_insert_with(|| txout.clone());
    }

    for tx in block.txdata.iter().skip(1) {
        validate_transaction(
            tx,
            height,
            params,
            &available_prevouts,
            Some(chain_p2qh_utxos),
            Some(&spent_p2qh_in_block),
            ValidationMode::Consensus,
        )?;
        p2qh_utxo::apply_tx_to_validation_available(
            tx,
            &mut available_prevouts,
            &mut spent,
            &mut created,
            &mut spent_p2qh_in_block,
        );
    }

    Ok(p2qh_utxo::P2qhUtxoBlockDiff { spent, created })
}

#[cfg(test)]
mod tests {
    use bitcoin::{
        Amount, OutPoint, ScriptBuf, TxIn, TxOut, Txid, Witness, hashes::Hash as _,
        sighash::TapSighashType, transaction::Version,
    };

    use super::*;
    use crate::validator::{
        pqc::{
            pq::PqScheme,
            signer::{SignedP2qhSpend, p2qh_script_pubkey, sign_p2qh_script_path_spend},
        },
        test_utils::test_block_header,
    };

    fn p2qh_output_script() -> bitcoin::ScriptBuf {
        // 0x52 OP_2, 0x20 push 32, then 32 zero bytes
        let mut bytes = vec![0x52, 0x20];
        bytes.extend_from_slice(&[0u8; 32]);
        bitcoin::ScriptBuf::from_bytes(bytes)
    }

    #[test]
    fn inactive_height_skips_validation() {
        let tx = Transaction {
            version: Version::TWO,
            lock_time: bitcoin::locktime::absolute::LockTime::ZERO,
            input: vec![],
            output: vec![TxOut {
                value: Amount::from_sat(1000),
                script_pubkey: p2qh_output_script(),
            }],
        };
        let result = validate_transaction(
            &tx,
            0,
            RuleParams::active_from(1),
            &HashMap::new(),
            None,
            None,
            ValidationMode::Consensus,
        );
        assert!(result.is_ok());
    }

    fn tx_spending(input: Vec<TxIn>) -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: bitcoin::locktime::absolute::LockTime::ZERO,
            input,
            output: vec![],
        }
    }

    /// A block of an empty coinbase followed by `txs`.
    fn block_of(txs: Vec<Transaction>) -> Block {
        Block {
            header: test_block_header(bitcoin::BlockHash::all_zeros()),
            txdata: std::iter::once(tx_spending(vec![])).chain(txs).collect(),
        }
    }

    /// A signed ML-DSA-44 spend of a synthetic P2QH output, and a chain P2QH
    /// UTXO set holding that output.
    fn signed_spend(seed: u8) -> (SignedP2qhSpend, HashMap<OutPoint, TxOut>) {
        let signed = sign_p2qh_script_path_spend(
            PqScheme::MlDsa44,
            &[seed; 128],
            TapSighashType::All,
            50_000,
            40_000,
        )
        .expect("sign");
        let funding_outpoint = OutPoint {
            txid: signed.funding_tx.compute_txid(),
            vout: 0,
        };
        let chain_utxos = HashMap::from([(funding_outpoint, signed.funding_tx.output[0].clone())]);
        (signed, chain_utxos)
    }

    /// Validate, at `height`, a transaction spending an output of
    /// `script_pubkey` with an empty witness, the prevout being available.
    fn validate_empty_witness_spend(
        script_pubkey: ScriptBuf,
        height: u32,
        params: RuleParams,
    ) -> Result<(), RuleError> {
        let outpoint = OutPoint {
            txid: Txid::from_byte_array([0x11; 32]),
            vout: 0,
        };
        let prevout = TxOut {
            value: Amount::from_sat(1000),
            script_pubkey,
        };
        let tx = tx_spending(vec![TxIn {
            previous_output: outpoint,
            ..TxIn::default()
        }]);
        validate_transaction(
            &tx,
            height,
            params,
            &HashMap::from([(outpoint, prevout)]),
            None,
            None,
            ValidationMode::Consensus,
        )
    }

    /// A P2QH spend without a witness is rejected from the activation height
    /// on, and not judged below it.
    #[test]
    fn rules_apply_from_the_activation_height() {
        let params = RuleParams::active_from(1);
        validate_empty_witness_spend(p2qh_script_pubkey([0; 32]), 0, params)
            .expect("inactive below the activation height");
        assert!(matches!(
            validate_empty_witness_spend(p2qh_script_pubkey([0; 32]), 1, params),
            Err(RuleError::P2qh {
                source: SpendError::EmptyWitness,
                ..
            })
        ));
    }

    /// 33 bytes of `OP_2 PUSH32 ..` are not a P2QH output, so the spend that
    /// [`rules_apply_from_the_activation_height`] sees rejected passes here.
    #[test]
    fn truncated_v2_program_is_not_treated_as_p2qh() {
        let truncated = p2qh_script_pubkey([1; 32]).as_bytes()[..33].to_vec();
        validate_empty_witness_spend(
            ScriptBuf::from_bytes(truncated),
            1,
            RuleParams::active_from(0),
        )
        .expect("not a P2QH spend");
    }

    #[test]
    fn cross_block_p2qh_spend_rejects_bad_signature() {
        let (signed, chain_utxos) = signed_spend(0x44);

        let mut bad_spend = signed.signed_spend_tx;
        let witness = &bad_spend.input[0].witness;
        let mut bad_sig = witness[0].to_vec();
        bad_sig[0] ^= 0x01;
        let mut bad_witness = Witness::new();
        bad_witness.push(bad_sig);
        bad_witness.push(&witness[1]);
        bad_witness.push(&witness[2]);
        bad_spend.input[0].witness = bad_witness;

        let err = validate_block_transactions(
            &block_of(vec![bad_spend]),
            0,
            RuleParams::active_from(0),
            &chain_utxos,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            RuleError::P2qh {
                source: SpendError::Scheme(_),
                ..
            }
        ));
    }

    #[test]
    fn cross_block_p2qh_spend_is_validated_against_chain_utxos() {
        let (signed, chain_utxos) = signed_spend(0x55);
        let spend_block = block_of(vec![signed.signed_spend_tx]);

        // Without chain UTXOs the prevout is unknown, so the spend is skipped.
        validate_block_transactions(&spend_block, 0, RuleParams::active_from(0), &HashMap::new())
            .expect("skipped without chain map");

        // With chain UTXOs the same spend is fully validated.
        validate_block_transactions(&spend_block, 0, RuleParams::active_from(0), &chain_utxos)
            .expect("validated with chain map");
    }

    #[test]
    fn cross_block_p2qh_double_spend_in_block_rejects_missing_prevout() {
        let (signed, chain_utxos) = signed_spend(0x66);
        let double_spend_block =
            block_of(vec![signed.signed_spend_tx.clone(), signed.signed_spend_tx]);

        let err = validate_block_transactions(
            &double_spend_block,
            0,
            RuleParams::active_from(0),
            &chain_utxos,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            RuleError::P2qh {
                source: SpendError::MissingPrevout { input_index: 0 },
                ..
            }
        ));
    }

    #[test]
    fn intra_block_p2qh_double_spend_rejects_with_missing_prevout() {
        let (signed, _) = signed_spend(0x77);
        let intra_block_block = block_of(vec![
            signed.funding_tx,
            signed.signed_spend_tx.clone(),
            signed.signed_spend_tx,
        ]);

        let err = validate_block_transactions(
            &intra_block_block,
            0,
            RuleParams::active_from(0),
            &HashMap::new(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            RuleError::P2qh {
                source: SpendError::MissingPrevout { input_index: 0 },
                ..
            }
        ));
    }

    /// A multi-input P2QH spend whose non-P2QH co-input is a prior-block prevout
    /// (not in the P2QH set) is `UnverifiableSpend` without out-of-band prevouts,
    /// but once `extra_prevouts` supplies that co-input the committing sighash
    /// can be built and the spend proceeds to real signature verification.
    #[test]
    fn extra_prevouts_resolves_p2qh_coinput_unverifiable_spend() {
        // input 0 spends a P2QH output tracked in the chain set; input 1 is a
        // non-P2QH co-input whose prevout only bitcoind can resolve.
        let p2qh_prevout = TxOut {
            value: Amount::from_sat(50_000),
            script_pubkey: p2qh_script_pubkey([0; 32]),
        };
        let p2qh_outpoint = OutPoint {
            txid: Txid::from_byte_array([0x11; 32]),
            vout: 0,
        };
        let coinput_prevout = TxOut {
            value: Amount::from_sat(10_000),
            script_pubkey: ScriptBuf::new(),
        };
        let coinput_outpoint = OutPoint {
            txid: Txid::from_byte_array([0x22; 32]),
            vout: 0,
        };

        // 65-byte signature ending in 0x01 => SIGHASH_ALL (committing, non-ACP),
        // so the co-input prevout is required to build Prevouts::All.
        let mut sig = vec![0u8; 64];
        sig.push(0x01);
        let mut witness = Witness::new();
        witness.push(sig);
        witness.push(vec![0xAB; 32]); // dummy leaf (fails merkle later)
        witness.push(vec![0xC1]); // dummy control block

        let block = block_of(vec![tx_spending(vec![
            TxIn {
                previous_output: p2qh_outpoint,
                witness,
                ..TxIn::default()
            },
            TxIn {
                previous_output: coinput_outpoint,
                ..TxIn::default()
            },
        ])]);
        let chain_utxos = HashMap::from([(p2qh_outpoint, p2qh_prevout)]);

        // Without the co-input prevout: fail closed as unverifiable.
        let err = validate_and_diff_block_transactions(
            &block,
            0,
            RuleParams::active_from(0),
            &chain_utxos,
            &HashMap::new(),
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                RuleError::P2qh {
                    source: SpendError::UnverifiableSpend { input_index: 0 },
                    ..
                }
            ),
            "expected UnverifiableSpend without extra prevouts, got {err:?}"
        );

        // With the co-input supplied out-of-band the spend is verifiable: the
        // sighash is built and the (bogus) P2QH witness is actually checked.
        let extra = HashMap::from([(coinput_outpoint, coinput_prevout)]);
        let err = validate_and_diff_block_transactions(
            &block,
            0,
            RuleParams::active_from(0),
            &chain_utxos,
            &extra,
        )
        .unwrap_err();
        assert!(
            !matches!(
                err,
                RuleError::P2qh {
                    source: SpendError::UnverifiableSpend { .. },
                    ..
                }
            ),
            "co-input prevout should make the spend verifiable, got {err:?}"
        );
    }
}
