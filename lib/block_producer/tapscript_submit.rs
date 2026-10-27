//! The one validated entry into the tapscript spend queue.
//!
//! Every spend of a Taproot v1 leaf that uses a BIP360+ opcode reaches a block
//! through here, whether the wallet built it (vault RPCs, `SpendTapscript`) or
//! an outside tool did (`MiningService.SubmitTapscriptSpend`). The spend is
//! validated exactly as block-connect will validate it, under policy rules,
//! against every input's resolved prevout; the fee is the prevout/output
//! difference; a conflict with an already queued spend is refused.
//!
//! Stock Core will not relay these spends, so the enforcer's own block
//! template is the only road to a block.

use std::collections::HashMap;

use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxOut, Txid, Weight};
use jsonrpsee::core::client::ClientT as _;

use super::{BlockProducer, Queue, error};
use crate::validator::{
    rule_params::RuleParams,
    rules::{self, ValidationMode},
    tapscript,
};

/// The most a single submitted spend may weigh (Core's standard transaction
/// weight limit). Keeps one spend from crowding a template; the queue's caps
/// bound the total.
const MAX_TAPSCRIPT_SPEND_WEIGHT: Weight = Weight::from_wu(400_000);

/// The most inputs a submitted spend may have.
const MAX_TAPSCRIPT_SPEND_INPUTS: usize = 256;

/// Coinbase outputs are spendable after this many confirmations.
const COINBASE_MATURITY: u32 = 100;

/// Refuse a transaction that reveals no enforced leaf. Cheap and definitive,
/// so it comes before any prevout is resolved.
fn require_enforced_leaf(tx: &Transaction) -> Result<(), error::SubmitTapscriptSpend> {
    if tapscript::tx_reveals_enforced_leaf(tx) {
        Ok(())
    } else {
        Err(error::SubmitTapscriptSpend::NotTapscriptSpend)
    }
}

/// Refuse a spend over [`MAX_TAPSCRIPT_SPEND_WEIGHT`] or
/// [`MAX_TAPSCRIPT_SPEND_INPUTS`].
fn check_size(tx: &Transaction) -> Result<(), error::SubmitTapscriptSpend> {
    let weight = tx.weight();
    if weight > MAX_TAPSCRIPT_SPEND_WEIGHT {
        return Err(error::SubmitTapscriptSpend::TooHeavy {
            weight,
            max: MAX_TAPSCRIPT_SPEND_WEIGHT,
        });
    }
    // Each input costs a lookup at the node before any rule is checked.
    if tx.input.len() > MAX_TAPSCRIPT_SPEND_INPUTS {
        return Err(error::SubmitTapscriptSpend::TooManyInputs {
            inputs: tx.input.len(),
            max: MAX_TAPSCRIPT_SPEND_INPUTS,
        });
    }
    Ok(())
}

/// Refuse a spend while the rules are not active at `height`.
fn require_active(height: u32, params: RuleParams) -> Result<(), error::SubmitTapscriptSpend> {
    if params.is_active(height) {
        Ok(())
    } else {
        Err(error::SubmitTapscriptSpend::NotActive {
            height,
            activation: params.activation_height,
        })
    }
}

/// Validate a tapscript spend against resolved prevouts and return its fee.
/// Pure: every input must already be in `prevouts`. `chain_p2qh` is the
/// confirmed P2QH UTXO set, which the P2QH rules consult for any P2QH
/// co-input. The caller has checked [`require_enforced_leaf`],
/// [`check_size`] and [`require_active`].
fn validate_tapscript_submission(
    tx: &Transaction,
    prevouts: &HashMap<OutPoint, TxOut>,
    chain_p2qh: &HashMap<OutPoint, TxOut>,
    height: u32,
    params: RuleParams,
) -> Result<Amount, error::SubmitTapscriptSpend> {
    let mut inputs = Amount::ZERO;
    for (input_index, input) in tx.input.iter().enumerate() {
        let outpoint = input.previous_output;
        let prevout =
            prevouts
                .get(&outpoint)
                .ok_or(error::SubmitTapscriptSpend::PrevoutUnavailable {
                    input_index,
                    outpoint,
                })?;
        inputs = inputs
            .checked_add(prevout.value)
            .ok_or(error::SubmitTapscriptSpend::ValueOverflow)?;
    }
    let outputs = tx
        .output
        .iter()
        .try_fold(Amount::ZERO, |acc, output| acc.checked_add(output.value))
        .ok_or(error::SubmitTapscriptSpend::ValueOverflow)?;
    let fee = inputs
        .checked_sub(outputs)
        .ok_or(error::SubmitTapscriptSpend::NegativeFee { inputs, outputs })?;
    rules::validate_transaction(
        tx,
        height,
        params,
        prevouts,
        Some(chain_p2qh),
        None,
        ValidationMode::Policy,
    )
    .map_err(error::SubmitTapscriptSpend::Invalid)?;
    Ok(fee)
}

impl BlockProducer {
    /// Validate `tx` as block-connect will and queue it for the next block
    /// template. Returns the txid and the fee. Idempotent for an identical
    /// transaction.
    pub(crate) async fn submit_tapscript_spend(
        &self,
        tx: Transaction,
    ) -> Result<(Txid, Amount), error::SubmitTapscriptSpend> {
        if !self.serves_block_templates() {
            return Err(error::SubmitTapscriptSpend::NoBlockTemplateServer);
        }
        require_enforced_leaf(&tx)?;
        let txid = tx.compute_txid();
        if let Some(fee) = self.queued_fee(&txid) {
            return Ok((txid, fee));
        }
        check_size(&tx)?;
        let epoch = self.queue_epoch();
        let validator = self.validator();
        let tip_height = validator
            .try_get_block_height()?
            .ok_or(error::SubmitTapscriptSpend::NotSynced)?;
        let height = tip_height + 1;
        let params = validator.rule_params();
        require_active(height, params)?;
        let chain_p2qh =
            validator.p2qh_utxos_for(tx.input.iter().map(|input| input.previous_output))?;

        // Resolve every input: a queued parent first, then the confirmed P2QH
        // set, then the node's UTXO set.
        let mut prevouts = HashMap::with_capacity(tx.input.len());
        for (input_index, input) in tx.input.iter().enumerate() {
            let outpoint = input.previous_output;
            let txout = if let Some(txout) = self.pending_tapscript_output(&outpoint) {
                txout
            } else if let Some(txout) = chain_p2qh.get(&outpoint) {
                txout.clone()
            } else {
                self.fetch_confirmed_txout(input_index, outpoint).await?
            };
            prevouts.insert(outpoint, txout);
        }

        let fee = validate_tapscript_submission(&tx, &prevouts, &chain_p2qh, height, params)?;
        let sigops = tx.total_sigop_cost(|outpoint| prevouts.get(outpoint).cloned());
        let txid = self
            .check_and_queue(Queue::Tapscript, txid, tx, fee, sigops, epoch)
            .await?;
        tracing::info!(%txid, %fee, "queued tapscript spend for block-template injection");
        Ok((txid, fee))
    }

    /// `gettxout` for a prevout the enforcer does not know locally. Only a
    /// confirmed, mature, unspent output qualifies: an unconfirmed parent we
    /// did not queue ourselves may never make it into our template.
    async fn fetch_confirmed_txout(
        &self,
        input_index: usize,
        outpoint: OutPoint,
    ) -> Result<TxOut, error::SubmitTapscriptSpend> {
        #[derive(serde::Deserialize)]
        struct ScriptPubKey {
            hex: String,
        }
        #[derive(serde::Deserialize)]
        struct GetTxOut {
            confirmations: u32,
            value: f64,
            coinbase: bool,
            #[serde(rename = "scriptPubKey")]
            script_pubkey: ScriptPubKey,
        }

        const METHOD: &str = "gettxout";
        let params = jsonrpsee::rpc_params![outpoint.txid, outpoint.vout, true];
        let found: Option<GetTxOut> = self
            .main_client()
            .request(METHOD, params)
            .await
            .map_err(error::BitcoinCoreRPC::of(METHOD))?;
        let Some(utxo) = found else {
            return Err(error::SubmitTapscriptSpend::PrevoutUnavailable {
                input_index,
                outpoint,
            });
        };
        if utxo.confirmations == 0 {
            return Err(error::SubmitTapscriptSpend::PrevoutUnconfirmed {
                input_index,
                outpoint,
            });
        }
        if utxo.coinbase && utxo.confirmations < COINBASE_MATURITY {
            return Err(error::SubmitTapscriptSpend::ImmatureCoinbase {
                input_index,
                outpoint,
                confirmations: utxo.confirmations,
            });
        }
        let value = Amount::from_btc(utxo.value).map_err(|err| {
            error::SubmitTapscriptSpend::DecodePrevout {
                outpoint,
                reason: format!("value {}: {err}", utxo.value),
            }
        })?;
        let script_pubkey = hex::decode(&utxo.script_pubkey.hex)
            .map(ScriptBuf::from_bytes)
            .map_err(|err| error::SubmitTapscriptSpend::DecodePrevout {
                outpoint,
                reason: format!("scriptPubKey: {err}"),
            })?;
        Ok(TxOut {
            value,
            script_pubkey,
        })
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::{ScriptBuf, Sequence, TxIn, Witness, hashes::Hash as _, transaction::Version};

    use super::*;
    use crate::validator::tapscript::{
        interp::default_check_template_verify_hash,
        test_helpers::{cat_hash_leaf, ctv_leaf, p2tr_script_pubkey, taproot_script_path_witness},
    };

    const ACTIVE: RuleParams = RuleParams::active_from(0);

    fn funding() -> OutPoint {
        OutPoint {
            txid: Txid::from_byte_array([0x42; 32]),
            vout: 0,
        }
    }

    fn spend(witness: Witness, output_sats: u64) -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: funding(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness,
            }],
            output: vec![TxOut {
                value: Amount::from_sat(output_sats),
                script_pubkey: ScriptBuf::new(),
            }],
        }
    }

    fn prevouts(leaf: &ScriptBuf, sats: u64) -> HashMap<OutPoint, TxOut> {
        HashMap::from([(
            funding(),
            TxOut {
                value: Amount::from_sat(sats),
                script_pubkey: p2tr_script_pubkey(leaf),
            },
        )])
    }

    fn cat_spend(pieces: [&[u8]; 2], output_sats: u64) -> Transaction {
        let leaf = cat_hash_leaf();
        spend(
            taproot_script_path_witness(&leaf, vec![pieces[0].to_vec(), pieces[1].to_vec()]),
            output_sats,
        )
    }

    #[test]
    fn valid_cat_spend_yields_its_fee() {
        let tx = cat_spend([b"ab", b"cd"], 90_000);
        let fee = validate_tapscript_submission(
            &tx,
            &prevouts(&cat_hash_leaf(), 100_000),
            &HashMap::new(),
            1,
            ACTIVE,
        )
        .unwrap();
        assert_eq!(fee, Amount::from_sat(10_000));
    }

    #[test]
    fn invalid_cat_spend_is_rejected_by_the_rules() {
        let tx = cat_spend([b"ax", b"cd"], 90_000);
        let err = validate_tapscript_submission(
            &tx,
            &prevouts(&cat_hash_leaf(), 100_000),
            &HashMap::new(),
            1,
            ACTIVE,
        )
        .unwrap_err();
        assert!(matches!(err, error::SubmitTapscriptSpend::Invalid(_)));
    }

    #[test]
    fn plain_spend_is_not_a_tapscript_spend() {
        assert!(matches!(
            require_enforced_leaf(&spend(Witness::new(), 1)),
            Err(error::SubmitTapscriptSpend::NotTapscriptSpend)
        ));
        require_enforced_leaf(&cat_spend([b"ab", b"cd"], 90_000)).expect("reveals a leaf");
    }

    #[test]
    fn preconditions_fail_before_execution() {
        let tx = cat_spend([b"ab", b"cd"], 90_000);
        let prevouts = prevouts(&cat_hash_leaf(), 100_000);
        assert!(matches!(
            require_active(5, RuleParams::active_from(10)),
            Err(error::SubmitTapscriptSpend::NotActive {
                height: 5,
                activation: 10
            })
        ));
        require_active(10, RuleParams::active_from(10)).expect("active");
        check_size(&tx).expect("small enough");
        assert!(matches!(
            validate_tapscript_submission(&tx, &HashMap::new(), &HashMap::new(), 1, ACTIVE),
            Err(error::SubmitTapscriptSpend::PrevoutUnavailable { input_index: 0, .. })
        ));
        let overdraw = cat_spend([b"ab", b"cd"], 100_001);
        assert!(matches!(
            validate_tapscript_submission(&overdraw, &prevouts, &HashMap::new(), 1, ACTIVE),
            Err(error::SubmitTapscriptSpend::NegativeFee { .. })
        ));
        let mut heavy = cat_spend([b"ab", b"cd"], 90_000);
        heavy.output[0].script_pubkey = ScriptBuf::from_bytes(vec![0x6a; 100_001]);
        assert!(matches!(
            check_size(&heavy),
            Err(error::SubmitTapscriptSpend::TooHeavy { .. })
        ));
    }

    /// A CTV leaf committing to this very spend accepts; a changed output or a
    /// short argument (policy) rejects.
    #[test]
    fn ctv_spend_is_checked_under_policy() {
        let template = spend(Witness::new(), 90_000);
        let hash = default_check_template_verify_hash(&template, 0);
        let leaf = ctv_leaf(&hash);
        let tx = spend(taproot_script_path_witness(&leaf, vec![]), 90_000);
        let funding = prevouts(&leaf, 100_000);
        validate_tapscript_submission(&tx, &funding, &HashMap::new(), 1, ACTIVE)
            .expect("matching template");
        let changed = spend(taproot_script_path_witness(&leaf, vec![]), 89_000);
        assert!(matches!(
            validate_tapscript_submission(&changed, &funding, &HashMap::new(), 1, ACTIVE),
            Err(error::SubmitTapscriptSpend::Invalid(_))
        ));
        let short_leaf = ctv_leaf(&[1u8; 16]);
        let short = spend(taproot_script_path_witness(&short_leaf, vec![]), 90_000);
        assert!(matches!(
            validate_tapscript_submission(
                &short,
                &prevouts(&short_leaf, 100_000),
                &HashMap::new(),
                1,
                ACTIVE
            ),
            Err(error::SubmitTapscriptSpend::Invalid(_))
        ));
    }
}
