//! BIP 360 (P2QH) operations on the wallet. Keys come from the wallet seed
//! (`p2qh_derive`); the nonstandard spends are queued on the block producer
//! and mined from the enforcer's own block template, since stock Core will not
//! relay them.

use bdk_wallet::IsDust as _;
use bitcoin::{Address, Amount, OutPoint, TxOut, Txid, absolute::LockTime};

use crate::wallet::{Wallet, error, p2qh_store};

/// A confirmed P2QH UTXO this wallet holds the key to, with that key's
/// record. Returned by [`Wallet::list_p2qh_outputs`].
#[derive(Clone, Debug)]
pub struct P2qhOutput {
    pub outpoint: OutPoint,
    pub txout: TxOut,
    pub record: p2qh_store::P2qhAddressRecord,
}

/// Result of [`Wallet::spend_p2qh`].
#[derive(Clone, Debug)]
pub struct P2qhSpendOutcome {
    pub txid: Txid,
    /// The change address (the wallet's next P2QH address of the input's
    /// scheme), if a change output was created; `None` when the spend was a
    /// full drain or the change was sub-dust and folded into the fee.
    pub change_address: Option<String>,
    /// The change amount in sats (0 when there is no change output).
    pub change_sats: u64,
}

/// The fee a spend of `weight` pays at `rate`, rounded up.
fn fee_at(rate: bitcoin::FeeRate, weight: bitcoin::Weight) -> Amount {
    Amount::from_sat((rate.to_sat_per_kwu() * weight.to_wu()).div_ceil(1000))
}

impl Wallet {
    /// The `nLockTime` of a spend this wallet builds by hand (see
    /// [`NetworkParams::spend_lock_time`](crate::types::NetworkParams::spend_lock_time)).
    fn spend_lock_time(&self) -> LockTime {
        self.inner.validator().network_params().spend_lock_time()
    }

    /// Refuse until the BIP360+ rules apply to the next block. Before then a
    /// P2QH output or a BIP360+ leaf is anyone-can-spend, so the wallet hands
    /// out no address and builds no spend that pays one.
    fn ensure_rules_active(&self) -> Result<u32, error::P2qhStore> {
        let validator = self.inner.validator();
        let params = validator.rule_params();
        let tip = validator.try_get_block_height().ok().flatten();
        match tip {
            Some(tip) if params.is_active(tip + 1) => Ok(tip + 1),
            _ => Err(error::P2qhStore::NotActive {
                activation_height: params.activation_height,
                tip,
            }),
        }
    }

    /// Hand out the next P2QH address for `scheme`. Requires the wallet to be
    /// unlocked (the key derives from the seed).
    pub fn create_p2qh_address(
        &self,
        scheme: p2qh_store::P2qhScheme,
    ) -> Result<p2qh_store::P2qhAddressRecord, error::P2qhStore> {
        self.ensure_rules_active()?;
        self.inner.p2qh_store.create(scheme)
    }

    /// The confirmed P2QH UTXOs this wallet holds the key to. A payment to a
    /// lookahead key counts as ours too.
    pub fn list_p2qh_outputs(&self) -> Result<Vec<P2qhOutput>, error::ListP2qhOutputs> {
        let records: std::collections::HashMap<Vec<u8>, p2qh_store::P2qhAddressRecord> = self
            .inner
            .p2qh_store
            .list()?
            .into_iter()
            .map(|r| (r.script_pubkey.clone(), r))
            .collect();
        let spks = records.keys().cloned().collect();
        let utxos = self.inner.validator().p2qh_utxos_paying(&spks)?;
        let mut out: Vec<P2qhOutput> = utxos
            .into_iter()
            .filter_map(|(outpoint, txout)| {
                let record = records.get(txout.script_pubkey.as_bytes())?.clone();
                Some(P2qhOutput {
                    outpoint,
                    txout,
                    record,
                })
            })
            .collect();
        out.sort_by_key(|o| (o.outpoint.txid, o.outpoint.vout));
        Ok(out)
    }

    /// Spend a confirmed P2QH UTXO the wallet controls, paying `amount` to
    /// `destination`. Because stock Core will not relay the nonstandard spend,
    /// it is queued in the block producer and mined via the enforcer's own
    /// `getblocktemplate` + `submitblock`.
    ///
    /// `fee_sats` is the absolute fee; if `None`, the spend pays the queue's
    /// minimum feerate for its exact weight. The remainder
    /// (`prevout_value − amount − fee`) is change to the wallet's next P2QH
    /// address of the same scheme. Sub-dust change folds back into the fee.
    /// The funding UTXO must be confirmed (present in the enforcer's P2QH
    /// UTXO set).
    pub async fn spend_p2qh(
        &self,
        outpoint: OutPoint,
        destination: Address,
        amount: Amount,
        fee_sats: Option<Amount>,
    ) -> Result<P2qhSpendOutcome, error::SpendP2qh> {
        if !self.inner.producer.serves_block_templates() {
            return Err(error::SpendP2qh::NoBlockTemplateServer);
        }
        // Read before the UTXO is looked up: a block landing after this makes
        // the queue refuse the spend rather than queue a stale one.
        let epoch = self.inner.producer.queue_epoch();
        let height = self.ensure_rules_active()?;
        // Signing re-derives the key, so a locked wallet cannot spend.
        let root = self.inner.p2qh_store.root_or_locked()?;
        let prevout = self
            .inner
            .validator()
            .get_p2qh_utxo(&outpoint)?
            .ok_or(error::SpendP2qh::UnknownUtxo { outpoint })?;

        let record = self
            .inner
            .p2qh_store
            .get_by_spk(prevout.script_pubkey.as_script())?
            .ok_or(error::SpendP2qh::NotOurs { outpoint })?;

        let prevout_value = prevout.value;
        let dest_spk = destination.script_pubkey();
        if amount.is_dust(&dest_spk) {
            return Err(error::SpendP2qh::AmountBelowDust {
                amount,
                script_pubkey: dest_spk,
            });
        }
        let fee = match fee_sats {
            Some(fee) => fee,
            None => {
                // Priced with a change output, the larger of the two shapes.
                let rate = self.inner.producer.min_queue_fee_rate().await?;
                let weight = record.spend_weight(vec![
                    TxOut {
                        value: amount,
                        script_pubkey: dest_spk.clone(),
                    },
                    prevout.clone(),
                ]);
                fee_at(rate, weight)
            }
        };
        let total = amount
            .checked_add(fee)
            .filter(|total| *total <= prevout_value)
            .ok_or(error::SpendP2qh::FeeExceedsRemainder {
                amount,
                fee,
                prevout_value,
            })?;
        let change = prevout_value - total;

        let mut outputs = vec![TxOut {
            value: amount,
            script_pubkey: dest_spk,
        }];
        let mut change_address = None;
        let mut change_record = None;
        let mut change_sats = 0;
        let mut actual_fee = fee;

        // Held from the peek at the next change address until that address is
        // handed out, so two spends being built at once do not pay their
        // change to the same one.
        let mut change_guard = None;
        // A P2QH change output has the same scriptPubKey shape as the prevout,
        // so the dust threshold is gauged against that.
        if change > Amount::ZERO {
            if change.is_dust(&prevout.script_pubkey) {
                // Sub-dust change is not worth an output; fold it into the fee.
                actual_fee = prevout_value - amount;
            } else {
                // Handed out only once the spend is queued, so a refused one
                // uses up no index.
                change_guard = Some(self.inner.p2qh_change_lock.lock().await);
                let next = self.inner.p2qh_store.peek_next(record.scheme)?;
                let addr = next.address(self.inner.validator().network())?;
                outputs.push(TxOut {
                    value: change,
                    script_pubkey: next.script_pubkey(),
                });
                change_address = Some(addr.to_string());
                change_record = Some(next);
                change_sats = change.to_sat();
            }
        }

        let sigops_prevout = prevout.clone();
        // SLH-DSA signing takes about a second; keep it off the async workers.
        let tx = tokio::task::block_in_place(|| {
            record.build_spend(
                &root,
                outpoint,
                prevout,
                outputs,
                bitcoin::sighash::TapSighashType::Default,
                self.spend_lock_time(),
            )
        })?;
        let sigops = tx.total_sigop_cost(|_| Some(sigops_prevout.clone()));
        // The node cannot check a P2QH witness, so check the signed spend as
        // block-connect will before any template carries it.
        let prevouts = std::collections::HashMap::from([(outpoint, sigops_prevout)]);
        crate::validator::rules::validate_transaction(
            &tx,
            height,
            self.inner.validator().rule_params(),
            &prevouts,
            Some(&prevouts),
            None,
            crate::validator::rules::ValidationMode::Policy,
        )
        .map_err(error::SpendP2qh::Invalid)?;
        let txid = self
            .inner
            .producer
            .submit_p2qh_spend(tx, actual_fee, sigops, epoch)
            .await?;
        if let Some(change_record) = &change_record
            && let Err(err) = self.inner.p2qh_store.mark_handed_out(change_record)
        {
            // The change output still pays a lookahead key, which the block
            // that mines it marks handed out.
            tracing::warn!(
                "failed to hand out the change address: {:#}",
                crate::errors::ErrorChain::new(&err)
            );
        }
        drop(change_guard);
        tracing::info!(
            %txid, %outpoint, %actual_fee, %change_sats,
            "queued P2QH spend for block-template injection"
        );
        Ok(P2qhSpendOutcome {
            txid,
            change_address,
            change_sats,
        })
    }
}
