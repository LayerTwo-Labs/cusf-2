//! BIP 360 (P2QH), BIP 345 (OP_VAULT) and generic tapscript (OP_CAT,
//! OP_CHECKTEMPLATEVERIFY, ...) operations on the wallet. Keys come from the
//! wallet seed (`p2qh_derive`); the nonstandard spends are queued on the block
//! producer and mined from the enforcer's own block template, since stock Core
//! will not relay them.

use std::str::FromStr as _;

use bdk_wallet::{
    IsDust as _,
    miniscript::{Descriptor, DescriptorPublicKey},
};
use bitcoin::{
    Address, Amount, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxOut, Txid, Weight,
    Witness,
    absolute::LockTime,
    secp256k1::{Keypair, Secp256k1, XOnlyPublicKey},
};
use bitcoin_jsonrpsee::jsonrpsee::core::client::ClientT as _;

use crate::wallet::{
    Wallet,
    error::{self, FundVaultSpend},
    p2qh_derive, p2qh_store, taproot, tapscript_store, vault_store,
};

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

/// A seed-derived key for a wallet-built tapscript leaf (`NewTapscriptKey`).
pub struct TapscriptKey {
    pub index: u32,
    pub xonly_pubkey: XOnlyPublicKey,
}

/// A tree the wallet committed to (`CreateTapscriptAddress`).
pub struct TapscriptAddress {
    pub tree: tapscript_store::Tree,
    pub address: Address,
    pub discovered_outputs: u32,
}

/// `ListTapscriptOutputs`.
pub struct TapscriptOutputs {
    pub outputs: Vec<tapscript_store::TrackedOutput>,
    pub tip_height: u32,
}

/// One initial witness stack item of `SpendTapscript`.
pub enum WitnessItem {
    Raw(Vec<u8>),
    /// A BIP341 script-path signature by the wallet's tapscript key at this
    /// index.
    WalletSignature {
        key_index: u32,
    },
}

fn tapscript_keypair(root: &p2qh_derive::Root, index: u32) -> Result<Keypair, error::Tapscript> {
    Keypair::from_seckey_slice(
        &Secp256k1::new(),
        &p2qh_derive::derive_tapscript_secret(root, index),
    )
    .map_err(|_| error::Tapscript::BuildScript("bad derived tapscript secret".into()))
}

/// The vault as seen by `GetVaultInfo`.
pub struct VaultInfo {
    pub config: Option<vault_store::VaultParams>,
    pub outputs: Vec<vault_store::TrackedOutput>,
    pub tip_height: u32,
}

/// Key #2 → the recovery scriptPubKey. Accepts an address, an extended public
/// key (used as `tr(<key>/0/*)` at index 0), or a descriptor.
fn parse_recovery_key(key: &str, network: Network) -> Result<ScriptBuf, error::Vault> {
    let key = key.trim();
    if key.is_empty() {
        return Err(error::Vault::InvalidRecoveryKey("empty".into()));
    }
    if let Ok(address) = Address::from_str(key) {
        return address
            .require_network(network)
            .map(|a| a.script_pubkey())
            .map_err(|err| error::Vault::InvalidRecoveryKey(err.to_string()));
    }
    let descriptor = if key.contains('(') {
        key.to_owned()
    } else {
        format!("tr({key}/0/*)")
    };
    let descriptor = Descriptor::<DescriptorPublicKey>::from_str(&descriptor)
        .map_err(|err| error::Vault::InvalidRecoveryKey(err.to_string()))?;
    descriptor
        .at_derivation_index(0)
        .map(|d| d.script_pubkey())
        .map_err(|err| error::Vault::InvalidRecoveryKey(err.to_string()))
}

/// An unspent output paying a scanned address, as reported by the node.
#[derive(serde::Deserialize)]
struct ScannedUtxo {
    txid: Txid,
    vout: u32,
    #[serde(with = "bitcoin::amount::serde::as_btc")]
    amount: Amount,
    height: u32,
}

/// The fee a spend of `weight` pays at `rate`, rounded up.
fn fee_at(rate: bitcoin::FeeRate, weight: Weight) -> Amount {
    Amount::from_sat((rate.to_sat_per_kwu() * weight.to_wu()).div_ceil(1000))
}

/// Every unspent output paying `address`, from the node's UTXO set via
/// `scantxoutset`, and the height of the block the scan saw last. Needs no
/// txindex. Instant on regtest; minutes on mainnet.
/// Core refuses a second concurrent scan, which surfaces as an error here and
/// is safe to retry.
async fn scan_utxo_set(
    client: &bitcoin_jsonrpsee::jsonrpsee::http_client::HttpClient,
    address: &Address,
) -> Result<(Vec<ScannedUtxo>, u32), error::BitcoinCoreRPC> {
    #[derive(serde::Deserialize)]
    struct ScanResult {
        success: bool,
        #[serde(default)]
        height: u32,
        #[serde(default)]
        unspents: Vec<ScannedUtxo>,
    }

    const METHOD: &str = "scantxoutset";
    let rpc_err = |error| error::BitcoinCoreRPC {
        method: METHOD.to_owned(),
        error,
    };
    let params = bitcoin_jsonrpsee::jsonrpsee::rpc_params![
        "start",
        serde_json::json!([{ "desc": format!("addr({address})") }])
    ];
    let result: ScanResult = client.request(METHOD, params).await.map_err(rpc_err)?;
    if !result.success {
        return Err(rpc_err(
            bitcoin_jsonrpsee::jsonrpsee::core::client::Error::Custom(
                "scan did not complete (another scan in progress?)".to_owned(),
            ),
        ));
    }
    Ok((result.unspents, result.height))
}

/// The BDK coins [`Wallet::fund_vault_spend`] reserved for one vault spend.
/// Dropped before [`Self::keep`], it releases them: the spend never reached
/// the queue.
struct CoinReservation<'a> {
    reserved: &'a parking_lot::Mutex<std::collections::HashMap<OutPoint, (Txid, bool)>>,
    txid: Txid,
    kept: bool,
}

impl CoinReservation<'_> {
    /// The spend is queued: its coins stay reserved while it is.
    fn keep(mut self) {
        for (txid, queued) in self.reserved.lock().values_mut() {
            if *txid == self.txid {
                *queued = true;
            }
        }
        self.kept = true;
    }
}

impl Drop for CoinReservation<'_> {
    fn drop(&mut self) {
        if !self.kept {
            self.reserved
                .lock()
                .retain(|_, (txid, _)| *txid != self.txid);
        }
    }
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

    /// Set Key #2 and the spend delay. Key #1 derives from the seed at an
    /// index computed from those parameters, so the same parameters always
    /// give the same vault address: a wallet restored from its mnemonic gets
    /// its vaulted coins back by calling this with the original parameters.
    /// The node's UTXO set is scanned for outputs already paying the address.
    /// Returns the parameters and how many outputs the scan found.
    pub async fn configure_vault(
        &self,
        recovery_key: &str,
        spend_delay: u32,
    ) -> Result<(vault_store::VaultParams, u32), error::Vault> {
        if spend_delay == 0 || spend_delay > u32::from(u16::MAX) {
            return Err(error::Vault::InvalidSpendDelay);
        }
        self.ensure_rules_active()?;
        let network = self.inner.validator().network();
        let recovery_spk = parse_recovery_key(recovery_key, network)?;
        let existing =
            self.inner.vault_store.configs()?.into_iter().find(|c| {
                c.recovery_spk == recovery_spk.as_bytes() && c.spend_delay == spend_delay
            });
        let params = match existing {
            Some(params) => params,
            None => {
                let root = self.inner.p2qh_store.root_or_locked()?;
                vault_store::VaultParams::from_root(
                    &root,
                    recovery_key.trim().to_owned(),
                    recovery_spk,
                    spend_delay,
                )?
            }
        };
        let is_new = self.inner.vault_store.config()?.as_ref() != Some(&params);
        // Fails before persisting if the parameters cannot form a taptree.
        let address = Address::from_script(&params.vault_script_pubkey()?, network)
            .map_err(|err| error::Vault::BuildScript(format!("vault address: {err}")))?;
        // Scan before persisting, so a failed scan is simply retried.
        let (found, scan_height) = scan_utxo_set(&self.inner.scan_client, &address)
            .await
            .map_err(error::Vault::ScanUtxoSet)?;
        // Watched from here on, so the replay below recognises its triggers;
        // current only once that replay is done, so a call that fails or is
        // cut short is retried in full.
        if is_new {
            self.inner.vault_store.add_config(&params)?;
        }
        for utxo in &found {
            self.inner.vault_store.track(vault_store::TrackedOutput {
                txid: utxo.txid,
                vout: utxo.vout,
                value_sats: utxo.amount.to_sat(),
                kind: vault_store::OutputKind::Vault,
                params: params.clone(),
                confirmed_height: Some(utxo.height),
                spent_by: None,
                spent_height: None,
            })?;
        }
        // The scan sees only unspent outputs, so a trigger of a vault output
        // confirmed before this wallet watched (a restore while a withdrawal,
        // or a thief's, is under way) is found by applying the blocks since
        // then again; so are blocks that landed during the scan. A trigger
        // older than the spend delay may already be completable. Parameters
        // already current have been watched since they were set.
        if is_new {
            let from = scan_height
                .saturating_sub(spend_delay)
                .max(self.inner.validator().activation_height());
            self.inner
                .replay_tapscript_stores(from)
                .await
                .map_err(|err| error::Vault::ReplayBlocks(Box::new(err)))?;
            self.inner.vault_store.set_config(params.clone())?;
        }
        tracing::info!(
            discovered = found.len(),
            %address,
            reused = !is_new,
            "vault configured"
        );
        Ok((params, found.len() as u32))
    }

    fn tip_height<E>(&self) -> Result<u32, E>
    where
        E: From<crate::validator::GetMainchainTipError>
            + From<crate::validator::GetHeaderInfoError>,
    {
        let validator = self.inner.validator();
        let tip = validator.get_mainchain_tip()?;
        Ok(validator.get_header_info(&tip)?.height)
    }

    pub fn vault_info(&self) -> Result<VaultInfo, error::Vault> {
        Ok(VaultInfo {
            config: self.inner.vault_store.config()?,
            outputs: self
                .inner
                .vault_store
                .outputs()?
                .into_iter()
                // Unconfirmed means its block was disconnected: the wallet
                // learns outputs only from blocks.
                .filter(|output| output.is_unspent() && output.confirmed_height.is_some())
                .collect(),
            tip_height: self.tip_height::<error::Vault>()?,
        })
    }

    fn spendable_vault_output(
        &self,
        outpoint: OutPoint,
    ) -> Result<vault_store::TrackedOutput, error::Vault> {
        let output = self
            .inner
            .vault_store
            .get(outpoint)?
            .ok_or(error::Vault::UnknownOutput { outpoint })?;
        if !output.is_unspent() {
            return Err(error::Vault::AlreadySpent { outpoint });
        }
        if output.confirmed_height.is_none() {
            return Err(error::Vault::Unconfirmed { outpoint });
        }
        Ok(output)
    }

    /// Start a withdrawal of `amount` (0 = everything) from a vaulted output
    /// to `destination`. Signs with Key #1, re-derived from the seed, so the
    /// wallet must be unlocked. Returns the trigger's txid; the trigger output
    /// is its output 0. The trigger and any revault are tracked once they
    /// confirm.
    pub async fn trigger_unvault(
        &self,
        outpoint: OutPoint,
        destination: Address,
        amount: Amount,
        withdrawal_fee: Amount,
    ) -> Result<Txid, error::Vault> {
        let output = self.spendable_vault_output(outpoint)?;
        if output.kind != vault_store::OutputKind::Vault {
            return Err(error::Vault::NotVaulted { outpoint });
        }
        let root = self.inner.p2qh_store.root_or_locked()?;
        let key = output.params.trigger_keypair(&root)?;
        let available = Amount::from_sat(output.value_sats);
        let amount = if amount == Amount::ZERO {
            available
        } else {
            amount
        };
        if amount > available || amount <= withdrawal_fee {
            return Err(error::Vault::BadAmount { amount, available });
        }
        let target = TxOut {
            value: amount - withdrawal_fee,
            script_pubkey: destination.script_pubkey(),
        };
        let lock_time = self.spend_lock_time();
        // CTV fixes the withdrawal's fee now; one the queue already refuses
        // would leave the coins unable to complete.
        let rate = self
            .inner
            .producer
            .min_queue_fee_rate()
            .await
            .map_err(FundVaultSpend::from)?;
        let weight = output.params.withdrawal_weight(target.clone(), lock_time)?;
        let min = fee_at(rate, weight);
        if withdrawal_fee < min {
            return Err(error::Vault::WithdrawalFeeTooLow {
                fee: withdrawal_fee,
                min,
            });
        }
        let (outputs, spend) = vault_store::trigger_outputs(&output, &target, amount, lock_time)?;
        let witness_size = vault_store::trigger_witness_size(&output.params, spend)?;
        let (mut tx, index, prevouts, reservation) = self
            .fund_vault_spend(&output, outputs, witness_size)
            .await?;
        tx.input[index].witness =
            vault_store::trigger_witness(&output.params, &key, &tx, index, &prevouts, spend)?;
        // Recorded before it can be mined, so `apply_block` keeps the target.
        let txid = tx.compute_txid();
        self.inner.vault_store.note_pending_trigger(
            txid,
            target.script_pubkey.into_bytes(),
            target.value.to_sat(),
        )?;
        if let Err(err) = self.queue_vault_spend(tx, reservation).await {
            if let Err(forget) = self.inner.vault_store.forget_pending_trigger(txid) {
                tracing::warn!(%txid, "{:#}", crate::errors::ErrorChain::new(&forget));
            }
            return Err(err);
        }
        tracing::info!(%txid, %outpoint, "queued vault trigger for block-template injection");
        Ok(txid)
    }

    /// Finish a matured withdrawal.
    pub async fn complete_unvault(&self, outpoint: OutPoint) -> Result<Txid, error::Vault> {
        let output = self.spendable_vault_output(outpoint)?;
        let vault_store::OutputKind::Trigger { target_sats, .. } = output.kind else {
            return Err(error::Vault::NotATrigger { outpoint });
        };
        let confirmed = output.confirmed_height.expect("checked spendable");
        let unlock_height = confirmed + output.params.spend_delay;
        let tip = self.tip_height::<error::Vault>()?;
        if tip + 1 < unlock_height {
            return Err(error::Vault::NotMatured {
                outpoint,
                unlock_height,
                tip,
            });
        }
        let tx = vault_store::complete_tx(&output, self.spend_lock_time())?;
        let (txid, fee) = self.inner.producer.submit_tapscript_spend(tx).await?;
        debug_assert_eq!(fee, Amount::from_sat(output.value_sats - target_sats));
        tracing::info!(%txid, %outpoint, %fee, "queued vault withdrawal for block-template injection");
        Ok(txid)
    }

    /// Sweep a vaulted or unvaulting output to the recovery address now. The
    /// fee comes from a confirmed coin of this wallet, or from `funding` (see
    /// [`vault_store::recover_tx_funded`]), which lets a recovery go ahead
    /// when the wallet has nothing left to pay with.
    pub async fn recover_vault(
        &self,
        outpoint: OutPoint,
        funding: Option<bdk_wallet::bitcoin::Psbt>,
    ) -> Result<Txid, error::Vault> {
        let output = self.spendable_vault_output(outpoint)?;
        if let Some(funding) = funding {
            let tx = vault_store::recover_tx_funded(&output, funding, self.spend_lock_time())?;
            let (txid, fee) = self.inner.producer.submit_tapscript_spend(tx).await?;
            tracing::info!(%txid, %outpoint, %fee, "queued funded vault recovery for block-template injection");
            return Ok(txid);
        }
        let witness = vault_store::recover_witness(&output, 0)?;
        let (mut tx, index, _, reservation) = self
            .fund_vault_spend(
                &output,
                vault_store::recover_outputs(&output),
                witness.size(),
            )
            .await?;
        tx.input[index].witness = witness;
        let txid = self.queue_vault_spend(tx, reservation).await?;
        tracing::info!(%txid, %outpoint, "queued vault recovery for block-template injection");
        Ok(txid)
    }

    /// A spend of vault output `output` paying `outputs` first, in order, with
    /// a confirmed input from the BDK wallet paying the fee at the queue's
    /// minimum feerate, and change after. `witness_size` is the vault input's
    /// witness size. The wallet's inputs are signed; the vault input's witness
    /// is left to the caller. Returns the tx, the vault input's index and
    /// every input's prevout.
    async fn fund_vault_spend(
        &self,
        output: &vault_store::TrackedOutput,
        outputs: Vec<TxOut>,
        witness_size: usize,
    ) -> Result<(Transaction, usize, Vec<TxOut>, CoinReservation<'_>), error::Vault> {
        let fee_rate = self
            .inner
            .producer
            .min_queue_fee_rate()
            .await
            .map_err(FundVaultSpend::from)?;
        let lock_time = self.spend_lock_time();
        let sequence = crate::types::input_sequence(lock_time);
        let vault_input = bdk_wallet::bitcoin::psbt::Input {
            witness_utxo: Some(output.txout()?),
            ..Default::default()
        };
        let (mut psbt, reservation) = {
            let mut wallet = self
                .inner
                .write_wallet()
                .await
                .map_err(FundVaultSpend::from)?;
            let psbt = tokio::task::block_in_place(|| {
                wallet.with_mut(|wallet| {
                    let reserved = self.inner.reserved_coins(wallet);
                    let mut builder = wallet.build_tx();
                    builder
                        .unspendable(reserved)
                        .ordering(bdk_wallet::TxOrdering::Untouched)
                        .nlocktime(lock_time)
                        .set_exact_sequence(sequence)
                        .only_witness_utxo()
                        .exclude_unconfirmed()
                        .fee_rate(fee_rate);
                    for out in &outputs {
                        builder.add_recipient(out.script_pubkey.clone(), out.value);
                    }
                    // A few weight units of slack against rounding below the
                    // queue's floor.
                    let satisfaction = Weight::from_wu(witness_size as u64 + 8);
                    builder.add_foreign_utxo_with_sequence(
                        output.outpoint(),
                        vault_input,
                        satisfaction,
                        sequence,
                    )?;
                    builder.finish().map_err(FundVaultSpend::from)
                })
            })?;
            // Reserved before the wallet lock is released, so a concurrent
            // build cannot pick the same coins.
            let txid = psbt.unsigned_tx.compute_txid();
            let mut reserved = self.inner.reserved_coins.lock();
            for input in &psbt.unsigned_tx.input {
                if input.previous_output != output.outpoint() {
                    reserved.insert(input.previous_output, (txid, false));
                }
            }
            drop(reserved);
            let reservation = CoinReservation {
                reserved: &self.inner.reserved_coins,
                txid,
                kept: false,
            };
            (psbt, reservation)
        };
        // The vault input is not the wallet's to sign, so this never reports
        // the PSBT finalized.
        let sign_options = bdk_wallet::SignOptions {
            trust_witness_utxo: true,
            ..Default::default()
        };
        {
            let wallet = self
                .inner
                .read_wallet()
                .await
                .map_err(FundVaultSpend::from)?;
            wallet
                .sign_with_signers(
                    &mut psbt,
                    &[&wallet.external_signers, &wallet.internal_signers],
                    sign_options,
                )
                .map_err(FundVaultSpend::from)?;
        }
        let prevouts = psbt
            .inputs
            .iter()
            .enumerate()
            .map(|(input_index, input)| {
                input
                    .witness_utxo
                    .clone()
                    .ok_or(FundVaultSpend::MissingPrevout { input_index })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let tx = psbt.extract_tx_unchecked_fee_rate();
        if tx.output.get(..outputs.len()) != Some(&outputs[..]) {
            return Err(FundVaultSpend::ReorderedOutputs.into());
        }
        let index = tx
            .input
            .iter()
            .position(|input| input.previous_output == output.outpoint())
            .expect("the vault input was added");
        Ok((tx, index, prevouts, reservation))
    }

    /// Queue a funded vault spend. Its fee coins stay reserved while it is
    /// queued; BDK learns of it once a block mines it.
    async fn queue_vault_spend(
        &self,
        tx: Transaction,
        reservation: CoinReservation<'_>,
    ) -> Result<Txid, error::Vault> {
        let (txid, _fee) = self.inner.producer.submit_tapscript_spend(tx).await?;
        reservation.keep();
        Ok(txid)
    }

    /// Derive the next tapscript key from the seed. Requires an unlocked wallet.
    pub fn new_tapscript_key(&self) -> Result<TapscriptKey, error::Tapscript> {
        let root = self.inner.p2qh_store.root_or_locked()?;
        let index = self.inner.tapscript_store.allocate_key_index()?;
        let key = tapscript_keypair(&root, index)?;
        Ok(TapscriptKey {
            index,
            xonly_pubkey: key.x_only_public_key().0,
        })
    }

    /// Commit `leaves` to a tree, persist it, and pick up outputs already
    /// paying its address from the node's UTXO set.
    pub async fn create_tapscript_address(
        &self,
        leaves: Vec<Vec<u8>>,
    ) -> Result<TapscriptAddress, error::Tapscript> {
        self.ensure_rules_active()?;
        if leaves.is_empty() || leaves.len() > taproot::MAX_LEAVES {
            return Err(error::Tapscript::BuildScript(format!(
                "a tree carries 1 to {} leaves, got {}",
                taproot::MAX_LEAVES,
                leaves.len()
            )));
        }
        let mut scripts = Vec::with_capacity(leaves.len());
        for (index, leaf) in leaves.into_iter().enumerate() {
            let script = ScriptBuf::from_bytes(leaf);
            if script.is_empty() {
                return Err(error::Tapscript::InvalidLeaf {
                    index,
                    reason: "empty script".into(),
                });
            }
            if let Some(Err(err)) = script.instructions().find(Result::is_err) {
                return Err(error::Tapscript::InvalidLeaf {
                    index,
                    reason: err.to_string(),
                });
            }
            // Coins paid to such a leaf are anyone's, or held by nothing the
            // leaf appears to check.
            if let Some(opcode) = crate::validator::tapscript::leaf_unsafe_opcode(&script) {
                return Err(error::Tapscript::InvalidLeaf {
                    index,
                    reason: format!(
                        "byte {:#04x} lets anyone spend the leaf or checks nothing; BIP360+ \
                         uses OP_CAT 0xfe, OP_CHECKTEMPLATEVERIFY 0xfd, OP_VAULT 0xfc and \
                         OP_VAULT_RECOVER 0xfb",
                        opcode.to_u8()
                    ),
                });
            }
            scripts.push(script);
        }
        let network = self.inner.validator().network();
        let tree = self.inner.tapscript_store.add_tree(scripts)?;
        let address = Address::from_script(&tree.script_pubkey(), network)
            .map_err(|err| error::Tapscript::BuildScript(format!("address: {err}")))?;
        let (found, _) = scan_utxo_set(&self.inner.scan_client, &address)
            .await
            .map_err(error::Tapscript::ScanUtxoSet)?;
        for utxo in &found {
            self.inner
                .tapscript_store
                .track(tapscript_store::TrackedOutput {
                    txid: utxo.txid,
                    vout: utxo.vout,
                    value_sats: utxo.amount.to_sat(),
                    tree_id: tree.id,
                    confirmed_height: Some(utxo.height),
                    spent_by: None,
                    spent_height: None,
                })?;
        }
        tracing::info!(tree_id = tree.id, %address, discovered = found.len(), "tapscript tree created");
        Ok(TapscriptAddress {
            tree,
            address,
            discovered_outputs: found.len() as u32,
        })
    }

    pub fn list_tapscript_outputs(&self) -> Result<TapscriptOutputs, error::Tapscript> {
        let tip_height = self.tip_height::<error::Tapscript>()?;
        Ok(TapscriptOutputs {
            // As in `vault_info`: unconfirmed means disconnected.
            outputs: self
                .inner
                .tapscript_store
                .outputs()?
                .into_iter()
                .filter(|output| output.confirmed_height.is_some())
                .collect(),
            tip_height,
        })
    }

    /// Spend a tracked tapscript output by revealing leaf `leaf_index` of its
    /// tree: the caller's witness items (signature placeholders filled by the
    /// wallet), then the leaf and control block. Validated and queued through
    /// the block producer like every tapscript spend.
    ///
    /// Without a `lock_time` the spend carries the fork's replay-protection
    /// lock time, with a non-final input unless `sequence` says otherwise. With
    /// one, `sequence` defaults to final.
    pub async fn spend_tapscript(
        &self,
        outpoint: OutPoint,
        leaf_index: u32,
        witness: Vec<WitnessItem>,
        outputs: Vec<(Address, Amount)>,
        lock_time: Option<LockTime>,
        sequence: Option<Sequence>,
    ) -> Result<(Txid, Amount), error::Tapscript> {
        let store = &self.inner.tapscript_store;
        let output = store
            .get(outpoint)?
            .ok_or(error::Tapscript::UnknownOutput { outpoint })?;
        if !output.is_unspent() {
            return Err(error::Tapscript::AlreadySpent { outpoint });
        }
        if output.confirmed_height.is_none() {
            return Err(error::Tapscript::Unconfirmed { outpoint });
        }
        let tree = store
            .tree(output.tree_id)?
            .ok_or(error::Tapscript::UnknownTree {
                tree_id: output.tree_id,
            })?;
        let leaves = tree.leaf_scripts();
        let leaf =
            leaves
                .get(leaf_index as usize)
                .cloned()
                .ok_or(error::Tapscript::UnknownLeaf {
                    tree_id: tree.id,
                    leaf_index,
                })?;
        let info = taproot::leaf_tree(&leaves).map_err(error::Tapscript::BuildScript)?;
        let control =
            taproot::control_bytes(&info, &leaf).map_err(error::Tapscript::BuildScript)?;

        let mut tx_outputs = Vec::with_capacity(outputs.len());
        for (index, (address, amount)) in outputs.into_iter().enumerate() {
            let script_pubkey = address.script_pubkey();
            if amount.is_dust(&script_pubkey) {
                return Err(error::Tapscript::OutputBelowDust {
                    index,
                    amount,
                    script_pubkey,
                });
            }
            tx_outputs.push(TxOut {
                value: amount,
                script_pubkey,
            });
        }
        let (lock_time, default_sequence) = match lock_time {
            Some(lock_time) => (lock_time, Sequence::MAX),
            None => {
                let lock_time = self.spend_lock_time();
                (lock_time, crate::types::input_sequence(lock_time))
            }
        };
        let sequence = sequence.unwrap_or(default_sequence);
        let mut tx = taproot::single_input_tx(outpoint, tx_outputs, lock_time, sequence);
        let prevout = TxOut {
            value: Amount::from_sat(output.value_sats),
            script_pubkey: tree.script_pubkey(),
        };

        let needs_root = witness
            .iter()
            .any(|item| matches!(item, WitnessItem::WalletSignature { .. }));
        let root = if needs_root {
            Some(self.inner.p2qh_store.root_or_locked()?)
        } else {
            None
        };
        let key_count = store.key_count()?;
        let mut stack = Witness::new();
        for item in witness {
            match item {
                WitnessItem::Raw(bytes) => stack.push(bytes),
                WitnessItem::WalletSignature { key_index } => {
                    if key_index >= key_count {
                        return Err(error::Tapscript::UnknownKey { index: key_index });
                    }
                    let root = root
                        .as_ref()
                        .expect("root fetched when a signature is needed");
                    let key = tapscript_keypair(root, key_index)?;
                    let signature = taproot::script_path_signature(
                        &tx,
                        0,
                        std::slice::from_ref(&prevout),
                        &leaf,
                        &key,
                    )
                    .map_err(error::Tapscript::BuildScript)?;
                    stack.push(signature);
                }
            }
        }
        stack.push(leaf.as_bytes());
        stack.push(control);
        tx.input[0].witness = stack;

        let (txid, fee) = if crate::validator::tapscript::input_reveals_enforced_leaf(
            &tx.input[0].witness,
        ) {
            // A BIP360+ leaf: stock Core will not relay it, so it goes through
            // the block producer like every other tapscript spend.
            let (txid, fee) = self.inner.producer.submit_tapscript_spend(tx).await?;
            tracing::info!(%txid, %outpoint, %fee, leaf_index, "queued tapscript spend for block-template injection");
            (txid, fee)
        } else {
            // An ordinary Taproot leaf, which Core enforces and relays itself.
            let outputs_total = tx
                .output
                .iter()
                .try_fold(Amount::ZERO, |acc, o| acc.checked_add(o.value))
                .ok_or(error::Tapscript::NegativeFee {
                    input: prevout.value,
                    outputs: Amount::MAX_MONEY,
                })?;
            let fee =
                prevout
                    .value
                    .checked_sub(outputs_total)
                    .ok_or(error::Tapscript::NegativeFee {
                        input: prevout.value,
                        outputs: outputs_total,
                    })?;
            let txid = crate::rpc_client::broadcast_transaction(&self.inner.main_client, &tx)
                .await
                .map_err(|error| {
                    error::Tapscript::Broadcast(error::BitcoinCoreRPC {
                        method: "sendrawtransaction".to_owned(),
                        error,
                    })
                })?
                .ok_or(error::Tapscript::RejectedByNode)?;
            tracing::info!(%txid, %outpoint, %fee, leaf_index, "broadcast tapscript spend of a plain leaf");
            (txid, fee)
        };
        Ok((txid, fee))
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::hashes::Hash as _;

    use super::*;

    /// A reservation dropped before its spend was queued releases its coins;
    /// one kept marks them as held by a queued spend.
    #[test]
    fn coin_reservations_release_unless_kept() {
        let reserved = parking_lot::Mutex::new(std::collections::HashMap::new());
        let reserve = |byte: u8| {
            let txid = Txid::from_byte_array([byte; 32]);
            reserved.lock().insert(
                OutPoint {
                    txid: Txid::from_byte_array([0xee; 32]),
                    vout: u32::from(byte),
                },
                (txid, false),
            );
            CoinReservation {
                reserved: &reserved,
                txid,
                kept: false,
            }
        };
        drop(reserve(1));
        assert!(reserved.lock().is_empty(), "dropped before queueing");
        reserve(2).keep();
        let held: Vec<bool> = reserved
            .lock()
            .values()
            .map(|(_, queued)| *queued)
            .collect();
        assert_eq!(held, [true]);
    }
}
