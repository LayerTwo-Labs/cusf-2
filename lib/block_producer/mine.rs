//! Mining blocks without a wallet, backing
//! `MiningService.GenerateToAddress`. The coinbase pays out to a
//! caller-provided address. Blocks are constructed and their PoW ground
//! locally; on signet, the Bitcoin Core node's wallet also signs the block.

use std::{
    collections::HashSet,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use bitcoin::{
    Amount, Block, BlockHash, CompactTarget, FeeRate, Network, OutPoint, Script, ScriptBuf,
    Sequence, Transaction, TxIn, TxOut, Txid, Witness,
    absolute::{Height, LockTime},
    block::Version as BlockVersion,
    consensus::{
        Encodable as _,
        encode::{deserialize_hex, serialize_hex},
    },
    constants::SUBSIDY_HALVING_INTERVAL,
    hash_types::TxMerkleNode,
    hashes::Hash as _,
    opcodes::{OP_0, all::OP_RETURN},
    transaction::Version as TxVersion,
};
use bitcoin_jsonrpsee::{
    MainClient as _,
    client::{BlockTemplate, BlockTemplateRequest, MODE_PROPOSAL},
    jsonrpsee::{core::client::ClientT as _, http_client::HttpClient, rpc_params},
};
use serde::Deserialize;

use crate::{
    block_producer::{BlockProducer, error},
    mining::{self, SignetTxs},
    types::HeaderInfo,
};

/// The block interval signet blocks are timestamped towards.
const SIGNET_TARGET_BLOCK_INTERVAL: std::time::Duration = std::time::Duration::from_secs(600);

/// A signet block's time. Behind schedule, catch up halfway to now, like
/// Bitcoin Core's `contrib/signet/miner` with `--set-block-time`. Otherwise
/// now: stamping `interval` after the tip instead would run the chain ahead
/// of the clock with every block mined faster than that.
fn signet_block_time(tip_time: u64, now: u64, interval: Duration) -> u64 {
    let interval = interval.as_secs();
    let tip_age = now.saturating_sub(tip_time);
    if tip_age > interval {
        tip_time + tip_age.midpoint(interval)
    } else {
        now.max(tip_time + 1)
    }
}

/// The `getblocktemplate` rules for `network`. eCash nodes refuse a template
/// request without their rule; Bitcoin Core ignores rules it does not know.
fn gbt_rules(network: Network) -> Vec<String> {
    let mut rules = vec![
        "segwit".to_string(),
        crate::rpc_client::ECASH_TEMPLATE_RULE.to_string(),
    ];
    if network == Network::Signet {
        rules.push("signet".to_string());
    }
    rules
}

/// A block proposal's answer: a refusal is
/// [`error::QueueSpend::RejectedByNode`], except an `inconclusive` one (the
/// node is on another tip), which says nothing about the block and is
/// [`error::QueueSpend::TipMoved`].
fn proposal_verdict(verdict: Option<String>) -> Result<(), error::QueueSpend> {
    match verdict {
        None => Ok(()),
        Some(reason) if reason.starts_with("inconclusive") => Err(error::QueueSpend::TipMoved),
        Some(reason) => Err(error::QueueSpend::RejectedByNode { reason }),
    }
}

fn get_block_value(height: u32, fees: Amount, network: Network) -> Amount {
    let subsidy_sats = 50 * Amount::ONE_BTC.to_sat();
    let subsidy_halving_interval = match network {
        Network::Regtest => 150,
        _ => SUBSIDY_HALVING_INTERVAL,
    };
    let halvings = height / subsidy_halving_interval;
    if halvings >= 64 {
        fees
    } else {
        fees + Amount::from_sat(subsidy_sats >> halvings)
    }
}

/// What a block's header takes from its template.
#[derive(Clone, Copy)]
pub(super) struct TemplateHeader {
    bits: CompactTarget,
    mintime: u64,
}

impl BlockProducer {
    async fn fetch_block_template(
        &self,
        gbt_client: &HttpClient,
        rules: Vec<String>,
    ) -> Result<BlockTemplate, error::GetBlockTemplate> {
        gbt_client
            .get_block_template(BlockTemplateRequest {
                mode: None,
                data: None,
                rules,
                capabilities: HashSet::from(["coinbasetxn".to_string()]),
                long_poll_id: None,
            })
            .await
            .map_err(|err| error::GetBlockTemplate {
                source: err,
                template_error: self.last_gbt_error(),
            })
    }

    /// The `getblocktemplate` rules this chain needs.
    fn gbt_rules(&self) -> Vec<String> {
        gbt_rules(self.validator().network())
    }

    /// Ask the node whether a block of the queued spends plus `tx` on the
    /// validator's tip would be valid (`getblocktemplate` proposal mode,
    /// BIP23). That covers what the BIP360+ rules leave to the node: the
    /// taproot commitment, lock times, sequence locks, and every other
    /// input's own script.
    pub(super) async fn check_with_node(&self, tx: &Transaction) -> Result<(), error::QueueSpend> {
        // A queued spend of the same input (`tx` itself, or a conflict the
        // queue refuses afterwards) and its queued descendants stay out of
        // the proposal.
        let spends: HashSet<OutPoint> =
            tx.input.iter().map(|input| input.previous_output).collect();
        let snapshot = self.inner.pending.lock().snapshot();
        let mut txs: Vec<Transaction> = super::without_conflicts(snapshot, &spends)
            .into_iter()
            .map(|(queued, _, _)| queued)
            .collect();
        txs.push(tx.clone());
        self.propose(txs).await
    }

    /// Ask the node whether a block of `txs`, in order, on its tip would be
    /// valid; [`proposal_verdict`] reads its answer.
    pub(super) async fn propose(&self, txs: Vec<Transaction>) -> Result<(), error::QueueSpend> {
        let rules = self.gbt_rules();
        let (header, _) = self.node_view().await?;
        let block = self.finalize_block(ScriptBuf::new(), &[], txs, Amount::ZERO, &header)?;
        let verdict: Option<String> = self
            .main_client()
            .request(
                "getblocktemplate",
                rpc_params![BlockTemplateRequest {
                    mode: Some(MODE_PROPOSAL.into()),
                    data: Some(serialize_hex(&block).into()),
                    rules,
                    capabilities: HashSet::new(),
                    long_poll_id: None,
                }],
            )
            .await
            .map_err(error::BitcoinCoreRPC::of("getblocktemplate"))?;
        proposal_verdict(verdict)
    }

    /// The node's header fields for the next block, and
    /// [`Self::min_queue_fee_rate`]. Cached until the validator's tip moves,
    /// so a submission costs no full template.
    pub(super) async fn node_view(
        &self,
    ) -> Result<(TemplateHeader, FeeRate), error::BitcoinCoreRPC> {
        #[derive(serde::Deserialize)]
        struct MempoolInfo {
            /// BTC per kvB.
            mempoolminfee: f64,
        }
        let tip = self.validator().try_get_mainchain_tip().ok().flatten();
        if let Some((cached_tip, header, fee_rate)) = *self.inner.node_view.lock()
            && Some(cached_tip) == tip
        {
            return Ok((header, fee_rate));
        }
        let template = self
            .main_client()
            .get_block_template(BlockTemplateRequest {
                mode: None,
                data: None,
                rules: self.gbt_rules(),
                capabilities: HashSet::new(),
                long_poll_id: None,
            })
            .await
            .map_err(error::BitcoinCoreRPC::of("getblocktemplate"))?;
        let header = TemplateHeader {
            bits: template.compact_target,
            mintime: template.mintime,
        };
        let info: MempoolInfo = self
            .main_client()
            .request("getmempoolinfo", rpc_params![])
            .await
            .map_err(error::BitcoinCoreRPC::of("getmempoolinfo"))?;
        let sat_per_kvb = (info.mempoolminfee * 100_000_000.0).round() as u64;
        let fee_rate =
            FeeRate::from_sat_per_kwu(sat_per_kvb.div_ceil(4)).max(FeeRate::BROADCAST_MIN);
        if let Some(tip) = tip {
            *self.inner.node_view.lock() = Some((tip, header, fee_rate));
        }
        Ok((header, fee_rate))
    }

    /// The served template's txs with their fees, and its header fields.
    async fn select_block_txs(
        &self,
        mainchain_tip: BlockHash,
    ) -> Result<(Vec<(Transaction, Amount)>, TemplateHeader), error::SelectBlockTxs> {
        let rules = self.gbt_rules();
        let gbt_client = self
            .gbt_client()
            .ok_or(error::SelectBlockTxs::NoBlockTemplateServer)?;
        let template = self.fetch_block_template(gbt_client, rules).await?;
        let template_header = TemplateHeader {
            bits: template.compact_target,
            mintime: template.mintime,
        };

        // The template is built on its server's tip. We build on the
        // validator's. If those disagree one of them is still catching up, and
        // mixing the template's tx set onto a different parent yields a block
        // Core rejects as `inconclusive`. Say so plainly instead.
        if template.prev_blockhash != mainchain_tip {
            return Err(error::SelectBlockTxs::TemplateTipMismatch {
                template_tip: template.prev_blockhash,
                validator_tip: mainchain_tip,
            });
        }

        let mut res = Vec::with_capacity(template.transactions.len());
        for template_tx in template.transactions {
            let txid = template_tx.txid;
            let transaction: Transaction =
                bitcoin::consensus::deserialize(&template_tx.data).map_err(|err| {
                    error::SelectBlockTxs::DecodeTemplateTransaction { txid, source: err }
                })?;
            let fee = template_tx.fee.to_unsigned().map_err(|_| {
                error::SelectBlockTxs::NegativeTemplateTransactionFee {
                    txid,
                    fee: template_tx.fee,
                }
            })?;
            res.push((transaction, fee));
        }

        Ok((res, template_header))
    }

    /// Construct a coinbase tx paying out to `coinbase_spk`.
    fn finalize_coinbase(
        &self,
        best_block_height: u32,
        coinbase_spk: ScriptBuf,
        coinbase_outputs: &[TxOut],
        fees: Amount,
    ) -> Transaction {
        let script_sig = bitcoin::blockdata::script::Builder::new()
            .push_int((best_block_height + 1) as i64)
            .push_opcode(OP_0)
            .into_script();
        let value = get_block_value(best_block_height + 1, fees, self.validator().network());
        let output = if value > Amount::ZERO {
            vec![TxOut {
                script_pubkey: coinbase_spk,
                value,
            }]
        } else {
            vec![TxOut {
                script_pubkey: ScriptBuf::builder().push_opcode(OP_RETURN).into_script(),
                value: Amount::ZERO,
            }]
        };
        Transaction {
            version: TxVersion::TWO,
            lock_time: LockTime::Blocks(Height::ZERO),
            input: vec![TxIn {
                previous_output: bitcoin::OutPoint {
                    txid: Txid::all_zeros(),
                    vout: 0xFFFF_FFFF,
                },
                sequence: Sequence::MAX,
                witness: Witness::new(),
                script_sig,
            }],
            output: [&output, coinbase_outputs].concat(),
        }
    }

    /// Now, or on signet catching up with a stale tip. Either way after the
    /// tip, so blocks mined faster than once per second are not rejected as
    /// `time-too-old`.
    fn block_time(
        &self,
        tip_header: &HeaderInfo,
        template: &TemplateHeader,
    ) -> Result<u32, std::time::SystemTimeError> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let tip_time = u64::from(tip_header.timestamp);
        let time = if self.signet_challenge().is_some() {
            signet_block_time(tip_time, now, SIGNET_TARGET_BLOCK_INTERVAL)
        } else {
            now.max(tip_time + 1)
        };
        Ok(time.max(template.mintime) as u32)
    }

    /// Finalize a new block by constructing the coinbase tx
    fn finalize_block(
        &self,
        coinbase_spk: ScriptBuf,
        coinbase_outputs: &[TxOut],
        transactions: Vec<Transaction>,
        fees: Amount,
        template: &TemplateHeader,
    ) -> Result<Block, error::FinalizeBlock> {
        let best_block_hash = self.validator().get_mainchain_tip()?;
        let tip_header = self.validator().get_header_info(&best_block_hash)?;
        let best_block_height = tip_header.height;
        tracing::trace!(%best_block_hash, %best_block_height, "Found mainchain tip");

        let coinbase_tx =
            self.finalize_coinbase(best_block_height, coinbase_spk, coinbase_outputs, fees);
        let txdata = std::iter::once(coinbase_tx).chain(transactions).collect();
        let header = bitcoin::block::Header {
            version: BlockVersion::NO_SOFT_FORK_SIGNALLING,
            prev_blockhash: best_block_hash,
            // computed after the witness commitment is added to the coinbase
            merkle_root: TxMerkleNode::all_zeros(),
            time: self.block_time(&tip_header, template)?,
            bits: template.bits,
            nonce: 0,
        };
        let mut block = Block { header, txdata };
        mining::add_witness_commitment(&mut block);
        Ok(block)
    }

    /// Solve the signet challenge with the Bitcoin Core node's wallet.
    async fn sign_signet_block(
        &self,
        block: &mut Block,
        challenge: &Script,
    ) -> Result<(), error::SignSignetBlock> {
        #[derive(Deserialize)]
        struct Signed {
            hex: String,
            complete: bool,
        }
        let SignetTxs { to_spend, to_sign } = SignetTxs::new(block, challenge)?;
        let prevtxs = serde_json::json!([{
            "txid": to_spend.compute_txid(),
            "vout": 0,
            "scriptPubKey": challenge.to_hex_string(),
            "amount": 0,
        }]);
        let signed: Signed = self
            .main_client()
            .request(
                "signrawtransactionwithwallet",
                rpc_params![serialize_hex(&to_sign), prevtxs],
            )
            .await
            .map_err(error::BitcoinCoreRPC::of("signrawtransactionwithwallet"))?;
        if !signed.complete {
            return Err(error::SignSignetBlock::Unsolved);
        }
        let signed: Transaction = deserialize_hex(&signed.hex)?;
        let () = mining::add_signet_solution(
            block,
            &signed.input[0].script_sig,
            &signed.input[0].witness,
        )?;
        Ok(())
    }

    /// Mine a block
    async fn mine(
        &self,
        coinbase_spk: ScriptBuf,
        coinbase_outputs: &[TxOut],
        transactions: Vec<Transaction>,
        fees: Amount,
        template: &TemplateHeader,
    ) -> Result<BlockHash, error::Mine> {
        let transaction_count = transactions.len();

        let mut block =
            self.finalize_block(coinbase_spk, coinbase_outputs, transactions, fees, template)?;
        if let Some(challenge) = self.signet_challenge() {
            let () = self.sign_signet_block(&mut block, challenge).await?;
        }
        let header = block.header;
        block.header = tokio::task::spawn_blocking(move || mining::grind(header))
            .await?
            .ok_or(error::Mine::NonceSpaceExhausted)?;
        let mut block_bytes = vec![];
        block
            .consensus_encode(&mut block_bytes)
            .map_err(error::EncodeBlock)?;
        if let Some(reason) = self
            .main_client()
            .submit_block(hex::encode(block_bytes))
            .await
            .map_err(error::BitcoinCoreRPC::of("submitblock"))?
        {
            // A queued spend the node refuses would spoil every later
            // template too. Keep the queue out of templates until the node
            // has been asked about it, which drops only what it refuses: the
            // block may have been refused for another reason.
            if transaction_count > 0 {
                tracing::warn!(%reason, "block rejected; rechecking the queued spends");
                self.inner.pending.lock().mark_for_recheck();
                self.inner.template_snapshots.lock().clear();
            }
            return Err(error::Mine::BlockRejected { reason });
        }
        let block_hash = block.header.block_hash();
        tracing::info!(%block_hash, %transaction_count, "Submitted block");
        let () = self.await_block_connection(block_hash).await?;
        Ok(block_hash)
    }

    /// Wait until the validator has processed `block_hash`. A successful
    /// `submitblock` only means Bitcoin Core accepted the block. The
    /// enforcer syncs it asynchronously, so returning before the validator
    /// has caught up would let the next block template build on a stale
    /// tip, which again would lead to Bitcoin Core rejecting blocks as duplicate.
    async fn await_block_connection(
        &self,
        block_hash: BlockHash,
    ) -> Result<(), error::AwaitBlockConnection> {
        const TIMEOUT: Duration = Duration::from_secs(10);
        const POLL_INTERVAL: Duration = Duration::from_millis(25);
        let poll = async {
            loop {
                // Block info is written in the same DB transaction that
                // advances the validator tip, so once it is present the
                // validator's view includes `block_hash`, even if the tip
                // has since moved past it.
                if self
                    .validator()
                    .try_get_block_infos(&block_hash, 0)?
                    .is_some()
                {
                    return Ok(());
                }
                tokio::time::sleep(POLL_INTERVAL).await;
            }
        };
        tokio::time::timeout(TIMEOUT, poll)
            .await
            .map_err(|_elapsed| error::AwaitBlockConnection::Timeout {
                block_hash,
                timeout: TIMEOUT,
            })?
    }

    pub async fn verify_can_mine(&self) -> Result<(), error::VerifyCanMine> {
        let challenge = match self.validator().network() {
            // Mining on regtest always works.
            bitcoin::Network::Regtest => return Ok(()),
            // On signet, the node's wallet has to solve the signet challenge.
            // Challenges can be complex, but the typical one is just a script
            // pubkey belonging to the signet creator's wallet: check that the
            // node's wallet owns the corresponding address.
            bitcoin::Network::Signet => self
                .signet_challenge()
                .ok_or(error::VerifyCanMine::NoSignetChallengeFound)?,
            network => {
                return Err(error::VerifyCanMine::Network(network));
            }
        };

        let address = bitcoin::Address::from_script(challenge, bitcoin::params::Params::SIGNET)?;

        let address_info = self
            .main_client()
            .get_address_info(address.as_unchecked())
            .await
            .map_err(error::BitcoinCoreRPC::of("getaddressinfo"))?;

        if !address_info.is_mine {
            return Err(error::VerifyCanMine::SignetChallengeAddressMissing(address));
        }

        tracing::debug!("verified ability to solve signet challenge");
        Ok(())
    }

    /// Build and mine a single block from the served template, paying the
    /// block reward to `coinbase_addr`. The caller is responsible for verifying
    /// that mining is possible (see [`Self::verify_can_mine`]).
    pub async fn generate_block(
        &self,
        coinbase_addr: bitcoin::Address,
    ) -> Result<BlockHash, error::GenerateBlock> {
        let coinbase_spk = coinbase_addr.script_pubkey();
        let Some(mainchain_tip) = self.validator().try_get_mainchain_tip()? else {
            return Err(error::GenerateBlock::ValidatorNotSynced);
        };
        let (selected, template) = self.select_block_txs(mainchain_tip).await?;
        let fees = selected.iter().map(|(_tx, fee)| *fee).sum();
        let transactions: Vec<_> = selected.into_iter().map(|(tx, _fee)| tx).collect();

        tracing::info!(
            transactions = %transactions.len(),
            %fees,
            "Mining block",
        );

        let block_hash = self
            .mine(coinbase_spk, &[], transactions, fees, &template)
            .await?;
        Ok(block_hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// eCash nodes refuse a template request without their rule, on every
    /// chain; signet also needs its own.
    #[test]
    fn template_requests_name_the_ecash_rule() {
        for network in [Network::Bitcoin, Network::Regtest, Network::Signet] {
            let rules = gbt_rules(network);
            assert!(rules.iter().any(|rule| rule == "segwit"));
            assert!(
                rules
                    .iter()
                    .any(|rule| rule == crate::rpc_client::ECASH_TEMPLATE_RULE)
            );
            assert_eq!(
                rules.iter().any(|rule| rule == "signet"),
                network == Network::Signet
            );
        }
    }

    /// An inconclusive proposal says nothing about the spends.
    #[test]
    fn inconclusive_proposals_mean_the_tip_moved() {
        assert!(proposal_verdict(None).is_ok());
        assert!(matches!(
            proposal_verdict(Some("inconclusive-not-best-prevblk".into())),
            Err(error::QueueSpend::TipMoved)
        ));
        assert!(matches!(
            proposal_verdict(Some("bad-txns-inputs-missingorspent".into())),
            Err(error::QueueSpend::RejectedByNode { .. })
        ));
    }
}
