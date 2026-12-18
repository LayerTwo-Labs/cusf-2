//! Steps the BIP360+ trials share: setup options, wallet RPCs for P2QH,
//! tapscript and vault coins, mining from the enforcer's template or the
//! node's, and the enforcer's verdict on a block.

use std::{collections::HashMap, time::Duration};

use bip360p_enforcer_lib::proto::{
    common::{Hex, ReverseHex},
    mainchain::{
        CompleteUnvaultRequest, CompleteUnvaultResponse, ConfigureVaultRequest,
        CreateP2qhAddressRequest, GetVaultInfoRequest, GetVaultInfoResponse,
        ListP2qhOutputsRequest, ListP2qhOutputsResponse, ListTapscriptOutputsRequest, P2qhScheme,
        RecoverVaultRequest, RecoverVaultResponse, SendTransactionRequest, SendTransactionResponse,
        SpendP2qhRequest, SpendP2qhResponse, SpendTapscriptRequest, SpendTapscriptResponse,
        TapscriptOutput, TriggerUnvaultRequest, TriggerUnvaultResponse, TxOutput, VaultConfig,
        VaultOutput, WitnessItem, list_p2qh_outputs_response,
    },
    wrap_u64,
};
use bitcoin::{Address, BlockHash, OutPoint, Transaction, Txid};
use buffa::MessageField;
use connectrpc::ConnectError;
use cusf_enforcer_mempool::server::RpcClient as _;
use futures::channel::mpsc;

use crate::{
    bip360_enforce,
    block_verdict::{Expect, assert_enforcer_verdict},
    integration_test::wait_for_wallet_sync,
    mine::{mine, wait_for_tx_in_block_template},
    setup::{EnforcerWallet, Mode, PostSetup, PreSetup, SetupOpts, best_block_hash},
};

/// The BIP39 test mnemonic. Fixed, so a trial can wipe the wallet and restore
/// it from the same seed.
pub const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
/// How long the enforcer gets to reach a verdict on a block.
pub const VERDICT_TIMEOUT: Duration = Duration::from_secs(20);
/// Key generation for a restore runs in the background once the wallet
/// reaches the tip; give it time.
const RECOVERY_DEADLINE: Duration = Duration::from_secs(420);

/// Setup for a wallet created from [`MNEMONIC`].
#[must_use]
pub fn fixed_seed_setup_opts() -> SetupOpts {
    SetupOpts {
        wallet_mnemonic: Some(MNEMONIC.to_owned()),
        ..Default::default()
    }
}

/// Setup for a template server without a wallet. The node gets `-txindex`:
/// the enforcer's mempool sync needs it to price a spend of a confirmed
/// output, and the harness only sets it for a wallet-enabled enforcer.
#[must_use]
pub fn wallet_less_setup_opts() -> SetupOpts {
    SetupOpts {
        bitcoind_args: vec!["-txindex".to_owned()],
        enforcer_wallet: EnforcerWallet::Disabled,
        ..Default::default()
    }
}

/// A validator-only enforcer (no wallet, [`Mode::NoMempool`]) started with
/// `enforcer_args` and synced to a chain of `blocks` blocks mined to the
/// node's wallet, so the coinbases at heights `1..=blocks - 100` are mature.
pub async fn validator_only_setup(
    pre_setup: PreSetup,
    enforcer_args: Vec<String>,
    blocks: u32,
    res_tx: mpsc::UnboundedSender<anyhow::Result<()>>,
) -> anyhow::Result<PostSetup> {
    wallet_less_setup(pre_setup, Mode::NoMempool, enforcer_args, blocks, res_tx).await
}

/// [`validator_only_setup`] in `mode`. In [`Mode::Mempool`] the node gets
/// `-txindex`, which the enforcer's mempool sync needs without a wallet.
pub async fn wallet_less_setup(
    pre_setup: PreSetup,
    mode: Mode,
    enforcer_args: Vec<String>,
    blocks: u32,
    res_tx: mpsc::UnboundedSender<anyhow::Result<()>>,
) -> anyhow::Result<PostSetup> {
    let opts: SetupOpts = SetupOpts {
        enforcer_args,
        ..if matches!(mode, Mode::Mempool) {
            wallet_less_setup_opts()
        } else {
            SetupOpts {
                enforcer_wallet: EnforcerWallet::Disabled,
                ..SetupOpts::default()
            }
        }
    };
    let post_setup = pre_setup.setup(mode, opts, res_tx).await?;
    bip360_enforce::wait_for_enforcer_synced(&post_setup).await?;
    bip360_enforce::generate_blocks(&post_setup, blocks).await?;
    bip360_enforce::wait_for_enforcer_synced(&post_setup).await?;
    Ok(post_setup)
}

/// Pay `destinations` from the enforcer wallet and return the txid, to be
/// mined with [`mine_with`].
pub async fn send(
    post_setup: &mut PostSetup,
    destinations: HashMap<String, u64>,
) -> anyhow::Result<Txid> {
    let response: SendTransactionResponse = post_setup
        .wallet_service_client
        .send_transaction(SendTransactionRequest {
            destinations: destinations.into_iter().collect(),
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(response
        .txid
        .into_option()
        .ok_or_else(|| anyhow::anyhow!("SendTransaction returned no txid"))?
        .decode::<SendTransactionResponse, _>("txid")?)
}

/// Mine one block from the enforcer's template carrying every one of `txids`,
/// check the enforcer accepted it, and return its hash.
///
/// Waits for each transaction to reach the template first: a wallet send gets
/// there through the node's mempool, after the RPC that made it has returned.
pub async fn mine_with(post_setup: &mut PostSetup, txids: &[Txid]) -> anyhow::Result<BlockHash> {
    for txid in txids {
        wait_for_tx_in_block_template(post_setup, txid).await?;
    }
    mine(post_setup, 1).await?;
    wait_for_wallet_sync(post_setup).await?;
    let hash = best_block_hash(&post_setup.bitcoind_client).await?;
    assert_enforcer_verdict(post_setup, hash, Expect::Accepted, VERDICT_TIMEOUT).await?;
    Ok(hash)
}

/// A new P2QH address of `scheme` from the enforcer wallet.
pub async fn new_p2qh_address(
    post_setup: &mut PostSetup,
    scheme: P2qhScheme,
) -> anyhow::Result<String> {
    Ok(post_setup
        .wallet_service_client
        .create_p2qh_address(CreateP2qhAddressRequest {
            scheme: scheme.into(),
        })
        .await?
        .into_owned()
        .address)
}

/// Pay `sats` to a new address of each of `schemes` in one confirmed
/// transaction; returns the P2QH outputs, in the order of `schemes`.
pub async fn fund_p2qh_outputs(
    post_setup: &mut PostSetup,
    schemes: &[P2qhScheme],
    sats: u64,
) -> anyhow::Result<Vec<OutPoint>> {
    let mut addresses = Vec::new();
    for scheme in schemes {
        addresses.push(new_p2qh_address(post_setup, *scheme).await?);
    }
    let destinations: HashMap<String, u64> = addresses
        .iter()
        .map(|address| (address.clone(), sats))
        .collect();
    let txid = send(post_setup, destinations).await?;
    mine_with(post_setup, &[txid]).await?;
    let funding: Transaction = bitcoin::consensus::encode::deserialize_hex(
        &crate::util::node_rpc(
            &post_setup.bitcoind_client,
            "getrawtransaction",
            [txid.to_string()],
        )
        .await?,
    )?;
    let network = bitcoin::Network::Regtest;
    addresses
        .iter()
        .map(|address| {
            let spk = address
                .parse::<bitcoin::Address<_>>()?
                .require_network(network)?
                .script_pubkey();
            let vout = funding
                .output
                .iter()
                .position(|output| output.script_pubkey == spk)
                .ok_or_else(|| anyhow::anyhow!("{txid} does not pay {address}"))?;
            Ok(OutPoint {
                txid,
                vout: vout as u32,
            })
        })
        .collect()
}

/// A spend `SpendP2qh` queued.
pub struct P2qhSpend {
    pub txid: Txid,
    pub change_sats: u64,
    pub change_address: String,
}

/// Queue a spend of the P2QH output `coin`, paying `amount_sats` to
/// `destination`. `fee_sats: None` leaves the fee to the wallet.
pub async fn spend_p2qh_for_fee(
    post_setup: &mut PostSetup,
    coin: OutPoint,
    destination: &str,
    amount_sats: u64,
    fee_sats: Option<u64>,
) -> anyhow::Result<P2qhSpend> {
    let spend: SpendP2qhResponse = post_setup
        .wallet_service_client
        .spend_p2qh(SpendP2qhRequest {
            txid: MessageField::some(ReverseHex::encode(&coin.txid)),
            vout: coin.vout,
            destination: destination.to_owned(),
            amount_sats,
            fee_sats: fee_sats.map_or_else(MessageField::none, wrap_u64),
        })
        .await?
        .into_owned();
    Ok(P2qhSpend {
        txid: spend
            .txid
            .into_option()
            .ok_or_else(|| anyhow::anyhow!("SpendP2qh returned no txid"))?
            .decode::<SpendP2qhResponse, _>("txid")?,
        change_sats: spend.change_sats,
        change_address: spend.change_address,
    })
}

/// Queue a spend of the P2QH output `coin`, paying `amount_sats` to
/// `destination` with `fee_sats`; returns its txid.
pub async fn spend_p2qh(
    post_setup: &mut PostSetup,
    coin: OutPoint,
    destination: &str,
    amount_sats: u64,
    fee_sats: u64,
) -> anyhow::Result<Txid> {
    let spend =
        spend_p2qh_for_fee(post_setup, coin, destination, amount_sats, Some(fee_sats)).await?;
    Ok(spend.txid)
}

/// The wallet's P2QH outputs, as `ListP2qhOutputs` reports them, each with its
/// txid decoded.
async fn p2qh_outputs(
    post_setup: &mut PostSetup,
) -> anyhow::Result<Vec<(Txid, list_p2qh_outputs_response::Output)>> {
    post_setup
        .wallet_service_client
        .list_p2qh_outputs(ListP2qhOutputsRequest::default())
        .await?
        .into_owned()
        .outputs
        .into_iter()
        .map(|output| {
            let txid = output
                .txid
                .clone()
                .into_option()
                .ok_or_else(|| anyhow::anyhow!("ListP2qhOutputs entry missing txid"))?
                .decode::<ListP2qhOutputsResponse, _>("txid")?;
            Ok((txid, output))
        })
        .collect()
}

/// The outpoints `ListP2qhOutputs` reports as the wallet's.
pub async fn listed_p2qh_outputs(post_setup: &mut PostSetup) -> anyhow::Result<Vec<OutPoint>> {
    Ok(p2qh_outputs(post_setup)
        .await?
        .into_iter()
        .map(|(txid, output)| OutPoint {
            txid,
            vout: output.vout,
        })
        .collect())
}

/// The wallet's P2QH output that `txid` created, if `ListP2qhOutputs` has one.
pub async fn find_p2qh_output(
    post_setup: &mut PostSetup,
    txid: Txid,
) -> anyhow::Result<Option<list_p2qh_outputs_response::Output>> {
    Ok(p2qh_outputs(post_setup)
        .await?
        .into_iter()
        .find_map(|(out_txid, output)| (out_txid == txid).then_some(output)))
}

/// After a restore from the seed, wait until the wallet lists every one of
/// `coins` as its P2QH output again.
pub async fn wait_for_recovered_p2qh(
    post_setup: &mut PostSetup,
    coins: &[OutPoint],
) -> anyhow::Result<()> {
    let deadline = tokio::time::Instant::now() + RECOVERY_DEADLINE;
    loop {
        let listed = listed_p2qh_outputs(post_setup).await?;
        let recovered = coins.iter().filter(|coin| listed.contains(coin)).count();
        if recovered == coins.len() {
            return Ok(());
        }
        anyhow::ensure!(
            tokio::time::Instant::now() < deadline,
            "only {recovered} of {} P2QH coins were recovered within {RECOVERY_DEADLINE:?}",
            coins.len()
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// The transactions the enforcer's block template carries now.
pub async fn template_transactions(post_setup: &PostSetup) -> anyhow::Result<Vec<Transaction>> {
    let mut request = bitcoin_jsonrpsee::client::BlockTemplateRequest::default();
    request.capabilities.insert("coinbasetxn".to_owned());
    let template = crate::util::expect_block_template(
        post_setup.gbt_client.get_block_template(request).await?,
    )?;
    template
        .transactions
        .iter()
        .map(|tx| Ok(bitcoin::consensus::deserialize(&tx.data)?))
        .collect()
}

/// The queued transaction `txid`, once the enforcer's template carries it.
pub async fn template_transaction(
    post_setup: &PostSetup,
    txid: Txid,
) -> anyhow::Result<Transaction> {
    wait_for_tx_in_block_template(post_setup, &txid).await?;
    template_transactions(post_setup)
        .await?
        .into_iter()
        .find(|tx| tx.compute_txid() == txid)
        .ok_or_else(|| anyhow::anyhow!("{txid} left the enforcer's template"))
}

/// A block of `txs` built on the node's own template, not yet submitted.
pub async fn build_on_node(
    post_setup: &mut PostSetup,
    txs: Vec<Transaction>,
) -> anyhow::Result<bitcoin::Block> {
    let (template, coinbase) = bip360_enforce::prepare_coinbase(post_setup).await?;
    bip360_enforce::build_block_with_coinbase(&template, coinbase, txs).await
}

/// Mine `txs` into a block built on the node's own template and handed
/// straight to the node, as a miner that does not use the enforcer's template
/// server would; returns the block's hash.
pub async fn mine_on_node(
    post_setup: &mut PostSetup,
    txs: Vec<Transaction>,
) -> anyhow::Result<BlockHash> {
    let block = build_on_node(post_setup, txs).await?;
    bip360_enforce::submit_block(post_setup, &block).await
}

/// [`mine_on_node`], then check the enforcer's verdict on the block within
/// `timeout` and wait for the enforcer to resettle (a rejection reverts the
/// node's tip); returns the block's hash.
pub async fn submit_and_expect(
    post_setup: &mut PostSetup,
    txs: Vec<Transaction>,
    expect: Expect,
    timeout: Duration,
) -> anyhow::Result<BlockHash> {
    let block_hash = mine_on_node(post_setup, txs).await?;
    tracing::info!(%block_hash, "submitted a hand-built block");
    assert_enforcer_verdict(post_setup, block_hash, expect, timeout).await?;
    bip360_enforce::wait_for_enforcer_synced(post_setup).await?;
    Ok(block_hash)
}

/// The txids of the block `hash`, in block order.
pub async fn block_txids(post_setup: &PostSetup, hash: BlockHash) -> anyhow::Result<Vec<Txid>> {
    let json = crate::util::node_rpc(
        &post_setup.bitcoind_client,
        "getblock",
        [hash.to_string(), "1".to_owned()],
    )
    .await?;
    #[derive(serde::Deserialize)]
    struct Block {
        tx: Vec<Txid>,
    }
    Ok(serde_json::from_str::<Block>(&json)?.tx)
}

/// The block on the active chain that `txid` is confirmed in, if any.
pub async fn confirmed_in(post_setup: &PostSetup, txid: Txid) -> anyhow::Result<Option<BlockHash>> {
    // Unknown to the node, or known only from a block no longer on the active
    // chain, which the transaction index still names with no confirmations.
    let Ok(raw) = crate::util::node_rpc(
        &post_setup.bitcoind_client,
        "getrawtransaction",
        [txid.to_string(), "true".to_owned()],
    )
    .await
    else {
        return Ok(None);
    };
    let tx: serde_json::Value = serde_json::from_str(&raw)?;
    if tx["confirmations"].as_u64().unwrap_or(0) == 0 {
        return Ok(None);
    }
    Ok(tx["blockhash"].as_str().map(str::parse).transpose()?)
}

/// Pay `sats` to each of `count` outputs of the OP_CAT leaf anyone can
/// satisfy, from the coinbase at `coinbase_height` (mature, and the node
/// wallet's), in one confirmed transaction; returns the outputs.
pub async fn fund_cat_outputs(
    post_setup: &mut PostSetup,
    coinbase_height: u32,
    count: u32,
    sats: u64,
) -> anyhow::Result<Vec<OutPoint>> {
    use bitcoin::{Amount, TxOut};

    let (cat_spk, _address) =
        crate::tapscript_build::leaf_output(&crate::tapscript_build::cat_leaf());
    let fee = Amount::from_sat(10_000);
    let mut outputs = vec![
        TxOut {
            value: Amount::from_sat(sats),
            script_pubkey: cat_spk,
        };
        count as usize
    ];
    outputs.push(TxOut {
        value: Amount::from_btc(50.0)? - Amount::from_sat(sats * u64::from(count)) - fee,
        script_pubkey: post_setup.mining_address.script_pubkey(),
    });
    let funding = bip360_enforce::coinbase_funding_tx(post_setup, coinbase_height, outputs).await?;
    let txid = funding.compute_txid();
    crate::util::node_rpc(
        &post_setup.bitcoind_client,
        "sendrawtransaction",
        [bitcoin::consensus::encode::serialize_hex(&funding)],
    )
    .await?;
    wait_for_tx_in_block_template(post_setup, &txid).await?;
    mine(post_setup, 1).await?;
    bip360_enforce::wait_for_enforcer_synced(post_setup).await?;
    Ok((0..count).map(|vout| OutPoint { txid, vout }).collect())
}

/// Hand `tx` to the enforcer's `SubmitTapscriptSpend`.
pub async fn submit_tapscript_spend(
    post_setup: &mut PostSetup,
    tx: &Transaction,
) -> Result<Txid, ConnectError> {
    use bip360p_enforcer_lib::proto::{
        common::ConsensusHex,
        mainchain::{SubmitTapscriptSpendRequest, SubmitTapscriptSpendResponse},
    };

    let response = post_setup
        .mining_service_client
        .submit_tapscript_spend(SubmitTapscriptSpendRequest {
            raw_transaction: MessageField::some(ConsensusHex::encode(tx)),
        })
        .await?
        .into_owned();
    response
        .txid
        .into_option()
        .ok_or_else(|| ConnectError::internal("SubmitTapscriptSpend returned no txid"))?
        .decode::<SubmitTapscriptSpendResponse, _>("txid")
        .map_err(|err| ConnectError::internal(err.to_string()))
}

/// A literal witness item for `SpendTapscript`.
#[must_use]
pub fn raw_witness_item(bytes: &[u8]) -> WitnessItem {
    WitnessItem {
        raw: MessageField::some(Hex::encode(&bytes)),
        wallet_signature_key: MessageField::none(),
    }
}

/// A tapscript output the wallet tracks.
#[derive(Debug)]
pub struct TapscriptCoin {
    pub outpoint: OutPoint,
    pub value_sats: u64,
    pub confirmed_height: u32,
    /// The transaction that spent it, if any.
    pub spent_by: Option<Txid>,
}

/// The wallet's tapscript outputs, as `ListTapscriptOutputs` reports them.
pub async fn listed_tapscript_outputs(
    post_setup: &mut PostSetup,
) -> anyhow::Result<Vec<TapscriptCoin>> {
    post_setup
        .wallet_service_client
        .list_tapscript_outputs(ListTapscriptOutputsRequest::default())
        .await?
        .into_owned()
        .outputs
        .into_iter()
        .map(|output| {
            Ok(TapscriptCoin {
                outpoint: OutPoint {
                    txid: output
                        .txid
                        .clone()
                        .into_option()
                        .ok_or_else(|| anyhow::anyhow!("tapscript output without txid"))?
                        .decode::<TapscriptOutput, _>("txid")?,
                    vout: output.vout,
                },
                value_sats: output.value_sats,
                confirmed_height: output.confirmed_height,
                spent_by: output
                    .spent_by
                    .clone()
                    .into_option()
                    .map(|txid| txid.decode::<TapscriptOutput, _>("spent_by"))
                    .transpose()?,
            })
        })
        .collect()
}

/// Queue a spend of the tapscript output `coin` by its leaf `leaf_index`,
/// paying `amount_sats` to `to`.
pub async fn spend_tapscript(
    post_setup: &mut PostSetup,
    coin: OutPoint,
    leaf_index: u32,
    witness: Vec<WitnessItem>,
    to: &Address,
    amount_sats: u64,
) -> Result<Txid, ConnectError> {
    let response: SpendTapscriptResponse = post_setup
        .wallet_service_client
        .spend_tapscript(SpendTapscriptRequest {
            txid: MessageField::some(ReverseHex::encode(&coin.txid)),
            vout: coin.vout,
            leaf_index,
            witness,
            outputs: vec![TxOutput {
                address: to.to_string(),
                value_sats: amount_sats,
            }],
            lock_time: MessageField::none(),
            sequence: MessageField::none(),
        })
        .await?
        .into_owned();
    response
        .txid
        .into_option()
        .ok_or_else(|| ConnectError::internal("SpendTapscript returned no txid"))?
        .decode::<SpendTapscriptResponse, _>("txid")
        .map_err(|err| ConnectError::internal(err.to_string()))
}

/// `ConfigureVault` with `recovery_key` and `spend_delay_blocks`; returns the
/// vault's configuration and how many outputs already paying it were found.
pub async fn configure_vault(
    post_setup: &mut PostSetup,
    recovery_key: &str,
    spend_delay_blocks: u32,
) -> anyhow::Result<(VaultConfig, u32)> {
    let response = post_setup
        .wallet_service_client
        .configure_vault(ConfigureVaultRequest {
            recovery_key: recovery_key.to_owned(),
            spend_delay_blocks,
        })
        .await?
        .into_owned();
    let config = response
        .config
        .into_option()
        .ok_or_else(|| anyhow::anyhow!("ConfigureVault returned no config"))?;
    Ok((config, response.discovered_outputs))
}

/// Start a withdrawal of all of vault output `coin` to `destination`; returns
/// the trigger output.
pub async fn trigger_unvault(
    post_setup: &mut PostSetup,
    coin: OutPoint,
    destination: &Address,
) -> anyhow::Result<OutPoint> {
    let trigger: TriggerUnvaultResponse = post_setup
        .wallet_service_client
        .trigger_unvault(TriggerUnvaultRequest {
            txid: MessageField::some(ReverseHex::encode(&coin.txid)),
            vout: coin.vout,
            destination: destination.to_string(),
            amount_sats: 0,
            withdrawal_fee_sats: MessageField::none(),
        })
        .await?
        .into_owned();
    Ok(OutPoint {
        txid: trigger
            .txid
            .into_option()
            .ok_or_else(|| anyhow::anyhow!("TriggerUnvault returned no txid"))?
            .decode::<TriggerUnvaultResponse, _>("txid")?,
        vout: trigger.trigger_vout,
    })
}

pub async fn vault_info(post_setup: &mut PostSetup) -> anyhow::Result<GetVaultInfoResponse> {
    Ok(post_setup
        .wallet_service_client
        .get_vault_info(GetVaultInfoRequest::default())
        .await?
        .into_owned())
}

pub fn outpoint_of(output: &VaultOutput) -> anyhow::Result<OutPoint> {
    let txid = output
        .txid
        .clone()
        .into_option()
        .ok_or_else(|| anyhow::anyhow!("vault output without txid"))?
        .decode::<VaultOutput, _>("txid")?;
    Ok(OutPoint {
        txid,
        vout: output.vout,
    })
}

/// The vault's listed (unspent, confirmed) outpoints.
pub async fn vault_outpoints(post_setup: &mut PostSetup) -> anyhow::Result<Vec<OutPoint>> {
    vault_info(post_setup)
        .await?
        .outputs
        .iter()
        .map(outpoint_of)
        .collect()
}

/// The listed vault output at `outpoint`.
pub async fn listed(post_setup: &mut PostSetup, outpoint: OutPoint) -> anyhow::Result<VaultOutput> {
    for output in vault_info(post_setup).await?.outputs {
        if outpoint_of(&output)? == outpoint {
            return Ok(output);
        }
    }
    anyhow::bail!("`{outpoint}` is not listed")
}

/// `CompleteUnvault` for the trigger output `coin`; returns the withdrawal's
/// txid.
pub async fn complete(post_setup: &mut PostSetup, coin: OutPoint) -> Result<Txid, ConnectError> {
    let response = post_setup
        .wallet_service_client
        .complete_unvault(CompleteUnvaultRequest {
            txid: MessageField::some(ReverseHex::encode(&coin.txid)),
            vout: coin.vout,
        })
        .await?
        .into_owned();
    response
        .txid
        .into_option()
        .ok_or_else(|| ConnectError::internal("CompleteUnvault returned no txid"))?
        .decode::<CompleteUnvaultResponse, _>("txid")
        .map_err(|err| ConnectError::internal(err.to_string()))
}

/// `RecoverVault` for the vault or trigger output `coin`; an empty
/// `funding_psbt` pays the fee with a wallet coin. Returns the recovery's
/// txid.
pub async fn recover(
    post_setup: &mut PostSetup,
    coin: OutPoint,
    funding_psbt: String,
) -> Result<Txid, ConnectError> {
    let response = post_setup
        .wallet_service_client
        .recover_vault(RecoverVaultRequest {
            txid: MessageField::some(ReverseHex::encode(&coin.txid)),
            vout: coin.vout,
            funding_psbt,
        })
        .await?
        .into_owned();
    response
        .txid
        .into_option()
        .ok_or_else(|| ConnectError::internal("RecoverVault returned no txid"))?
        .decode::<RecoverVaultResponse, _>("txid")
        .map_err(|err| ConnectError::internal(err.to_string()))
}
