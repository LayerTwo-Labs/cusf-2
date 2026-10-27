//! A reorg six blocks deep, each block holding a queued spend.
//!
//! The queue keeps the spends recent blocks mined. When those blocks are
//! disconnected the spends are queued again, in the order they were mined,
//! held back until the node has checked them against the new tip, and then
//! mined again.

use bitcoin::{Amount, Transaction, Txid};
use futures::channel::mpsc;
use jsonrpsee::{core::client::ClientT as _, rpc_params};

use crate::{
    bip360_enforce,
    bip360_flows::{
        confirmed_in, fund_cat_outputs, submit_tapscript_spend, template_transactions,
        wallet_less_setup_opts,
    },
    block_verdict::{Expect, assert_enforcer_verdict, wait_for_enforcer_tip_hash},
    mine,
    setup::{Mode, PreSetup, best_block_hash, wait_until},
    tapscript_build,
};

const FUNDING_VALUE: u64 = 100_000;
const SPEND_FEE: u64 = 1_000;
const DEPTH: u32 = 6;

pub async fn test_bip360_deep_reorg(pre_setup: PreSetup) -> anyhow::Result<()> {
    let (res_tx, _res_rx) = mpsc::unbounded();
    let mut post_setup = pre_setup
        .setup(Mode::GetBlockTemplate, wallet_less_setup_opts(), res_tx)
        .await?;
    let post_setup = &mut post_setup;
    mine::mine(post_setup, 101).await?;
    bip360_enforce::wait_for_enforcer_synced(post_setup).await?;
    let coins = fund_cat_outputs(post_setup, 1, DEPTH, FUNDING_VALUE).await?;
    let destination = post_setup.receive_address.clone();
    let fork_point = best_block_hash(&post_setup.bitcoind_client).await?;

    // Six blocks, one queued spend each.
    let mut spends: Vec<Txid> = Vec::new();
    let mut blocks = Vec::new();
    for coin in &coins {
        let tx = tapscript_build::build_cat_spend(
            *coin,
            Amount::from_sat(FUNDING_VALUE),
            Amount::from_sat(SPEND_FEE),
            &destination,
            true,
        );
        let txid = submit_tapscript_spend(post_setup, &tx)
            .await
            .map_err(|err| anyhow::anyhow!("{err}"))?;
        mine::wait_for_tx_in_block_template(post_setup, &txid).await?;
        mine::mine(post_setup, 1).await?;
        bip360_enforce::wait_for_enforcer_synced(post_setup).await?;
        let block = confirmed_in(post_setup, txid)
            .await?
            .ok_or_else(|| anyhow::anyhow!("{txid} was not mined"))?;
        spends.push(txid);
        blocks.push(block);
    }

    // Disconnect all six.
    let _invalidated: serde_json::Value = post_setup
        .bitcoind_client
        .request("invalidateblock", rpc_params![blocks[0]])
        .await?;
    wait_for_enforcer_tip_hash(post_setup, fork_point).await?;
    for txid in &spends {
        anyhow::ensure!(
            confirmed_in(post_setup, *txid).await?.is_none(),
            "{txid} is still confirmed after the reorg"
        );
    }

    // Every spend is queued again, in the order it was mined, once the node
    // has checked the queue against the new tip.
    wait_until("the template to carry the six spends again", || async {
        let carried: Vec<Txid> = template_transactions(post_setup)
            .await?
            .iter()
            .map(Transaction::compute_txid)
            .filter(|txid| spends.contains(txid))
            .collect();
        anyhow::ensure!(
            carried.is_empty() || carried == spends,
            "the template carries {carried:?}, not the six spends in order"
        );
        Ok(carried == spends)
    })
    .await?;
    mine::mine(post_setup, 1).await?;
    bip360_enforce::wait_for_enforcer_synced(post_setup).await?;
    let tip = best_block_hash(&post_setup.bitcoind_client).await?;
    assert_enforcer_verdict(
        post_setup,
        tip,
        Expect::Accepted,
        std::time::Duration::from_secs(20),
    )
    .await?;
    for txid in &spends {
        anyhow::ensure!(
            confirmed_in(post_setup, *txid).await? == Some(tip),
            "{txid} was not mined again in {tip}"
        );
    }
    Ok(())
}
