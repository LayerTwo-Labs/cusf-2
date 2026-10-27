//! The spend queue across a sync that the block producer does not see.
//!
//! A queued spend is mined into a block the enforcer learns of only by
//! syncing: the node restarts with the spend still queued and takes the block
//! before the enforcer's ZMQ socket has reconnected. The validator applies
//! such a block on its own, so the queue has to be settled against the chain
//! afterwards. If it is not, the spend stays queued, every later template
//! carries a transaction whose input is already spent, and no block can be
//! mined from the enforcer's templates again.
//!
//! Run without a wallet: a template server serving a miner. (With a wallet,
//! its own block replay happens to settle the queue.)

use anyhow::Context as _;
use bitcoin::Amount;
use futures::channel::mpsc;

use crate::{
    bip360_enforce,
    bip360_flows::{
        build_on_node, confirmed_in, fund_cat_outputs, submit_tapscript_spend,
        template_transactions, wallet_less_setup_opts,
    },
    block_verdict::wait_for_enforcer_tip_hash,
    mine,
    setup::{Mode, PreSetup, best_block_hash, wait_for_block_templates},
    tapscript_build,
};

const FUNDING_VALUE: u64 = 100_000;
const SPEND_FEE: u64 = 1_000;

/// Mine blocks on the node until the enforcer has synced to its tip. After a
/// node restart the enforcer learns nothing until a notification arrives with
/// a sequence number from the node's new run; it then syncs again.
async fn sync_after_restart(post_setup: &mut crate::setup::PostSetup) -> anyhow::Result<()> {
    for _ in 0..20 {
        bip360_enforce::generate_blocks(post_setup, 1).await?;
        let tip = best_block_hash(&post_setup.bitcoind_client).await?;
        if tokio::time::timeout(
            std::time::Duration::from_secs(3),
            wait_for_enforcer_tip_hash(post_setup, tip),
        )
        .await
        .is_ok_and(|reached| reached.is_ok())
        {
            return wait_for_block_templates(&post_setup.gbt_client).await;
        }
    }
    anyhow::bail!("the enforcer did not sync to the node's tip after the restart")
}

pub async fn test_bip360_queue_resync(pre_setup: PreSetup) -> anyhow::Result<()> {
    let (res_tx, _res_rx) = mpsc::unbounded();
    let mut post_setup = pre_setup
        .setup(
            Mode::GetBlockTemplate,
            wallet_less_setup_opts(),
            res_tx.clone(),
        )
        .await?;
    let post_setup = &mut post_setup;
    mine::mine(post_setup, 101).await?;
    bip360_enforce::wait_for_enforcer_synced(post_setup).await?;
    let coins = fund_cat_outputs(post_setup, 1, 2, FUNDING_VALUE).await?;
    let destination = post_setup.receive_address.clone();
    let spend_of = |coin| {
        tapscript_build::build_cat_spend(
            coin,
            Amount::from_sat(FUNDING_VALUE),
            Amount::from_sat(SPEND_FEE),
            &destination,
            true,
        )
    };

    // Queue a spend, and build the block that mines it without submitting it.
    let first = spend_of(coins[0]);
    let first_txid = submit_tapscript_spend(post_setup, &first).await?;
    mine::wait_for_tx_in_block_template(post_setup, &first_txid).await?;
    let block = build_on_node(post_setup, vec![first]).await?;

    // The node restarts; the block reaches it before the enforcer hears of
    // anything. The enforcer learns nothing of a block published before its
    // ZMQ socket reconnected. The first notification after that, for a later
    // block, carries a sequence number from the node's new run, and the
    // enforcer syncs again, over both blocks.
    post_setup.restart_bitcoind(res_tx.clone()).await?;
    let block_hash = bip360_enforce::submit_block(post_setup, &block).await?;
    sync_after_restart(post_setup)
        .await
        .with_context(|| format!("block {block_hash} mined the queued spend"))?;

    // The mined spend has left the queue, so templates are minable again.
    let carried = template_transactions(post_setup).await?;
    anyhow::ensure!(
        carried.iter().all(|tx| tx.compute_txid() != first_txid),
        "the template still carries {first_txid}, which block {block_hash} mined"
    );
    mine::mine(post_setup, 1)
        .await
        .context("a template after the sync must be minable")?;

    // And the queue takes new spends.
    let second = spend_of(coins[1]);
    let second_txid = submit_tapscript_spend(post_setup, &second)
        .await
        .map_err(|err| anyhow::anyhow!("the queue must accept a spend after the sync: {err}"))?;
    mine::wait_for_tx_in_block_template(post_setup, &second_txid).await?;
    mine::mine(post_setup, 1).await?;
    anyhow::ensure!(
        confirmed_in(post_setup, second_txid).await?.is_some(),
        "{second_txid} was not mined"
    );
    Ok(())
}

/// The other direction: a spend the enforcer saw mined, in a block that a
/// reorg removes while the enforcer is not listening. The sync disconnects
/// the block in the validator alone, so the queue has to notice and queue the
/// spend again, or it is never mined on the new chain.
pub async fn test_bip360_queue_resync_reorg(pre_setup: PreSetup) -> anyhow::Result<()> {
    use jsonrpsee::{core::client::ClientT as _, rpc_params};

    let (res_tx, _res_rx) = mpsc::unbounded();
    let mut post_setup = pre_setup
        .setup(
            Mode::GetBlockTemplate,
            wallet_less_setup_opts(),
            res_tx.clone(),
        )
        .await?;
    let post_setup = &mut post_setup;
    mine::mine(post_setup, 101).await?;
    bip360_enforce::wait_for_enforcer_synced(post_setup).await?;
    let coins = fund_cat_outputs(post_setup, 1, 1, FUNDING_VALUE).await?;
    let destination = post_setup.receive_address.clone();
    let spend = tapscript_build::build_cat_spend(
        coins[0],
        Amount::from_sat(FUNDING_VALUE),
        Amount::from_sat(SPEND_FEE),
        &destination,
        true,
    );
    let txid = submit_tapscript_spend(post_setup, &spend).await?;
    mine::wait_for_tx_in_block_template(post_setup, &txid).await?;
    mine::mine(post_setup, 1).await?;
    bip360_enforce::wait_for_enforcer_synced(post_setup).await?;
    let mined_in = confirmed_in(post_setup, txid)
        .await?
        .context("the spend must be mined before the reorg")?;

    // The node restarts and drops the block; the blocks mined next do not
    // carry the spend, which the node never relays.
    post_setup.restart_bitcoind(res_tx.clone()).await?;
    let _invalidated: serde_json::Value = post_setup
        .bitcoind_client
        .request("invalidateblock", rpc_params![mined_in])
        .await?;
    sync_after_restart(post_setup).await?;
    anyhow::ensure!(
        confirmed_in(post_setup, txid).await?.is_none(),
        "{txid} is still confirmed after the reorg"
    );

    // The spend is queued again and mined on the new chain.
    mine::wait_for_tx_in_block_template(post_setup, &txid)
        .await
        .context("the spend must be queued again once its block is gone")?;
    mine::mine(post_setup, 1).await?;
    anyhow::ensure!(
        confirmed_in(post_setup, txid).await?.is_some(),
        "{txid} was not mined again"
    );
    Ok(())
}
