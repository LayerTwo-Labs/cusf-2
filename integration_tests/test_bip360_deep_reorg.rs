//! A reorg six blocks deep, each block holding a template's worth of queued
//! spends.
//!
//! The queue keeps the spends recent blocks mined. When those blocks are
//! disconnected the spends are queued again, in the order they were mined,
//! held back until the node has checked them against the new tip, and then
//! mined again.
//!
//! Each block carries nearly the queue's whole weight cap, so the six
//! disconnected blocks put six templates' worth of spends back in the queue,
//! heavier than a block. The node has to be asked about them one template at
//! a time: proposed all at once, it refuses the proposal for its size, and a
//! bisection on that refusal drops valid spends. Every spend must come back,
//! in order, over the six blocks that follow.

use bitcoin::{
    Address, Amount, OutPoint, ScriptBuf, Transaction, TxOut, Txid, script::PushBytesBuf,
};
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

/// Funds one padded spend; the fee keeps it above the queue's 1 sat/vB floor.
const FUNDING_VALUE: u64 = 1_000_000;
const SPEND_FEE: u64 = 100_000;
const DEPTH: u32 = 6;
/// Spends per block. Padded, they weigh just under the queue's 1 MWU cap
/// together, so a block carries a whole template's worth.
const SPENDS_PER_BLOCK: u32 = 3;
/// OP_RETURN bytes appended to each spend: about 330 kWU.
const PADDING: usize = 82_000;

/// A valid CAT spend of `coin` with an OP_RETURN output of [`PADDING`] bytes.
/// The leaf checks no signature, so the output can be added after the fact.
fn padded_cat_spend(coin: OutPoint, destination: &Address) -> Transaction {
    let mut tx = tapscript_build::build_cat_spend(
        coin,
        Amount::from_sat(FUNDING_VALUE),
        Amount::from_sat(SPEND_FEE),
        destination,
        true,
    );
    let padding = PushBytesBuf::try_from(vec![0u8; PADDING]).expect("fits a push");
    tx.output.push(TxOut {
        value: Amount::ZERO,
        script_pubkey: ScriptBuf::new_op_return(padding),
    });
    tx
}

/// A coinbase output that tells the replacement blocks apart from the ones
/// they replace.
fn fork_marker() -> TxOut {
    TxOut {
        value: Amount::ZERO,
        script_pubkey: ScriptBuf::new_op_return(*b"fork"),
    }
}

pub async fn test_bip360_deep_reorg(pre_setup: PreSetup) -> anyhow::Result<()> {
    let (res_tx, _res_rx) = mpsc::unbounded();
    let mut post_setup = pre_setup
        .setup(Mode::GetBlockTemplate, wallet_less_setup_opts(), res_tx)
        .await?;
    let post_setup = &mut post_setup;
    mine::mine(post_setup, 101).await?;
    bip360_enforce::wait_for_enforcer_synced(post_setup).await?;
    let coins = fund_cat_outputs(post_setup, 1, DEPTH * SPENDS_PER_BLOCK, FUNDING_VALUE).await?;
    let destination = post_setup.receive_address.clone();
    let fork_point = best_block_hash(&post_setup.bitcoind_client).await?;

    // Six blocks, a template's worth of queued spends each.
    let mut spends: Vec<Txid> = Vec::new();
    let mut blocks = Vec::new();
    for group in coins.chunks(SPENDS_PER_BLOCK as usize) {
        let mut txids = Vec::new();
        for coin in group {
            let tx = padded_cat_spend(*coin, &destination);
            let weight = tx.weight().to_wu();
            anyhow::ensure!(
                (300_000..=400_000).contains(&weight)
                    && weight * u64::from(SPENDS_PER_BLOCK) < 1_000_000,
                "a padded spend weighs {weight} WU"
            );
            let txid = submit_tapscript_spend(post_setup, &tx)
                .await
                .map_err(|err| anyhow::anyhow!("{err}"))?;
            mine::wait_for_tx_in_block_template(post_setup, &txid).await?;
            txids.push(txid);
        }
        mine::mine(post_setup, 1).await?;
        bip360_enforce::wait_for_enforcer_synced(post_setup).await?;
        let tip = best_block_hash(&post_setup.bitcoind_client).await?;
        for txid in &txids {
            anyhow::ensure!(
                confirmed_in(post_setup, *txid).await? == Some(tip),
                "{txid} was not mined in {tip}"
            );
        }
        spends.extend(txids);
        blocks.push(tip);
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

    // Every spend is queued again, in the order it was mined, and comes back
    // one template at a time once the node has checked that group against
    // the new tip. Six blocks' worth is heavier than a block, so a proposal
    // of the whole queue would be refused for its size.
    for (round, group) in spends.chunks(SPENDS_PER_BLOCK as usize).enumerate() {
        wait_until(
            &format!("the template to carry group {round} of the spends again"),
            || async {
                let carried: Vec<Txid> = template_transactions(post_setup)
                    .await?
                    .iter()
                    .map(Transaction::compute_txid)
                    .filter(|txid| spends.contains(txid))
                    .collect();
                anyhow::ensure!(
                    carried.is_empty() || carried == group,
                    "the template carries {carried:?}, not group {round}: {group:?}"
                );
                Ok(carried == group)
            },
        )
        .await?;
        // With an extra coinbase output: the replacement block carries the
        // same spends as the block it replaces, and mined within the same
        // second it would otherwise be that very block, which the node
        // remembers as invalid.
        mine::mine_gbt_check_with_coinbase_outputs(post_setup, 1, &[fork_marker()], |_| {
            Ok::<_, std::convert::Infallible>(())
        })
        .await
        .map_err(|err| anyhow::anyhow!("{err:?}"))?;
        bip360_enforce::wait_for_enforcer_synced(post_setup).await?;
        let tip = best_block_hash(&post_setup.bitcoind_client).await?;
        assert_enforcer_verdict(
            post_setup,
            tip,
            Expect::Accepted,
            std::time::Duration::from_secs(20),
        )
        .await?;
        for txid in group {
            anyhow::ensure!(
                confirmed_in(post_setup, *txid).await? == Some(tip),
                "{txid} was not mined again in {tip}"
            );
        }
    }
    Ok(())
}
