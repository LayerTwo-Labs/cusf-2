//! The queue's package limit, and a queued spend losing its input to the
//! node's mempool.
//!
//! Spends may chain on queued spends, parents first in the template, up to 25
//! in a package. A spend whose input a mempool transaction spends can no
//! longer be mined beside it, so it leaves the queue with its descendants.

use bitcoin::{Address, Amount, OutPoint, Transaction, consensus::encode::serialize_hex};
use connectrpc::ErrorCode;
use futures::channel::mpsc;

use crate::{
    bip360_enforce,
    bip360_flows::{
        confirmed_in, fund_cat_outputs, submit_tapscript_spend, template_transactions,
        wallet_less_setup_opts,
    },
    mine,
    setup::{Mode, PreSetup, wait_until},
    tapscript_build,
};

const FUNDING_VALUE: u64 = 200_000;
const SPEND_FEE: u64 = 1_000;
/// The most spends a queued package may hold.
const MAX_QUEUED_PACKAGE: usize = 25;

/// A spend of the OP_CAT output `coin` worth `value`, paying on to `to`.
fn cat_spend(coin: OutPoint, value: u64, to: &Address) -> Transaction {
    tapscript_build::build_cat_spend(
        coin,
        Amount::from_sat(value),
        Amount::from_sat(SPEND_FEE),
        to,
        true,
    )
}

pub async fn test_bip360_queue_packages(pre_setup: PreSetup) -> anyhow::Result<()> {
    let (res_tx, _res_rx) = mpsc::unbounded();
    let mut post_setup = pre_setup
        .setup(Mode::GetBlockTemplate, wallet_less_setup_opts(), res_tx)
        .await?;
    let post_setup = &mut post_setup;
    mine::mine(post_setup, 101).await?;
    bip360_enforce::wait_for_enforcer_synced(post_setup).await?;
    let coins = fund_cat_outputs(post_setup, 1, 2, FUNDING_VALUE).await?;
    let cat_leaf = tapscript_build::cat_leaf();
    let (_cat_spk, cat_address) = tapscript_build::leaf_output(&cat_leaf);
    let destination = post_setup.receive_address.clone();

    // A chain of spends, each paying the OP_CAT leaf again: 25 are queued,
    // the 26th would make the package too long.
    let (mut coin, mut value) = (coins[0], FUNDING_VALUE);
    let mut chain = Vec::new();
    for _ in 0..MAX_QUEUED_PACKAGE {
        let tx = cat_spend(coin, value, &cat_address);
        let txid = submit_tapscript_spend(post_setup, &tx)
            .await
            .map_err(|err| anyhow::anyhow!("spend {} of the chain: {err}", chain.len() + 1))?;
        (coin, value) = (OutPoint { txid, vout: 0 }, value - SPEND_FEE);
        chain.push(txid);
    }
    let one_too_many = cat_spend(coin, value, &cat_address);
    let refused = submit_tapscript_spend(post_setup, &one_too_many).await;
    anyhow::ensure!(
        refused.as_ref().is_err_and(|err| {
            err.code == ErrorCode::FailedPrecondition
                && err
                    .message
                    .as_deref()
                    .is_some_and(|message| message.contains("package of more than 25"))
        }),
        "a 26th chained spend must be refused as too long a package, got {refused:?}"
    );

    // The template carries the chain parents first, and one block mines it.
    mine::wait_for_tx_in_block_template(post_setup, chain.last().expect("25 spends")).await?;
    let carried: Vec<_> = template_transactions(post_setup)
        .await?
        .iter()
        .map(Transaction::compute_txid)
        .filter(|txid| chain.contains(txid))
        .collect();
    anyhow::ensure!(
        carried == chain,
        "the template must carry the chain in order"
    );
    mine::mine(post_setup, 1).await?;
    bip360_enforce::wait_for_enforcer_synced(post_setup).await?;
    let mined_in = confirmed_in(post_setup, chain[0]).await?;
    anyhow::ensure!(mined_in.is_some(), "the chain was not mined");
    for txid in &chain {
        anyhow::ensure!(
            confirmed_in(post_setup, *txid).await? == mined_in,
            "{txid} was not mined with the rest of the chain"
        );
    }
    // Its tail is spendable now that the package is gone.
    let tail = submit_tapscript_spend(post_setup, &one_too_many)
        .await
        .map_err(|err| anyhow::anyhow!("the spend refused before must queue now: {err}"))?;

    // A queued spend and its queued child lose to a mempool transaction that
    // spends the same output by its key path.
    let parent = cat_spend(coins[1], FUNDING_VALUE, &cat_address);
    let parent_txid = submit_tapscript_spend(post_setup, &parent)
        .await
        .map_err(|err| anyhow::anyhow!("{err}"))?;
    let child = cat_spend(
        OutPoint {
            txid: parent_txid,
            vout: 0,
        },
        FUNDING_VALUE - SPEND_FEE,
        &destination,
    );
    let child_txid = submit_tapscript_spend(post_setup, &child)
        .await
        .map_err(|err| anyhow::anyhow!("{err}"))?;
    mine::wait_for_tx_in_block_template(post_setup, &child_txid).await?;
    let rival = tapscript_build::build_key_path_spend(
        &cat_leaf,
        coins[1],
        Amount::from_sat(FUNDING_VALUE),
        Amount::from_sat(2 * SPEND_FEE),
        &destination,
    );
    let rival_txid = rival.compute_txid();
    crate::util::node_rpc(
        &post_setup.bitcoind_client,
        "sendrawtransaction",
        [serialize_hex(&rival)],
    )
    .await?;
    wait_until(
        "the template to carry the mempool spend and drop the queued ones",
        || async {
            let carried: Vec<_> = template_transactions(post_setup)
                .await?
                .iter()
                .map(Transaction::compute_txid)
                .collect();
            Ok(carried.contains(&rival_txid)
                && !carried.contains(&parent_txid)
                && !carried.contains(&child_txid))
        },
    )
    .await?;
    // The unrelated queued spend is still there, and the block is valid.
    mine::wait_for_tx_in_block_template(post_setup, &tail).await?;
    mine::mine(post_setup, 1).await?;
    bip360_enforce::wait_for_enforcer_synced(post_setup).await?;
    for txid in [rival_txid, tail] {
        anyhow::ensure!(
            confirmed_in(post_setup, txid).await?.is_some(),
            "{txid} was not mined"
        );
    }
    Ok(())
}
