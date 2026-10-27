//! `getblocktemplate` proposals against the enforcer's template server.
//!
//! A miner may ask the server whether a block it assembled itself is valid.
//! The node cannot tell: to it a BIP360+ leaf succeeds whatever the witness.
//! So the enforcer's rules must answer, and only for a block built on the
//! tip those rules know: one built anywhere else is inconclusive, never
//! accepted unchecked.

use bitcoin::{Amount, consensus::encode::serialize_hex};
use futures::channel::mpsc;
use jsonrpsee::{core::client::ClientT as _, rpc_params};

use crate::{
    bip360_enforce,
    bip360_flows::{build_on_node, fund_cat_outputs, wallet_less_setup_opts},
    mine,
    setup::{Mode, PostSetup, PreSetup},
    tapscript_build,
};

const FUNDING_VALUE: u64 = 100_000;
const SPEND_FEE: u64 = 1_000;

/// The enforcer's verdict on `block`: `None` accepts.
async fn propose(post_setup: &PostSetup, block: &bitcoin::Block) -> anyhow::Result<Option<String>> {
    let request = serde_json::json!({
        "mode": "proposal",
        "data": serialize_hex(block),
        "rules": ["segwit", bip360p_enforcer_lib::rpc_client::ECASH_TEMPLATE_RULE],
    });
    Ok(post_setup
        .gbt_client
        .request("getblocktemplate", rpc_params![request])
        .await?)
}

pub async fn test_bip360_block_proposal(pre_setup: PreSetup) -> anyhow::Result<()> {
    let (res_tx, _res_rx) = mpsc::unbounded();
    let mut post_setup = pre_setup
        .setup(Mode::GetBlockTemplate, wallet_less_setup_opts(), res_tx)
        .await?;
    let post_setup = &mut post_setup;
    mine::mine(post_setup, 101).await?;
    bip360_enforce::wait_for_enforcer_synced(post_setup).await?;
    let coins = fund_cat_outputs(post_setup, 1, 1, FUNDING_VALUE).await?;
    let destination = post_setup.receive_address.clone();
    let spend = |valid| {
        tapscript_build::build_cat_spend(
            coins[0],
            Amount::from_sat(FUNDING_VALUE),
            Amount::from_sat(SPEND_FEE),
            &destination,
            valid,
        )
    };

    // A block the rules accept, and one they refuse; the node accepts both.
    let good = build_on_node(post_setup, vec![spend(true)]).await?;
    let verdict = propose(post_setup, &good).await?;
    anyhow::ensure!(verdict.is_none(), "a valid block was refused: {verdict:?}");
    let bad = build_on_node(post_setup, vec![spend(false)]).await?;
    let verdict = propose(post_setup, &bad).await?;
    anyhow::ensure!(
        verdict
            .as_deref()
            .is_some_and(|reason| reason.contains("script evaluated to false")),
        "a block with an invalid OP_CAT spend must be refused for it, got {verdict:?}"
    );

    // Once the chain has moved on, the first block builds on a stale parent.
    mine::mine(post_setup, 1).await?;
    bip360_enforce::wait_for_enforcer_synced(post_setup).await?;
    let verdict = propose(post_setup, &good).await?;
    anyhow::ensure!(
        verdict
            .as_deref()
            .is_some_and(|reason| reason.starts_with("inconclusive")),
        "a block on a stale parent must be inconclusive, got {verdict:?}"
    );
    Ok(())
}
