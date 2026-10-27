//! Steps the BIP360+ trials share: setup options, wallet RPCs for P2QH,
//! tapscript and vault coins, mining from the enforcer's template or the
//! node's, and the enforcer's verdict on a block.

use std::time::Duration;

use bitcoin::{BlockHash, Transaction};
use futures::channel::mpsc;

use crate::{
    bip360_enforce,
    block_verdict::{Expect, assert_enforcer_verdict},
    setup::{EnforcerWallet, Mode, PostSetup, PreSetup, SetupOpts},
};

/// How long the enforcer gets to reach a verdict on a block.
pub const VERDICT_TIMEOUT: Duration = Duration::from_secs(20);

/// A validator-only enforcer (no wallet, [`Mode::NoMempool`]) started with
/// `enforcer_args` and synced to a chain of `blocks` blocks mined to the
/// node's wallet, so the coinbases at heights `1..=blocks - 100` are mature.
pub async fn validator_only_setup(
    pre_setup: PreSetup,
    enforcer_args: Vec<String>,
    blocks: u32,
    res_tx: mpsc::UnboundedSender<anyhow::Result<()>>,
) -> anyhow::Result<PostSetup> {
    let opts: SetupOpts = SetupOpts {
        enforcer_wallet: EnforcerWallet::Disabled,
        enforcer_args,
        ..SetupOpts::default()
    };
    let post_setup = pre_setup.setup(Mode::NoMempool, opts, res_tx).await?;
    bip360_enforce::wait_for_enforcer_synced(&post_setup).await?;
    bip360_enforce::generate_blocks(&post_setup, blocks).await?;
    bip360_enforce::wait_for_enforcer_synced(&post_setup).await?;
    Ok(post_setup)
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
