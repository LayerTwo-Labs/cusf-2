//! BIP 360 activation-height trial.
//!
//! Runs the enforcer with `--activation-height` at 120 on a fresh regtest
//! chain, and checks the gate from both sides: a block with a tampered P2QH
//! spend is accepted below the activation height (plain Bitcoin history, P2QH
//! is anyone-can-spend to Core and the enforcer does not validate it yet) and
//! rejected at it.
//! `GetChainInfo` must report that height.
//!
//! Validator-only, like `bip360_enforcement`, whose tampered-spend builder it
//! reuses.

use bip360p_enforcer_lib::proto::mainchain::GetChainInfoRequest;
use futures::channel::mpsc;

use crate::{
    bip360_enforce,
    bip360_flows::{VERDICT_TIMEOUT, submit_and_expect, validator_only_setup},
    block_verdict::Expect,
    setup::PreSetup,
    test_bip360_enforcement::tampered_mldsa44_spend_txs,
};

/// A block the rules reject needs a P2QH spend, which needs a mature coinbase
/// (100 blocks), so the trial must be able to mine past that while still below
/// activation.
const ACTIVATION_HEIGHT: u32 = 120;

pub async fn test_bip360_activation_height(pre_setup: PreSetup) -> anyhow::Result<()> {
    // A coinbase matures after 100 blocks; the two coinbases we fund from are
    // at heights 1 and 2.
    let (res_tx, _res_rx) = mpsc::unbounded();
    let mut post_setup = validator_only_setup(
        pre_setup,
        vec![format!("--activation-height={ACTIVATION_HEIGHT}")],
        104,
        res_tx,
    )
    .await?;

    let chain_info = post_setup
        .validator_service_client
        .get_chain_info(GetChainInfoRequest::default())
        .await?
        .into_owned();
    anyhow::ensure!(
        chain_info.activation_height == ACTIVATION_HEIGHT,
        "GetChainInfo must report the preset's activation height {ACTIVATION_HEIGHT}, got {}",
        chain_info.activation_height
    );

    // Below activation (height 105): the tampered spend is plain history.
    let txs = tampered_mldsa44_spend_txs(&mut post_setup, 1).await?;
    submit_and_expect(&mut post_setup, txs, Expect::Accepted, VERDICT_TIMEOUT).await?;

    // Mine up to the block before activation, so the next block is the first
    // one the rules apply to.
    let height: u32 = crate::util::node_rpc(&post_setup.bitcoind_client, "getblockcount", [""; 0])
        .await?
        .trim()
        .parse()?;
    anyhow::ensure!(
        height < ACTIVATION_HEIGHT,
        "the chain must still be below activation, is at {height}"
    );
    bip360_enforce::generate_blocks(&post_setup, ACTIVATION_HEIGHT - 1 - height).await?;
    bip360_enforce::wait_for_enforcer_synced(&post_setup).await?;

    // At activation (height 120): the same construction is validated and
    // rejected.
    let txs = tampered_mldsa44_spend_txs(&mut post_setup, 2).await?;
    submit_and_expect(
        &mut post_setup,
        txs,
        Expect::Rejected {
            log_contains: "invalid ML-DSA-44 signature",
        },
        VERDICT_TIMEOUT,
    )
    .await?;

    Ok(())
}
