//! Two enforcers on one node: a wallet that builds and mines spends, and a
//! validator that only watches.
//!
//! A soft fork is enforced by every party that runs its rules, not only by
//! the one that mined the block. A block the first enforcer mined from its
//! own template must be accepted by the second, and a block a non-enforcing
//! miner hands the node with an invalid spend must be rejected by both,
//! each on its own judgement.

use std::time::Duration;

use bip360p_enforcer_lib::proto::mainchain::P2qhScheme;
use futures::channel::mpsc;

use crate::{
    bip360_enforce,
    bip360_flows::{confirmed_in, fund_p2qh_outputs, mine_with, spend_p2qh, submit_and_expect},
    block_verdict::Expect,
    integration_test::{fund_enforcer, wait_for_wallet_sync},
    setup::{Mode, Network, PreSetup, SetupOpts, best_block_hash, read_enforcer_log},
    test_bip360_enforcement::tampered_mldsa44_spend_txs,
    util::BinPaths,
};

const FUNDING_VALUE: u64 = 100_000;
const SPEND_FEE: u64 = 6_000;
const REJECTION: &str = "invalid ML-DSA-44 signature";

pub async fn test_bip360_two_enforcers(bin_paths: BinPaths) -> anyhow::Result<()> {
    let (res_tx, _res_rx) = mpsc::unbounded();
    let pre_setup = PreSetup::new(bin_paths.clone(), Network::Regtest)?;
    let mut post_setup = pre_setup
        .setup(
            Mode::GetBlockTemplate,
            <SetupOpts>::default(),
            res_tx.clone(),
        )
        .await?;
    let post_setup = &mut post_setup;
    // A coinbase for the node's wallet, mature by the time it funds the
    // invalid spend below.
    bip360_enforce::generate_blocks(post_setup, 1).await?;
    fund_enforcer(post_setup).await?;
    wait_for_wallet_sync(post_setup).await?;
    let second = post_setup
        .spawn_second_enforcer(&bin_paths, res_tx.clone())
        .await?;

    // The first enforcer's wallet spends a P2QH coin through its own
    // template; the second accepts the block.
    let coins = fund_p2qh_outputs(
        post_setup,
        &[P2qhScheme::P2QH_SCHEME_MLDSA44],
        FUNDING_VALUE,
    )
    .await?;
    let destination = post_setup.receive_address.to_string();
    let spend = spend_p2qh(
        post_setup,
        coins[0],
        &destination,
        FUNDING_VALUE - SPEND_FEE,
        SPEND_FEE,
    )
    .await?;
    let mined_in = mine_with(post_setup, &[spend]).await?;
    anyhow::ensure!(confirmed_in(post_setup, spend).await? == Some(mined_in));
    second.wait_for_tip(mined_in).await?;

    // A non-enforcing miner's block with a spend whose signature is wrong:
    // the node takes it, both enforcers refuse it.
    let txs = tampered_mldsa44_spend_txs(post_setup, 1).await?;
    submit_and_expect(
        post_setup,
        txs,
        Expect::Rejected {
            log_contains: REJECTION,
        },
        Duration::from_secs(30),
    )
    .await?;
    second.wait_for_tip(mined_in).await?;
    anyhow::ensure!(
        best_block_hash(&post_setup.bitcoind_client).await? == mined_in,
        "the node must be back on the last valid block"
    );
    // Its own verdict, not only the first enforcer's `invalidateblock`.
    crate::setup::wait_until("the second enforcer to log its rejection", || async {
        Ok(read_enforcer_log(&second.data_dir).is_ok_and(|log| log.contains(REJECTION)))
    })
    .await?;
    Ok(())
}
