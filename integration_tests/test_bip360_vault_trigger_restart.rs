//! A vault withdrawal whose trigger confirms after the enforcer restarted.
//!
//! The chain shows only a hash of a withdrawal's destination, so the wallet
//! has to remember the destination from `TriggerUnvault` until the trigger
//! confirms. A miner may hold a template carrying the trigger while the
//! enforcer restarts; the trigger then confirms in a block the restarted
//! enforcer never queued. The withdrawal must still complete: otherwise the
//! coins can only be swept to the recovery key.

use std::collections::HashMap;

use anyhow::Context as _;
use bitcoin::Address;
use futures::channel::mpsc;

use crate::{
    bip360_enforce,
    bip360_flows::{
        VERDICT_TIMEOUT, complete, configure_vault, listed, mine_with, send, submit_and_expect,
        template_transaction, trigger_unvault, vault_outpoints,
    },
    block_verdict::Expect,
    integration_test::{fund_enforcer, wait_for_wallet_sync},
    setup::{Mode, Network, PreSetup, SetupOpts},
    util::BinPaths,
};

const FUNDING_VALUE: u64 = 100_000;
const VAULT_DELAY: u32 = 5;

pub async fn test_bip360_vault_trigger_restart(bin_paths: BinPaths) -> anyhow::Result<()> {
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
    fund_enforcer(post_setup).await?;

    let recovery_address = crate::util::node_rpc(
        &post_setup.bitcoind_client,
        "getnewaddress",
        [] as [&str; 0],
    )
    .await?;
    let (config, _discovered) = configure_vault(post_setup, &recovery_address, VAULT_DELAY).await?;
    let deposit = send(
        post_setup,
        HashMap::from([(config.vault_address.clone(), FUNDING_VALUE)]),
    )
    .await?;
    mine_with(post_setup, &[deposit]).await?;
    let vaulted = vault_outpoints(post_setup).await?;
    let [coin] = vaulted[..] else {
        anyhow::bail!("expected one vaulted output, got {vaulted:?}");
    };

    // Queue the trigger and take it from the template, as a miner would.
    let destination: Address = post_setup.receive_address.clone();
    let trigger = trigger_unvault(post_setup, coin, &destination).await?;
    let trigger_tx = template_transaction(post_setup, trigger.txid).await?;

    // The enforcer restarts: its queue is gone, the miner's template is not.
    post_setup
        .restart_enforcer(&bin_paths, [] as [&str; 0], res_tx.clone())
        .await?;
    wait_for_wallet_sync(post_setup).await?;
    submit_and_expect(
        post_setup,
        vec![trigger_tx],
        Expect::Accepted,
        VERDICT_TIMEOUT,
    )
    .await?;
    wait_for_wallet_sync(post_setup).await?;
    listed(post_setup, trigger)
        .await
        .context("the trigger output must be tracked once it confirms")?;

    // Wait out the spend delay, then finish the withdrawal.
    bip360_enforce::generate_blocks(post_setup, VAULT_DELAY).await?;
    wait_for_wallet_sync(post_setup).await?;
    let withdrawal = complete(post_setup, trigger).await.map_err(|err| {
        anyhow::anyhow!("a trigger queued before the restart must be completable: {err}")
    })?;
    let mined_in = mine_with(post_setup, &[withdrawal]).await?;
    let confirmed = crate::util::node_rpc(
        &post_setup.bitcoind_client,
        "getrawtransaction",
        [withdrawal.to_string(), "true".to_owned()],
    )
    .await?;
    anyhow::ensure!(
        confirmed.contains(&mined_in.to_string())
            && confirmed.contains(&destination.script_pubkey().to_hex_string()),
        "the withdrawal {withdrawal} did not pay {destination} in {mined_in}"
    );
    Ok(())
}
