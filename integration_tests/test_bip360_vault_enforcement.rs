//! BIP360+ OP_VAULT enforcement trial (live regtest).
//!
//! Proves OP_VAULT enforcement end-to-end against a real bitcoind + enforcer —
//! the runtime path the unit tests can't reach: the `getblock` verbosity-3
//! prefetch resolving a prior-block vault prevout, the async→sync boundary
//! threading it in, the taptree reconstruction / signature / value checks, and
//! `invalidateblock` actually reverting bitcoind's tip on a violation.
//!
//! Runs the enforcer validator-only (`EnforcerWallet::Disabled`,
//! `Mode::NoMempool`) to isolate vault validation from the wallet/mempool
//! path.
//!
//! Four vault UTXOs are funded in one prior block (so each spend's prevout is
//! resolved via getblock-v3, not from same-block outputs). Then: a correct signed
//! trigger must be accepted; a forged signature and a mismatching trigger-output
//! taptree must each be rejected; and an unauthorized recovery must be accepted.
//! The vault transactions are built by `vault_build` independently of the
//! interpreter, so acceptance cross-checks the enforcer's reconstruction.
//!
//! Finally, a fresh enforcer syncs the resulting chain from scratch: the batched
//! sync path must resolve the same prior-block prevouts and reach the node's
//! tip, rather than reject the vault spends it never saw live.

use bitcoin::{Amount, OutPoint, Transaction, TxOut};
use futures::channel::mpsc;

use crate::{
    bip360_enforce,
    bip360_flows::{VERDICT_TIMEOUT, mine_on_node, submit_and_expect, validator_only_setup},
    block_verdict::Expect,
    setup::{PostSetup, PreSetup, best_block_hash, read_enforcer_log},
    vault_build::{self, TriggerKind},
};

/// Sats paid into each vault funding output (the rest of the spent coinbase
/// becomes fee, left unclaimed by the hand-built block's coinbase).
const FUNDING_VALUE: u64 = 50_000;

pub async fn test_bip360_vault_enforcement(pre_setup: PreSetup) -> anyhow::Result<()> {
    let bin_paths = pre_setup.bin_paths.clone();
    // A coinbase matures after 100 blocks. Mine enough that the low-height
    // coinbases we fund from (heights 1..=4) are all mature.
    let (res_tx, _res_rx) = mpsc::unbounded();
    let mut post_setup = validator_only_setup(pre_setup, vec![], 104, res_tx).await?;

    // Fund four vault UTXOs in one prior block, so each spend's vault prevout must
    // be resolved via the enforcer's getblock-v3 prefetch (not same-block).
    let vaults = fund_vaults(&mut post_setup, &[1, 2, 3, 4]).await?;
    bip360_enforce::wait_for_enforcer_synced(&post_setup).await?;

    // 1. A correct signed trigger — accepted. Exercises prefetch + taptree
    //    reconstruction + signature + value preservation on a live chain.
    run_case(
        &mut post_setup,
        "valid-trigger",
        vault_build::build_trigger(vaults[0], FUNDING_VALUE, TriggerKind::Valid),
        Expect::Accepted,
    )
    .await?;

    // 2. A forged trigger-auth signature — rejected.
    run_case(
        &mut post_setup,
        "forged-sig",
        vault_build::build_trigger(vaults[1], FUNDING_VALUE, TriggerKind::ForgeSig),
        Expect::Rejected {
            log_contains: "schnorr signature verification failed",
        },
    )
    .await?;

    // 3. A trigger output whose taptree does not match the leaf-update
    //    reconstruction — rejected.
    run_case(
        &mut post_setup,
        "tampered-trigger-out",
        vault_build::build_trigger(vaults[2], FUNDING_VALUE, TriggerKind::TamperTriggerOut),
        Expect::Rejected {
            log_contains: "trigger output taptree does not match",
        },
    )
    .await?;

    // 4. A valid unauthorized recovery — accepted.
    run_case(
        &mut post_setup,
        "valid-recovery",
        vault_build::build_recovery(vaults[3], FUNDING_VALUE),
        Expect::Accepted,
    )
    .await?;

    // 5. Sync parity. Wipe the validator state and sync the whole chain again
    //    from scratch: the batched sync path must resolve the vault spends'
    //    prior-block prevouts just like the live path did, and reach the same
    //    tip without rejecting anything. (A rejection would `invalidateblock`
    //    on the node and move its tip, so compare hashes, not heights.)
    let node_tip = best_block_hash(&post_setup.bitcoind_client).await?;
    let rejections_before = count_rejections(&post_setup)?;
    post_setup.kill_enforcer().await?;
    let validator_dir = post_setup
        .directories
        .enforcer_dir
        .join(crate::setup::bitcoind_regtest_params().data_dir(bitcoin::Network::Regtest, None))
        .join("validator");
    std::fs::remove_dir_all(validator_dir)?;
    let (exit_tx, mut exit_rx) = mpsc::unbounded::<anyhow::Result<()>>();
    // The harness's own restart always enables the wallet.
    let enforcer = post_setup.validator_only_enforcer(
        &bin_paths,
        post_setup.directories.enforcer_dir.clone(),
        post_setup.reserved_ports.enforcer_serve_grpc.port(),
        post_setup.reserved_ports.enforcer_serve_rpc.port(),
    )?;
    let _enforcer_task = enforcer.spawn_command_with_args::<_, String, _, _, _>(
        [(
            "RUST_LOG",
            "h2=info,hyper_util=info,jsonrpsee-client=debug,jsonrpsee-http=debug,connectrpc=debug,trace",
        )],
        [],
        move |err| {
            let _err: Result<(), _> = exit_tx.unbounded_send(Err(err));
        },
    );
    bip360_enforce::wait_for_enforcer_synced(&post_setup).await?;
    // `Err` is the empty channel: no exit has been reported.
    anyhow::ensure!(
        exit_rx.try_recv().is_err(),
        "the resynced enforcer must still be running"
    );
    let resynced_tip = best_block_hash(&post_setup.bitcoind_client).await?;
    anyhow::ensure!(
        resynced_tip == node_tip,
        "the node's tip moved during the resync (from {node_tip} to {resynced_tip}): \
         the sync path rejected a block the live path accepted"
    );
    let rejections_after = count_rejections(&post_setup)?;
    anyhow::ensure!(
        rejections_after == rejections_before,
        "the resync must not reject any block: {rejections_before} rejections before, \
         {rejections_after} after"
    );
    tracing::info!("sync parity PASS");

    Ok(())
}

/// How many blocks the enforcer has rejected so far, per its log.
fn count_rejections(post_setup: &PostSetup) -> anyhow::Result<usize> {
    let log = read_enforcer_log(&post_setup.directories.enforcer_dir)?;
    Ok(log.matches("rejecting block").count()
        + log.matches("invalid block during batch sync").count())
}

/// Submit a single-spend block and assert the enforcer's verdict, then wait for
/// the enforcer to resettle (a reject reverts bitcoind's tip).
async fn run_case(
    post_setup: &mut PostSetup,
    label: &str,
    spend_tx: Transaction,
    expect: Expect,
) -> anyhow::Result<()> {
    submit_and_expect(post_setup, vec![spend_tx], expect, VERDICT_TIMEOUT).await?;
    tracing::info!(%label, "vault enforcement PASS");
    Ok(())
}

/// Fund one vault UTXO per mature coinbase `height`, all in a single hand-built
/// block, and return their outpoints.
async fn fund_vaults(post_setup: &mut PostSetup, heights: &[u32]) -> anyhow::Result<Vec<OutPoint>> {
    let vault_spk = vault_build::vault_spk();
    let mut funding_txs = Vec::with_capacity(heights.len());
    let mut outpoints = Vec::with_capacity(heights.len());
    for &height in heights {
        let funding = bip360_enforce::coinbase_funding_tx(
            post_setup,
            height,
            vec![TxOut {
                value: Amount::from_sat(FUNDING_VALUE),
                script_pubkey: vault_spk.clone(),
            }],
        )
        .await?;
        outpoints.push(OutPoint {
            txid: funding.compute_txid(),
            vout: 0,
        });
        funding_txs.push(funding);
    }

    let block_hash = mine_on_node(post_setup, funding_txs).await?;
    tracing::info!(%block_hash, count = outpoints.len(), "funded vault UTXOs");
    Ok(outpoints)
}
