//! A reorg with BIP360+ spends on both sides of it, in wallet mode.
//!
//! Block N carries a P2QH spend, an OP_CAT and an OP_CHECKTEMPLATEVERIFY
//! tapscript spend and a vault trigger, all built by the wallet and mined from
//! the enforcer's template; block N+1 recovers the trigger (OP_VAULT_RECOVER),
//! a child of block N. Invalidating N on the node must unwind the validator's
//! P2QH UTXO set and the wallet's tapscript and vault views, and queue all
//! five spends again, parent before child.
//!
//! On the fork point, blocks carrying a failing CAT leaf, a CTV spend paying
//! other outputs than its template, and a recovery paying the wrong address
//! are each rejected and invalidated. The replacement block the enforcer then
//! serves carries the five spends again, and the wallet ends where it would
//! have without the reorg.
//!
//! Then a reorg while the enforcer is down: block A is replaced by a longer
//! branch whose first block carries a vault trigger. The restarted enforcer
//! must unwind A and track the trigger, though it never saw the branch live.

use std::collections::HashMap;

use bip360p_enforcer_lib::proto::{
    common::Hex,
    mainchain::{CreateNewAddressRequest, CreateTapscriptAddressRequest, P2qhScheme},
};
use bitcoin::{
    Address, Amount, BlockHash, OutPoint, ScriptBuf, Transaction, TxOut, Txid,
    consensus::encode::deserialize_hex,
};
use futures::channel::mpsc;

use crate::{
    bip360_enforce,
    bip360_flows::{
        VERDICT_TIMEOUT, block_txids, configure_vault, listed_p2qh_outputs,
        listed_tapscript_outputs, mine_on_node, mine_with, new_p2qh_address, raw_witness_item,
        recover, send, spend_p2qh, spend_tapscript, submit_and_expect, template_transaction,
        trigger_unvault, vault_outpoints,
    },
    block_verdict::{Expect, wait_for_enforcer_tip_hash},
    integration_test::{fund_enforcer, wait_for_wallet_sync},
    setup::{
        Mode, Network, PostSetup, PreSetup, SetupOpts, best_block_hash, wait_for_validator_synced,
    },
    tapscript_build,
    util::BinPaths,
    vault_build,
};

const FUNDING_VALUE: u64 = 100_000;
/// Above the queue's 1 sat/vB floor for an ML-DSA-44 spend.
const P2QH_FEE: u64 = 6_000;
const SPEND_FEE: u64 = 1_000;
const VAULT_DELAY: u32 = 10;

/// The outpoint of `tx`'s output paying `spk`.
async fn outpoint_paying(
    post_setup: &PostSetup,
    txid: Txid,
    spk: &ScriptBuf,
) -> anyhow::Result<OutPoint> {
    let hex = crate::util::node_rpc(
        &post_setup.bitcoind_client,
        "getrawtransaction",
        [txid.to_string()],
    )
    .await?;
    let tx: Transaction = deserialize_hex(hex.trim())?;
    let vout = tx
        .output
        .iter()
        .position(|output| output.script_pubkey == *spk)
        .ok_or_else(|| anyhow::anyhow!("{txid} pays no {spk}"))?;
    Ok(OutPoint {
        txid,
        vout: vout as u32,
    })
}

/// Submit a block on the node's tip carrying `tx`, and check the enforcer
/// rejects and invalidates it.
async fn expect_rejected(
    post_setup: &mut PostSetup,
    tx: Transaction,
    log_contains: &'static str,
) -> anyhow::Result<()> {
    submit_and_expect(
        post_setup,
        vec![tx],
        Expect::Rejected { log_contains },
        VERDICT_TIMEOUT,
    )
    .await?;
    Ok(())
}

pub async fn test_bip360_reorg(bin_paths: BinPaths) -> anyhow::Result<()> {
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
    // Mature every coin the wallet may pay a vault spend's fee with, at any
    // height this trial reorgs to.
    bip360_enforce::generate_blocks(post_setup, 10).await?;
    wait_for_wallet_sync(post_setup).await?;
    let destination: Address = post_setup.receive_address.clone();
    let lock_time = crate::setup::bitcoind_regtest_params().spend_lock_time();

    // The wallet's coins: a P2QH address, a CAT + CTV tree, a vault.
    let p2qh_address = new_p2qh_address(post_setup, P2qhScheme::P2QH_SCHEME_MLDSA44).await?;
    let ctv_target = TxOut {
        value: Amount::from_sat(FUNDING_VALUE - SPEND_FEE),
        script_pubkey: destination.script_pubkey(),
    };
    let leaves = [
        tapscript_build::cat_leaf(),
        tapscript_build::ctv_leaf_for(&ctv_target, lock_time),
    ];
    let tree_address = post_setup
        .wallet_service_client
        .create_tapscript_address(CreateTapscriptAddressRequest {
            leaf_scripts: leaves
                .iter()
                .map(|leaf| Hex::encode(&leaf.as_bytes()))
                .collect(),
        })
        .await?
        .into_owned()
        .address;
    let recovery_key = post_setup
        .wallet_service_client
        .create_new_address(CreateNewAddressRequest::default())
        .await?
        .into_owned()
        .address;
    let vault_address = configure_vault(post_setup, &recovery_key, VAULT_DELAY)
        .await?
        .0
        .vault_address;

    // Hand-built outputs for the competing branch's violations.
    let (cat_spk, cat_address) = tapscript_build::leaf_output(&tapscript_build::cat_leaf());
    let other_target = TxOut {
        value: Amount::from_sat(FUNDING_VALUE - SPEND_FEE),
        script_pubkey: destination.script_pubkey(),
    };
    let (ctv_spk, ctv_address) = tapscript_build::leaf_output(&tapscript_build::ctv_leaf_for(
        &other_target,
        bitcoin::absolute::LockTime::ZERO,
    ));

    let funding = send(
        post_setup,
        HashMap::from([
            (p2qh_address, FUNDING_VALUE),
            (tree_address.clone(), FUNDING_VALUE),
            (vault_address.clone(), FUNDING_VALUE),
            (cat_address.to_string(), FUNDING_VALUE),
            (ctv_address.to_string(), FUNDING_VALUE),
            (vault_build::vault_address().to_string(), FUNDING_VALUE),
        ]),
    )
    .await?;
    // The tree needs a second output, one for each leaf.
    let funding_2 = send(
        post_setup,
        HashMap::from([(tree_address.clone(), FUNDING_VALUE)]),
    )
    .await?;
    mine_with(post_setup, &[funding, funding_2]).await?;

    let [p2qh_coin] = listed_p2qh_outputs(post_setup).await?[..] else {
        anyhow::bail!("expected one P2QH output");
    };
    let tree_coins: Vec<OutPoint> = listed_tapscript_outputs(post_setup)
        .await?
        .into_iter()
        .map(|coin| coin.outpoint)
        .collect();
    let [cat_coin, ctv_coin] = tree_coins[..] else {
        anyhow::bail!("expected two tapscript outputs, got {tree_coins:?}");
    };
    let [vault_coin] = vault_outpoints(post_setup).await?[..] else {
        anyhow::bail!("expected one vault output");
    };
    let hand_cat = outpoint_paying(post_setup, funding, &cat_spk).await?;
    let hand_ctv = outpoint_paying(post_setup, funding, &ctv_spk).await?;
    let hand_vault = outpoint_paying(post_setup, funding, &vault_build::vault_spk()).await?;

    // Block N: a P2QH spend, the CAT and CTV leaves, and a vault trigger.
    let p2qh_spend = spend_p2qh(
        post_setup,
        p2qh_coin,
        &destination.to_string(),
        FUNDING_VALUE - P2QH_FEE,
        P2QH_FEE,
    )
    .await?;
    let pay = FUNDING_VALUE - SPEND_FEE;
    let cat_spend = spend_tapscript(
        post_setup,
        cat_coin,
        0,
        vec![raw_witness_item(b"ab"), raw_witness_item(b"cd")],
        &destination,
        pay,
    )
    .await?;
    let ctv_spend = spend_tapscript(post_setup, ctv_coin, 1, vec![], &destination, pay).await?;
    let trigger = trigger_unvault(post_setup, vault_coin, &destination).await?;
    let block_n = mine_with(
        post_setup,
        &[p2qh_spend, cat_spend, ctv_spend, trigger.txid],
    )
    .await?;
    anyhow::ensure!(
        vault_outpoints(post_setup).await? == vec![trigger],
        "the confirmed trigger must be the vault's only output"
    );

    // Block N+1: recover the trigger, a child of block N.
    let recovery = recover(post_setup, trigger, String::new()).await?;
    mine_with(post_setup, &[recovery]).await?;
    anyhow::ensure!(vault_outpoints(post_setup).await?.is_empty());

    // Invalidate N: the node drops N+1 and N, and the enforcer follows.
    let header = crate::util::node_rpc(
        &post_setup.bitcoind_client,
        "getblockheader",
        [block_n.to_string()],
    )
    .await?;
    let fork_point: BlockHash =
        serde_json::from_str::<serde_json::Value>(&header)?["previousblockhash"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("block N has no parent"))?
            .parse()?;
    crate::util::node_rpc(
        &post_setup.bitcoind_client,
        "invalidateblock",
        [block_n.to_string()],
    )
    .await?;
    wait_for_enforcer_tip_hash(post_setup, fork_point).await?;
    anyhow::ensure!(
        listed_p2qh_outputs(post_setup).await? == vec![p2qh_coin],
        "the P2QH coin must be unspent again"
    );
    anyhow::ensure!(
        listed_tapscript_outputs(post_setup)
            .await?
            .iter()
            .all(|coin| coin.spent_by.is_none()),
        "the CAT and CTV coins must be unspent again"
    );
    anyhow::ensure!(
        vault_outpoints(post_setup).await? == vec![vault_coin],
        "the vault coin must be vaulted again, with no trigger listed"
    );
    tracing::info!("block N and its child disconnected");

    // The competing branch: each violation is rejected and invalidated.
    expect_rejected(
        post_setup,
        tapscript_build::build_cat_spend(
            hand_cat,
            Amount::from_sat(FUNDING_VALUE),
            Amount::from_sat(SPEND_FEE),
            &destination,
            false,
        ),
        "script evaluated to false",
    )
    .await?;
    let mut ctv = tapscript_build::build_ctv_spend(hand_ctv, &other_target);
    ctv.output[0].value -= Amount::from_sat(1);
    expect_rejected(
        post_setup,
        ctv,
        "OP_CHECKTEMPLATEVERIFY template hash mismatch",
    )
    .await?;
    let mut recovery_elsewhere = vault_build::build_recovery(hand_vault, FUNDING_VALUE);
    recovery_elsewhere.output[0].script_pubkey = destination.script_pubkey();
    expect_rejected(
        post_setup,
        recovery_elsewhere,
        "OP_VAULT_RECOVER recovery output scriptPubKey hash mismatch",
    )
    .await?;
    tracing::info!("competing violations rejected");

    // The replacement block carries all five spends again, the trigger
    // before its recovery.
    let spends = [p2qh_spend, cat_spend, ctv_spend, trigger.txid, recovery];
    let replacement = mine_with(post_setup, &spends).await?;
    let txids = block_txids(post_setup, replacement).await?;
    let position = |txid| txids.iter().position(|t| *t == txid);
    let (Some(trigger_at), Some(recovery_at)) = (position(trigger.txid), position(recovery)) else {
        anyhow::bail!("the replacement block must carry the trigger and its recovery");
    };
    anyhow::ensure!(
        trigger_at < recovery_at,
        "the trigger must precede its recovery"
    );
    anyhow::ensure!(
        !listed_p2qh_outputs(post_setup).await?.contains(&p2qh_coin),
        "the P2QH coin must be spent"
    );
    let tree = listed_tapscript_outputs(post_setup).await?;
    let spent_by = |coin, spend| {
        tree.iter()
            .any(|listed| listed.outpoint == coin && listed.spent_by == Some(spend))
    };
    anyhow::ensure!(
        spent_by(cat_coin, cat_spend) && spent_by(ctv_coin, ctv_spend),
        "the CAT and CTV coins must be spent by their spends, got {tree:?}"
    );
    anyhow::ensure!(
        vault_outpoints(post_setup).await?.is_empty(),
        "the vault must be empty after the recovery"
    );
    tracing::info!("live reorg handled");

    // A reorg while the enforcer is down. The trigger is queued but left out
    // of block A, which the node mines from its own mempool.
    let funding_3 = send(post_setup, HashMap::from([(vault_address, FUNDING_VALUE)])).await?;
    mine_with(post_setup, &[funding_3]).await?;
    let [vault_coin_2] = vault_outpoints(post_setup).await?[..] else {
        anyhow::bail!("expected one vault output");
    };
    let trigger_2 = trigger_unvault(post_setup, vault_coin_2, &destination).await?;
    let trigger_2_tx = template_transaction(post_setup, trigger_2.txid).await?;
    bip360_enforce::generate_blocks(post_setup, 1).await?;
    let block_a = best_block_hash(&post_setup.bitcoind_client).await?;
    wait_for_enforcer_tip_hash(post_setup, block_a).await?;

    post_setup.kill_enforcer().await?;
    crate::util::node_rpc(
        &post_setup.bitcoind_client,
        "invalidateblock",
        [block_a.to_string()],
    )
    .await?;
    mine_on_node(post_setup, vec![trigger_2_tx]).await?;
    bip360_enforce::generate_blocks(post_setup, 1).await?;
    let tip = best_block_hash(&post_setup.bitcoind_client).await?;
    post_setup
        .restart_enforcer(&bin_paths, [] as [&str; 0], res_tx.clone())
        .await?;
    wait_for_validator_synced(&post_setup.validator_service_client).await?;
    wait_for_enforcer_tip_hash(post_setup, tip).await?;
    anyhow::ensure!(
        vault_outpoints(post_setup).await? == vec![trigger_2],
        "the trigger mined while the enforcer was down must be tracked"
    );
    tracing::info!("bip360 reorg PASS");
    Ok(())
}
