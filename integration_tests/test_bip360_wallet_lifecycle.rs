//! Full P2QH wallet-lifecycle trial, run against a stock node.
//!
//! For every P2QH spend scheme this exercises the complete path the enforcer
//! exposes over its wallet gRPC service:
//!
//!   1. `CreateP2qhAddress` mints a witness-v2 P2QH address; the enforcer stores
//!      the key material.
//!   2. The enforcer wallet pays that address (`SendTransaction`); the standard
//!      funding tx is mined via the enforcer's own block template.
//!   3. `ListP2qhOutputs` surfaces the confirmed output as the wallet's.
//!   4. `SpendP2qh` builds the nonstandard witness-v2 spend and enqueues it in
//!      the block producer.
//!   5. Mining pulls the enforcer's block template, whose `finalize_block_template`
//!      injects the queued spend into the suffix; `submitblock` lands it on a
//!      node that would never have relayed it.
//!   6. The enforcer validates the spend on block-connect and keeps the block on
//!      its active chain; the spent output leaves the P2QH UTXO set.

use std::collections::HashMap;

use bip360p_enforcer_lib::proto::mainchain::P2qhScheme;
use bitcoin::{OutPoint, Txid};

use crate::{
    bip360_flows::{
        confirmed_in, find_p2qh_output, mine_with, new_p2qh_address, send, spend_p2qh,
        spend_p2qh_for_fee,
    },
    integration_test::fund_enforcer,
    setup::PostSetup,
};

/// Sats paid into each freshly created P2QH address.
const FUNDING_VALUE: u64 = 100_000;
/// Absolute fee taken by the P2QH spend: above the queue's 1 sat/vB floor for
/// every scheme but SLH-DSA-SHAKE-256s (a spend of about 7,700 vB), which
/// leaves the fee to the wallet.
const SPEND_FEE: u64 = 6_000;
/// Amount paid to the recipient in the partial-spend leg (well below the funded
/// value so the remainder is returned as change rather than burned as fee).
const PARTIAL_AMOUNT: u64 = 40_000;

pub async fn test_bip360_wallet_lifecycle(mut post_setup: PostSetup) -> anyhow::Result<()> {
    // Give the enforcer wallet a spendable balance.
    fund_enforcer(&mut post_setup).await?;

    let destination = post_setup.receive_address.to_string();

    for (scheme, label) in [
        (P2qhScheme::P2QH_SCHEME_MLDSA44, "mldsa44"),
        (P2qhScheme::P2QH_SCHEME_MLDSA65, "mldsa65"),
        (P2qhScheme::P2QH_SCHEME_MLDSA87, "mldsa87"),
        (P2qhScheme::P2QH_SCHEME_SLH128S, "slh128s"),
        (P2qhScheme::P2QH_SCHEME_SLH192S, "slh192s"),
        (P2qhScheme::P2QH_SCHEME_SLH256S, "slh256s"),
    ] {
        run_scheme(&mut post_setup, scheme, label, &destination).await?;
    }

    // A partial spend must return the remainder as change to a new P2QH output.
    run_partial_spend_change(&mut post_setup, &destination).await?;

    Ok(())
}

/// Pay `FUNDING_VALUE` to a new P2QH address of `scheme`, mine it via the
/// enforcer's template, and return the confirmed output, which
/// `ListP2qhOutputs` must list with that value.
async fn fund(
    post_setup: &mut PostSetup,
    scheme: P2qhScheme,
    label: &str,
) -> anyhow::Result<OutPoint> {
    let address = new_p2qh_address(post_setup, scheme).await?;
    tracing::info!(%label, %address, "created P2QH address");
    let funding_txid = send(post_setup, HashMap::from([(address, FUNDING_VALUE)])).await?;
    mine_with(post_setup, &[funding_txid]).await?;
    listed_output(post_setup, funding_txid, FUNDING_VALUE, label).await
}

async fn run_scheme(
    post_setup: &mut PostSetup,
    scheme: P2qhScheme,
    label: &str,
    destination: &str,
) -> anyhow::Result<()> {
    // 1-3. Create a P2QH address for this scheme, fund it, and find the
    //      confirmed output in ListP2qhOutputs.
    let coin = fund(post_setup, scheme, label).await?;

    // 4 + 5. Spend the output (enqueues the nonstandard spend), then mine — the
    // enforcer template injects it into the block suffix and submitblock lands it.
    // The largest scheme leaves the fee to the wallet: the queue's minimum
    // feerate (1 sat/vB on regtest) for the spend's exact weight.
    let default_fee = scheme == P2qhScheme::P2QH_SCHEME_SLH256S;
    let amount_sats = FUNDING_VALUE
        - if default_fee {
            3 * SPEND_FEE
        } else {
            SPEND_FEE
        };
    let spend = spend_p2qh_for_fee(
        post_setup,
        coin,
        destination,
        amount_sats,
        (!default_fee).then_some(SPEND_FEE),
    )
    .await?;
    let spend_txid = spend.txid;
    tracing::info!(%label, %spend_txid, "enqueued P2QH spend; mining spend block");

    // 6a. The enforcer must keep the block containing the spend on its chain.
    let best_hash = mine_with(post_setup, &[spend_txid]).await?;

    // 6b. The spend must be mined into that block.
    anyhow::ensure!(
        confirmed_in(post_setup, spend_txid).await? == Some(best_hash),
        "{label}: spend {spend_txid} not confirmed in the enforcer-mined block"
    );
    if default_fee {
        let raw = crate::util::node_rpc(
            &post_setup.bitcoind_client,
            "getrawtransaction",
            [spend_txid.to_string(), "true".to_string()],
        )
        .await?;
        let vsize = serde_json::from_str::<serde_json::Value>(&raw)?["vsize"]
            .as_u64()
            .ok_or_else(|| anyhow::anyhow!("{label}: getrawtransaction has no vsize"))?;
        let fee = FUNDING_VALUE - amount_sats - spend.change_sats;
        anyhow::ensure!(
            spend.change_sats > 0 && fee == vsize,
            "{label}: default fee {fee} != 1 sat/vB for {vsize} vB (change {})",
            spend.change_sats
        );
    }
    crate::bip360_enforce::ensure_replay_protected(post_setup, spend_txid).await?;

    // 6c. The spent output must leave the P2QH UTXO set.
    anyhow::ensure!(
        find_p2qh_output(post_setup, coin.txid).await?.is_none(),
        "{label}: spent P2QH output {coin} still present after spend was mined"
    );

    tracing::info!(%label, "P2QH lifecycle PASS: create → fund → list → spend → mine → validate");
    Ok(())
}

/// Fund a fresh ML-DSA-44 P2QH output, spend only PART of it, and prove the
/// remainder comes back as a new P2QH change output of the wallet's that is itself
/// spendable — i.e. the change is not burned as fee.
async fn run_partial_spend_change(
    post_setup: &mut PostSetup,
    destination: &str,
) -> anyhow::Result<()> {
    let label = "partial_change";
    let expected_change = FUNDING_VALUE - PARTIAL_AMOUNT - SPEND_FEE;

    // Create + fund an ML-DSA-44 P2QH output, mined via the enforcer.
    let funded = fund(post_setup, P2qhScheme::P2QH_SCHEME_MLDSA44, label).await?;

    // Partial spend: pay PARTIAL_AMOUNT, keep the rest as change.
    let spend = spend_p2qh_for_fee(
        post_setup,
        funded,
        destination,
        PARTIAL_AMOUNT,
        Some(SPEND_FEE),
    )
    .await?;
    anyhow::ensure!(
        spend.change_sats == expected_change,
        "{label}: change_sats {} != expected {expected_change}",
        spend.change_sats
    );
    anyhow::ensure!(
        !spend.change_address.is_empty(),
        "{label}: partial spend returned no change address"
    );
    mine_with(post_setup, &[spend.txid]).await?;

    // The change must appear as a new wallet P2QH output worth expected_change.
    let change_output = listed_output(post_setup, spend.txid, expected_change, label).await?;

    // ...and it must itself be spendable (drain it).
    let change_spend_txid = spend_p2qh(
        post_setup,
        change_output,
        destination,
        expected_change - SPEND_FEE,
        SPEND_FEE,
    )
    .await?;
    mine_with(post_setup, &[change_spend_txid]).await?;

    // The change output is now spent and gone from the P2QH set.
    anyhow::ensure!(
        find_p2qh_output(post_setup, spend.txid).await?.is_none(),
        "{label}: change output {change_output} still present after being spent"
    );

    tracing::info!(%change_spend_txid, "partial-spend change leg PASS");
    Ok(())
}

/// The wallet's confirmed P2QH output that `txid` created, which must be
/// worth `expected_value`.
async fn listed_output(
    post_setup: &mut PostSetup,
    txid: Txid,
    expected_value: u64,
    label: &str,
) -> anyhow::Result<OutPoint> {
    let output = find_p2qh_output(post_setup, txid).await?.ok_or_else(|| {
        anyhow::anyhow!("{label}: P2QH output {txid} absent from ListP2qhOutputs")
    })?;
    anyhow::ensure!(
        output.value_sats == expected_value,
        "{label}: P2QH output {txid} value {} != expected {expected_value}",
        output.value_sats
    );
    Ok(OutPoint {
        txid,
        vout: output.vout,
    })
}
