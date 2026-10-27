//! The BIP 345 vault through the wallet's RPCs, in wallet mode.
//!
//! `ConfigureVault`, then three deposits. The first is triggered, waits out
//! the spend delay and completes to its destination. The second is recovered
//! with a fee coin from the wallet. The third is recovered with a funding
//! PSBT that bitcoind's wallet signed `ALL|ANYONECANPAY`, as a recovery would
//! be paid for once the wallet has been drained.

use std::collections::HashMap;

use bip360p_enforcer_lib::proto::mainchain::vault_output;
use bitcoin::{Address, ScriptBuf, Transaction, Txid, consensus::encode::deserialize_hex};
use connectrpc::ErrorCode;

use crate::{
    bip360_enforce,
    bip360_flows::{
        complete, configure_vault, listed, mine_with, outpoint_of, recover, send, trigger_unvault,
        vault_info,
    },
    integration_test::{fund_enforcer, wait_for_wallet_sync},
    setup::PostSetup,
};

const FUNDING_VALUE: u64 = 100_000;
const VAULT_DELAY: u32 = 5;
/// `TriggerUnvault`'s default withdrawal fee.
const WITHDRAWAL_FEE: u64 = 1_000;

async fn get_tx(post_setup: &PostSetup, txid: Txid) -> anyhow::Result<Transaction> {
    let hex = crate::util::node_rpc(
        &post_setup.bitcoind_client,
        "getrawtransaction",
        [txid.to_string()],
    )
    .await?;
    Ok(deserialize_hex(hex.trim())?)
}

/// What `tx`'s outputs pay `spk`, in sats.
fn paid(tx: &Transaction, spk: &ScriptBuf) -> u64 {
    tx.output
        .iter()
        .filter(|output| output.script_pubkey == *spk)
        .map(|output| output.value.to_sat())
        .sum()
}

/// A PSBT from bitcoind's wallet paying `sats` to `address` at output 0, its
/// inputs finalized and signed `ALL|ANYONECANPAY`.
async fn funding_psbt(post_setup: &PostSetup, address: &str, sats: u64) -> anyhow::Result<String> {
    let outputs = format!(
        r#"[{{"{address}":{}}}]"#,
        bitcoin::Amount::from_sat(sats).to_btc()
    );
    let args = [
        "[]".to_owned(),
        outputs,
        // The enforcer's spends carry the fork's replay-protection lock
        // time, and so must a PSBT funding one.
        crate::setup::bitcoind_regtest_params()
            .spend_lock_time()
            .to_consensus_u32()
            .to_string(),
        r#"{"changePosition":1,"fee_rate":25,"minconf":1}"#.to_owned(),
    ];
    // Core 32 and later write a version 2 PSBT unless told otherwise, and the
    // enforcer reads version 0. Older nodes do not know the argument.
    let version_0 = ["true", "2", "0"].map(str::to_owned);
    let funded = match crate::util::node_rpc(
        &post_setup.bitcoind_client,
        "walletcreatefundedpsbt",
        args.iter().cloned().chain(version_0),
    )
    .await
    {
        Ok(funded) => funded,
        Err(_) => {
            crate::util::node_rpc(&post_setup.bitcoind_client, "walletcreatefundedpsbt", args)
                .await?
        }
    };
    let funded: serde_json::Value = serde_json::from_str(&funded)?;
    let psbt = funded["psbt"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("walletcreatefundedpsbt returned no psbt: {funded}"))?;
    let processed = crate::util::node_rpc(
        &post_setup.bitcoind_client,
        "walletprocesspsbt",
        [psbt, "true", "ALL|ANYONECANPAY"],
    )
    .await?;
    let processed: serde_json::Value = serde_json::from_str(&processed)?;
    anyhow::ensure!(
        processed["complete"].as_bool() == Some(true),
        "walletprocesspsbt left the PSBT incomplete: {processed}"
    );
    Ok(processed["psbt"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("walletprocesspsbt returned no psbt"))?
        .to_owned())
}

pub async fn test_bip360_vault_wallet(mut post_setup: PostSetup) -> anyhow::Result<()> {
    let post_setup = &mut post_setup;
    // A coinbase for bitcoind's wallet, mature by the time it funds a
    // recovery.
    bip360_enforce::generate_blocks(post_setup, 1).await?;
    fund_enforcer(post_setup).await?;
    bip360_enforce::generate_blocks(post_setup, 10).await?;
    wait_for_wallet_sync(post_setup).await?;

    let recovery_address = crate::util::node_rpc(
        &post_setup.bitcoind_client,
        "getnewaddress",
        [] as [&str; 0],
    )
    .await?;
    let recovery_spk = recovery_address
        .parse::<Address<_>>()?
        .assume_checked()
        .script_pubkey();
    let (config, _discovered) = configure_vault(post_setup, &recovery_address, VAULT_DELAY).await?;
    anyhow::ensure!(config.recovery_address == recovery_address);

    let mut deposits = Vec::new();
    for _ in 0..3 {
        deposits.push(
            send(
                post_setup,
                HashMap::from([(config.vault_address.clone(), FUNDING_VALUE)]),
            )
            .await?,
        );
    }
    mine_with(post_setup, &deposits).await?;
    let info = vault_info(post_setup).await?;
    anyhow::ensure!(
        info.vaulted_sats == 3 * FUNDING_VALUE && info.outputs.len() == 3,
        "expected three vaulted outputs, got {info:?}"
    );
    anyhow::ensure!(
        info.outputs.iter().all(|output| {
            output.state.as_known() == Some(vault_output::State::STATE_VAULTED)
                && output.recovery_address == recovery_address
        }),
        "every deposit must be vaulted, recovering to the configured address"
    );
    let coins = info
        .outputs
        .iter()
        .map(outpoint_of)
        .collect::<anyhow::Result<Vec<_>>>()?;
    let [withdrawn, wallet_recovered, psbt_recovered] = coins[..] else {
        unreachable!("three outputs checked above")
    };

    // 1. Withdraw: trigger, wait out the delay, complete.
    let destination = post_setup.receive_address.clone();
    let trigger = trigger_unvault(post_setup, withdrawn, &destination).await?;
    mine_with(post_setup, &[trigger.txid]).await?;
    let unvaulting = listed(post_setup, trigger).await?;
    let target_sats = FUNDING_VALUE - WITHDRAWAL_FEE;
    anyhow::ensure!(
        unvaulting.state.as_known() == Some(vault_output::State::STATE_UNVAULTING)
            && unvaulting.target_address == destination.to_string()
            && unvaulting.target_sats == target_sats
            && unvaulting.unlock_height == unvaulting.confirmed_height + VAULT_DELAY,
        "the trigger must be unvaulting to the destination, got {unvaulting:?}"
    );
    let early = complete(post_setup, trigger).await;
    anyhow::ensure!(
        early.as_ref().is_err_and(|err| {
            err.code == ErrorCode::FailedPrecondition
                && err
                    .message
                    .as_deref()
                    .is_some_and(|m| m.contains("unlocks at height"))
        }),
        "an early completion must be refused, got {early:?}"
    );
    bip360_enforce::generate_blocks(post_setup, VAULT_DELAY - 1).await?;
    wait_for_wallet_sync(post_setup).await?;
    anyhow::ensure!(
        listed(post_setup, trigger).await?.state.as_known()
            == Some(vault_output::State::STATE_UNVAULT_READY),
        "the trigger must be ready once the next block reaches its unlock height"
    );
    let withdrawal = complete(post_setup, trigger).await?;
    mine_with(post_setup, &[withdrawal]).await?;
    let withdrawal = get_tx(post_setup, withdrawal).await?;
    anyhow::ensure!(
        paid(&withdrawal, &destination.script_pubkey()) == target_sats,
        "the withdrawal must pay its destination the committed amount"
    );
    tracing::info!("vault withdrawal completed");

    // 2. Recover with the wallet's own fee coin.
    let recovery = recover(post_setup, wallet_recovered, String::new()).await?;
    mine_with(post_setup, &[recovery]).await?;
    anyhow::ensure!(
        paid(&get_tx(post_setup, recovery).await?, &recovery_spk) == FUNDING_VALUE,
        "the recovery must pay the whole output to the recovery address"
    );
    tracing::info!("vault recovered with a wallet fee coin");

    // 3. Recover with a funding PSBT. One that pays the recovery address
    //    less than the output is refused.
    let short = funding_psbt(post_setup, &recovery_address, FUNDING_VALUE - 1).await?;
    let refused = recover(post_setup, psbt_recovered, short).await;
    anyhow::ensure!(
        refused.as_ref().is_err_and(|err| {
            err.code == ErrorCode::InvalidArgument
                && err
                    .message
                    .as_deref()
                    .is_some_and(|m| m.contains("must pay the recovery address"))
        }),
        "an underpaying funding PSBT must be refused, got {refused:?}"
    );
    let psbt = funding_psbt(post_setup, &recovery_address, FUNDING_VALUE).await?;
    let recovery = recover(post_setup, psbt_recovered, psbt).await?;
    mine_with(post_setup, &[recovery]).await?;
    let recovery = get_tx(post_setup, recovery).await?;
    anyhow::ensure!(
        recovery.input.last().map(|input| input.previous_output) == Some(psbt_recovered),
        "the vault input must come last"
    );
    anyhow::ensure!(
        recovery.output[0].script_pubkey == recovery_spk
            && recovery.output[0].value.to_sat() == FUNDING_VALUE,
        "output 0 must pay the recovery address the whole output"
    );
    tracing::info!("vault recovered with a funding PSBT");

    anyhow::ensure!(
        vault_info(post_setup).await?.outputs.is_empty(),
        "the vault must be empty"
    );
    tracing::info!("bip360 vault wallet PASS");
    Ok(())
}
