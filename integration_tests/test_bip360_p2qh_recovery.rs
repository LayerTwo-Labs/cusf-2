//! P2QH keys derive from the wallet seed, so the 12-word mnemonic alone
//! recovers the coins: create the wallet from fixed words, mint a derived key,
//! fund it, wipe the whole wallet data dir, restart the enforcer from the same
//! words, and the output is ours again at the same index, with the regular
//! coins back too.
//!
//! The vault leg: configure a vault and deposit to it before the wipe; after
//! the restart, `ConfigureVault` with the same recovery key and delay yields
//! the same vault address and rediscovers the deposit from the node's UTXO
//! set, and repeating it neither mints a new vault nor loses the output. A
//! second deposit triggered before the wipe, which no scan can find, is
//! learned from the chain and recovered.
//! Configuring a different vault first does not move it: Key #1's index
//! follows from the parameters, not from configure order.

use std::collections::HashMap;

use bip360p_enforcer_lib::proto::mainchain::{
    CreateNewAddressRequest, CreateP2qhAddressRequest, GetBalanceRequest, P2qhScheme, vault_output,
};
use bitcoin::OutPoint;
use futures::channel::mpsc;

use crate::{
    bip360_flows::{
        configure_vault, find_p2qh_output, fixed_seed_setup_opts, mine_with, outpoint_of, recover,
        send, trigger_unvault, vault_info, wait_for_recovered_p2qh,
    },
    integration_test::{fund_enforcer, wait_for_wallet_sync},
    setup::{Mode, Network, PreSetup, wait_for_validator_synced},
    util::BinPaths,
};

const FUNDING_VALUE: u64 = 250_000;
const VAULT_VALUE: u64 = 150_000;
const VAULT_DELAY: u32 = 10;

pub async fn test_bip360_p2qh_recovery(bin_paths: BinPaths) -> anyhow::Result<()> {
    let (res_tx, _res_rx) = mpsc::unbounded();
    let pre_setup = PreSetup::new(bin_paths.clone(), Network::Regtest)?;
    let mut post_setup = pre_setup
        .setup(
            Mode::GetBlockTemplate,
            fixed_seed_setup_opts(),
            res_tx.clone(),
        )
        .await?;
    fund_enforcer(&mut post_setup).await?;

    // A fresh wallet derives from index 0.
    let created = post_setup
        .wallet_service_client
        .create_p2qh_address(CreateP2qhAddressRequest {
            scheme: P2qhScheme::P2QH_SCHEME_MLDSA44.into(),
        })
        .await?
        .into_owned();
    anyhow::ensure!(
        index_of(&created.index) == Some(0),
        "first derived ML-DSA key must be index 0, got {:?}",
        index_of(&created.index)
    );

    let funding_txid = send(
        &mut post_setup,
        HashMap::from([(created.address.clone(), FUNDING_VALUE)]),
    )
    .await?;
    mine_with(&mut post_setup, &[funding_txid]).await?;
    let funded = find_p2qh_output(&mut post_setup, funding_txid)
        .await?
        .ok_or_else(|| anyhow::anyhow!("funded derived output must be ours before the wipe"))?;
    let coin = OutPoint {
        txid: funding_txid,
        vout: funded.vout,
    };

    // Configure a vault and deposit to it. Key #2 is just a destination; a
    // regular wallet address will do.
    let recovery_key = post_setup
        .wallet_service_client
        .create_new_address(CreateNewAddressRequest::default())
        .await?
        .into_owned()
        .address;
    let (config, discovered) = configure_vault(&mut post_setup, &recovery_key, VAULT_DELAY).await?;
    anyhow::ensure!(discovered == 0, "a fresh vault has nothing to discover");
    let vault_address = config.vault_address;
    let deposit_txid = send(
        &mut post_setup,
        HashMap::from([(vault_address.clone(), VAULT_VALUE)]),
    )
    .await?;
    mine_with(&mut post_setup, &[deposit_txid]).await?;
    let info = vault_info(&mut post_setup).await?;
    anyhow::ensure!(
        info.vaulted_sats == VAULT_VALUE,
        "deposit must show as vaulted before the wipe, got {}",
        info.vaulted_sats
    );
    // A second deposit, triggered before the wipe.
    let second = send(
        &mut post_setup,
        HashMap::from([(vault_address.clone(), VAULT_VALUE)]),
    )
    .await?;
    mine_with(&mut post_setup, &[second]).await?;
    let second_coin = vault_info(&mut post_setup)
        .await?
        .outputs
        .iter()
        .map(outpoint_of)
        .collect::<anyhow::Result<Vec<_>>>()?
        .into_iter()
        .find(|outpoint| outpoint.txid == second)
        .ok_or_else(|| anyhow::anyhow!("second deposit not listed"))?;
    let destination = post_setup.receive_address.clone();
    let trigger = trigger_unvault(&mut post_setup, second_coin, &destination).await?;
    mine_with(&mut post_setup, &[trigger.txid]).await?;

    // Wipe the whole wallet (seed, BDK db, P2QH keys) and restart from the
    // same 12 words: the coin is on chain but the keys are gone.
    let wallet_dir =
        crate::setup::enforcer_regtest_wallet_dir(&post_setup.directories.enforcer_dir);
    anyhow::ensure!(
        wallet_dir.join("p2qh.mdb").join("data.mdb").is_file()
            && wallet_dir.join("seed.json").is_file(),
        "expected the wallet files under {}",
        wallet_dir.display()
    );
    post_setup.kill_enforcer().await?;
    std::fs::remove_dir_all(&wallet_dir)?;
    post_setup
        .restart_enforcer(&bin_paths, [] as [&str; 0], res_tx.clone())
        .await?;
    wait_for_validator_synced(&post_setup.validator_service_client).await?;
    wait_for_wallet_sync(&mut post_setup).await?;

    // Recovery runs in the background once the wallet is at tip.
    wait_for_recovered_p2qh(&mut post_setup, &[coin]).await?;
    let ours = find_p2qh_output(&mut post_setup, funding_txid)
        .await?
        .ok_or_else(|| anyhow::anyhow!("the recovered output is no longer listed"))?;
    anyhow::ensure!(
        index_of(&ours.index) == Some(0)
            && ours.address == created.address
            && ours.value_sats == FUNDING_VALUE,
        "recovered output must be index 0 at {}, got index {:?} address {}",
        created.address,
        index_of(&ours.index),
        ours.address
    );

    // The regular coins came back with the seed too.
    let balance = post_setup
        .wallet_service_client
        .get_balance(GetBalanceRequest::default())
        .await?
        .into_owned();
    anyhow::ensure!(
        balance.confirmed_sats > 0,
        "BIP84 balance must be recovered from the mnemonic, got {}",
        balance.confirmed_sats
    );

    // The vault was wiped too: nothing is configured until we re-enter the
    // same parameters, at which point the deposit is rediscovered from the
    // node's UTXO set at the same vault address.
    let info = vault_info(&mut post_setup).await?;
    anyhow::ensure!(
        info.config.into_option().is_none() && info.vaulted_sats == 0,
        "vault config must be gone after the wipe"
    );
    // A different vault configured first must not shift the original's
    // Key #1: its index follows from the parameters alone.
    let (other, other_discovered) =
        configure_vault(&mut post_setup, &recovery_key, VAULT_DELAY + 1).await?;
    anyhow::ensure!(
        other_discovered == 0 && other.vault_address != vault_address,
        "a vault with another delay must be a different, empty vault, got {other_discovered} at {}",
        other.vault_address
    );
    let (restored, restored_discovered) =
        configure_vault(&mut post_setup, &recovery_key, VAULT_DELAY).await?;
    anyhow::ensure!(
        restored_discovered == 1 && restored.vault_address == vault_address,
        "restoring the vault must rediscover 1 output at {vault_address}, got \
         {restored_discovered} at {}",
        restored.vault_address
    );
    let info = vault_info(&mut post_setup).await?;
    anyhow::ensure!(
        info.vaulted_sats == VAULT_VALUE,
        "rediscovered deposit must show as vaulted, got {}",
        info.vaulted_sats
    );
    let output = info
        .outputs
        .iter()
        .find(|o| o.state.as_known() == Some(vault_output::State::STATE_VAULTED))
        .ok_or_else(|| anyhow::anyhow!("no vaulted output after restore"))?;
    anyhow::ensure!(
        output.confirmed_height > 0,
        "rediscovered output must be confirmed"
    );
    // The scan could not see the triggered deposit; the replayed blocks show
    // its trigger, which the restored wallet can recover.
    let restored_trigger = info
        .outputs
        .iter()
        .find(|o| outpoint_of(o).is_ok_and(|outpoint| outpoint == trigger))
        .ok_or_else(|| anyhow::anyhow!("the trigger must be tracked after the restore"))?;
    anyhow::ensure!(
        restored_trigger.state.as_known() == Some(vault_output::State::STATE_UNVAULTING)
            && info.unvaulting_sats == restored_trigger.value_sats,
        "the trigger must show as unvaulting"
    );
    let recovery = recover(&mut post_setup, trigger, String::new()).await?;
    mine_with(&mut post_setup, &[recovery]).await?;
    anyhow::ensure!(
        vault_info(&mut post_setup).await?.unvaulting_sats == 0,
        "the recovered trigger must leave the vault"
    );
    // Same parameters again: the same vault, not a new Key #1.
    let (again, again_discovered) =
        configure_vault(&mut post_setup, &recovery_key, VAULT_DELAY).await?;
    anyhow::ensure!(
        again_discovered == 1 && again.vault_address == vault_address,
        "reconfiguring with the same parameters must reuse the vault"
    );

    // Minting continues past the recovered index.
    let next = post_setup
        .wallet_service_client
        .create_p2qh_address(CreateP2qhAddressRequest {
            scheme: P2qhScheme::P2QH_SCHEME_MLDSA44.into(),
        })
        .await?
        .into_owned();
    anyhow::ensure!(
        index_of(&next.index) == Some(1),
        "next ML-DSA key after recovery must be index 1, got {:?}",
        index_of(&next.index)
    );
    tracing::info!(
        "derived P2QH key, BIP84 coins and the vault recovered from the 12-word mnemonic"
    );
    Ok(())
}

fn index_of(
    field: &buffa::MessageField<
        buffa_types::google::protobuf::UInt32Value,
        buffa::Inline<buffa_types::google::protobuf::UInt32Value>,
    >,
) -> Option<u32> {
    field.clone().into_option().map(|i| i.value)
}
