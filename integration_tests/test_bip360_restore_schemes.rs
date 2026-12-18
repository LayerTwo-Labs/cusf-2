//! Restoring from the seed brings back, and can spend, a coin of every
//! post-quantum scheme.
//!
//! Every P2QH key derives from the mnemonic, so a wallet directory lost
//! entirely must find its coins again from the chain, and sign for them.

use bip360p_enforcer_lib::proto::mainchain::P2qhScheme;
use futures::channel::mpsc;

use crate::{
    bip360_flows::{
        confirmed_in, fixed_seed_setup_opts, fund_p2qh_outputs, listed_p2qh_outputs, mine_with,
        spend_p2qh, wait_for_recovered_p2qh,
    },
    integration_test::{fund_enforcer, wait_for_wallet_sync},
    setup::{Mode, Network, PreSetup, wait_for_validator_synced},
    util::BinPaths,
};

const FUNDING_VALUE: u64 = 100_000;
/// Above the queue's 1 sat/vB floor for the largest spend, an
/// SLH-DSA-SHAKE-256s one of about 7,700 vB.
const SPEND_FEE: u64 = 10_000;

const SCHEMES: [P2qhScheme; 6] = [
    P2qhScheme::P2QH_SCHEME_MLDSA44,
    P2qhScheme::P2QH_SCHEME_MLDSA65,
    P2qhScheme::P2QH_SCHEME_MLDSA87,
    P2qhScheme::P2QH_SCHEME_SLH128S,
    P2qhScheme::P2QH_SCHEME_SLH192S,
    P2qhScheme::P2QH_SCHEME_SLH256S,
];

pub async fn test_bip360_restore_schemes(bin_paths: BinPaths) -> anyhow::Result<()> {
    let (res_tx, _res_rx) = mpsc::unbounded();
    let pre_setup = PreSetup::new(bin_paths.clone(), Network::Regtest)?;
    let mut post_setup = pre_setup
        .setup(
            Mode::GetBlockTemplate,
            fixed_seed_setup_opts(),
            res_tx.clone(),
        )
        .await?;
    let post_setup = &mut post_setup;
    fund_enforcer(post_setup).await?;
    let coins = fund_p2qh_outputs(post_setup, &SCHEMES, FUNDING_VALUE).await?;
    let listed = listed_p2qh_outputs(post_setup).await?;
    anyhow::ensure!(
        coins.iter().all(|coin| listed.contains(coin)),
        "every funded output must be the wallet's before the wipe"
    );

    // Lose the whole wallet directory and start again from the same words.
    let wallet_dir =
        crate::setup::enforcer_regtest_wallet_dir(&post_setup.directories.enforcer_dir);
    post_setup.kill_enforcer().await?;
    std::fs::remove_dir_all(&wallet_dir)?;
    post_setup
        .restart_enforcer(&bin_paths, [] as [&str; 0], res_tx.clone())
        .await?;
    wait_for_validator_synced(&post_setup.validator_service_client).await?;
    wait_for_wallet_sync(post_setup).await?;

    // Key generation for the recovery runs in the background once the wallet
    // reaches the tip.
    wait_for_recovered_p2qh(post_setup, &coins).await?;

    // The restored wallet signs for each.
    let destination = post_setup.receive_address.to_string();
    let mut spends = Vec::new();
    for (coin, scheme) in coins.iter().zip(SCHEMES) {
        let txid = spend_p2qh(
            post_setup,
            *coin,
            &destination,
            FUNDING_VALUE - SPEND_FEE,
            SPEND_FEE,
        )
        .await
        .map_err(|err| anyhow::anyhow!("spending the restored {scheme:?} coin: {err:#}"))?;
        spends.push(txid);
    }
    let mined_in = mine_with(post_setup, &spends).await?;
    for txid in spends {
        anyhow::ensure!(
            confirmed_in(post_setup, txid).await? == Some(mined_in),
            "{txid} was not mined in {mined_in}"
        );
    }
    anyhow::ensure!(
        listed_p2qh_outputs(post_setup)
            .await?
            .iter()
            .all(|listed| !coins.contains(listed)),
        "the spent coins must leave the wallet's P2QH outputs"
    );
    Ok(())
}
