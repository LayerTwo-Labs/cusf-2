//! The wallet side of OP_CAT and OP_CHECKTEMPLATEVERIFY: the enforcer's own
//! wallet derives a key, commits caller-supplied leaves to a tree, is paid at
//! the tree's address, and spends the coins by revealing each leaf in turn —
//! a CAT leaf with literal witness items, a `<key> OP_CHECKSIG` leaf the
//! wallet signs, and a CTV leaf committing to the exact spend. Every spend is
//! mined from the enforcer's template and accepted by its validator.
//!
//! The restore leg: after wiping the wallet directory and restarting from the
//! same words, the key re-derives identically and `CreateTapscriptAddress`
//! with the same leaves yields the same address and rediscovers the unspent
//! output. Leaves are not derivable from the seed, so they must be supplied.

use std::collections::HashMap;

use bip360p_enforcer_lib::proto::{
    common::Hex,
    mainchain::{
        CreateTapscriptAddressRequest, CreateTapscriptAddressResponse, NewTapscriptKeyRequest,
        NewTapscriptKeyResponse, WitnessItem,
    },
};
use bitcoin::{Address, Amount, OutPoint, ScriptBuf, TxOut, Txid, script::Builder};
use buffa::MessageField;
use buffa_types::google::protobuf::UInt32Value;
use connectrpc::ErrorCode;
use futures::channel::mpsc;

use crate::{
    bip360_flows::{
        fixed_seed_setup_opts, listed_tapscript_outputs, mine_with, raw_witness_item as raw, send,
        spend_tapscript as spend,
    },
    integration_test::{fund_enforcer, wait_for_wallet_sync},
    setup::{Mode, Network, PostSetup, PreSetup, wait_for_validator_synced},
    tapscript_build,
    util::BinPaths,
};

const FUNDING_VALUE: u64 = 100_000;
const SPEND_FEE: u64 = 1_000;

/// `err` is an `InvalidArgument` whose message mentions `reason`.
fn refused_for(err: &connectrpc::ConnectError, reason: &str) -> bool {
    err.code == ErrorCode::InvalidArgument
        && err.message.as_deref().is_some_and(|m| m.contains(reason))
}

fn wallet_signature(key_index: u32) -> WitnessItem {
    WitnessItem {
        raw: MessageField::none(),
        wallet_signature_key: MessageField::some(UInt32Value {
            value: key_index,
            ..Default::default()
        }),
    }
}

async fn new_key(post_setup: &mut PostSetup) -> anyhow::Result<(u32, Vec<u8>)> {
    let key: NewTapscriptKeyResponse = post_setup
        .wallet_service_client
        .new_tapscript_key(NewTapscriptKeyRequest::default())
        .await?
        .into_owned();
    let pubkey: Vec<u8> = key
        .xonly_pubkey
        .into_option()
        .ok_or_else(|| anyhow::anyhow!("NewTapscriptKey returned no pubkey"))?
        .decode::<NewTapscriptKeyResponse, _>("xonly_pubkey")?;
    anyhow::ensure!(pubkey.len() == 32, "x-only pubkey must be 32 bytes");
    Ok((key.key_index, pubkey))
}

async fn create_address(
    post_setup: &mut PostSetup,
    leaves: &[ScriptBuf],
) -> anyhow::Result<CreateTapscriptAddressResponse> {
    Ok(post_setup
        .wallet_service_client
        .create_tapscript_address(CreateTapscriptAddressRequest {
            leaf_scripts: leaves
                .iter()
                .map(|leaf| Hex::encode(&leaf.as_bytes()))
                .collect(),
        })
        .await?
        .into_owned())
}

/// Pay `FUNDING_VALUE` to `address` from the enforcer wallet, mine it, and
/// return the tracked output it created.
async fn fund(post_setup: &mut PostSetup, address: &str) -> anyhow::Result<OutPoint> {
    let funding_txid = send(
        post_setup,
        HashMap::from([(address.to_owned(), FUNDING_VALUE)]),
    )
    .await?;
    mine_with(post_setup, &[funding_txid]).await?;
    let output = listed_tapscript_outputs(post_setup)
        .await?
        .into_iter()
        .find(|o| o.outpoint.txid == funding_txid)
        .ok_or_else(|| anyhow::anyhow!("funding {funding_txid} is not tracked"))?;
    anyhow::ensure!(output.confirmed_height > 0, "funding must be confirmed");
    anyhow::ensure!(output.value_sats == FUNDING_VALUE);
    Ok(output.outpoint)
}

/// Mine the queued spend from the enforcer's template, check the validator
/// accepted the block, and check the wallet marked the output spent by it.
async fn mine_and_check_spent(
    post_setup: &mut PostSetup,
    outpoint: OutPoint,
    spend_txid: Txid,
) -> anyhow::Result<()> {
    // Queued spends are in the template at once; a relayed plain-leaf spend
    // reaches it through the node's mempool.
    mine_with(post_setup, &[spend_txid]).await?;
    crate::bip360_enforce::ensure_replay_protected(post_setup, spend_txid).await?;
    let output = listed_tapscript_outputs(post_setup)
        .await?
        .into_iter()
        .find(|o| o.outpoint == outpoint)
        .ok_or_else(|| anyhow::anyhow!("spent output {outpoint} vanished from the list"))?;
    anyhow::ensure!(
        output.spent_by == Some(spend_txid),
        "output {outpoint} must be marked spent by {spend_txid}, got {:?}",
        output.spent_by
    );
    Ok(())
}

pub async fn test_bip360_tapscript_wallet(bin_paths: BinPaths) -> anyhow::Result<()> {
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

    let destination: Address = post_setup.receive_address.clone();
    let pay = FUNDING_VALUE - SPEND_FEE;

    // One key, three leaves: anyone-can-satisfy CAT, the wallet's own
    // `<key> OP_CHECKSIG`, and a CTV committing to the exact spend. The wallet
    // gives its spends the fork's replay-protection lock time, so the CTV
    // template carries it too.
    let (key_index, pubkey) = new_key(&mut post_setup).await?;
    anyhow::ensure!(key_index == 0, "first key must be index 0, got {key_index}");
    let checksig_leaf = Builder::new()
        .push_slice(<[u8; 32]>::try_from(pubkey.as_slice())?)
        .push_opcode(bitcoin::opcodes::all::OP_CHECKSIG)
        .into_script();
    let ctv_target = TxOut {
        value: Amount::from_sat(pay),
        script_pubkey: destination.script_pubkey(),
    };
    let leaves = vec![
        tapscript_build::cat_leaf(),
        checksig_leaf,
        tapscript_build::ctv_leaf_for(
            &ctv_target,
            crate::setup::bitcoind_regtest_params().spend_lock_time(),
        ),
    ];
    // The standard OP_CAT byte (0x7e) is OP_SUCCESS here, so a leaf with it
    // is anyone's: the wallet refuses to make the address.
    let unsafe_leaf = ScriptBuf::from_bytes(vec![0x7e, 0x51]);
    match post_setup
        .wallet_service_client
        .create_tapscript_address(CreateTapscriptAddressRequest {
            leaf_scripts: vec![Hex::encode(&unsafe_leaf.as_bytes())],
        })
        .await
    {
        Err(err) => anyhow::ensure!(refused_for(&err, "lets anyone spend"), "{err:?}"),
        Ok(_) => anyhow::bail!("a leaf with OP_SUCCESS126 must be refused"),
    }
    let created = create_address(&mut post_setup, &leaves).await?;
    anyhow::ensure!(created.tree_id == 0, "first tree must be id 0");
    anyhow::ensure!(created.discovered_outputs == 0);
    let address = created.address.clone();
    tracing::info!(%address, "tapscript tree created");

    // 1. CAT leaf: wrong pieces are refused by the rules, right pieces spend.
    let cat_outpoint = fund(&mut post_setup, &address).await?;
    let refused = spend(
        &mut post_setup,
        cat_outpoint,
        0,
        vec![raw(b"ax"), raw(b"cd")],
        &destination,
        pay,
    )
    .await;
    anyhow::ensure!(
        refused
            .as_ref()
            .is_err_and(|err| refused_for(err, "script evaluated to false")),
        "an unsatisfied CAT leaf must be InvalidArgument, got {refused:?}"
    );
    let cat_spend = spend(
        &mut post_setup,
        cat_outpoint,
        0,
        vec![raw(b"ab"), raw(b"cd")],
        &destination,
        pay,
    )
    .await?;
    mine_and_check_spent(&mut post_setup, cat_outpoint, cat_spend).await?;
    tracing::info!("CAT leaf spent");

    // 2. CHECKSIG leaf: the wallet fills in the signature with key 0; a key
    //    it never derived is refused.
    let sig_outpoint = fund(&mut post_setup, &address).await?;
    let unknown_key = spend(
        &mut post_setup,
        sig_outpoint,
        1,
        vec![wallet_signature(7)],
        &destination,
        pay,
    )
    .await;
    anyhow::ensure!(
        unknown_key
            .as_ref()
            .is_err_and(|err| refused_for(err, "no tapscript key at index 7")),
        "an underived key index must be InvalidArgument, got {unknown_key:?}"
    );
    let sig_spend = spend(
        &mut post_setup,
        sig_outpoint,
        1,
        vec![wallet_signature(0)],
        &destination,
        pay,
    )
    .await?;
    mine_and_check_spent(&mut post_setup, sig_outpoint, sig_spend).await?;
    tracing::info!("CHECKSIG leaf spent with the wallet's key");

    // 3. CTV leaf: only the committed spend passes.
    let ctv_outpoint = fund(&mut post_setup, &address).await?;
    let wrong = spend(
        &mut post_setup,
        ctv_outpoint,
        2,
        vec![],
        &destination,
        pay - 1,
    )
    .await;
    anyhow::ensure!(
        wrong
            .as_ref()
            .is_err_and(|err| refused_for(err, "template hash mismatch")),
        "a spend not matching the CTV template must be InvalidArgument, got {wrong:?}"
    );
    let ctv_spend = spend(&mut post_setup, ctv_outpoint, 2, vec![], &destination, pay).await?;
    mine_and_check_spent(&mut post_setup, ctv_outpoint, ctv_spend).await?;
    tracing::info!("CTV leaf spent");

    // 4. Restore: fund once more, wipe the wallet, restart from the same
    //    words. The key re-derives; the same leaves give the same address and
    //    rediscover the unspent output.
    let kept_outpoint = fund(&mut post_setup, &address).await?;
    let wallet_dir =
        crate::setup::enforcer_regtest_wallet_dir(&post_setup.directories.enforcer_dir);
    anyhow::ensure!(
        wallet_dir.join("tapscript.mdb").join("data.mdb").is_file(),
        "expected tapscript.mdb under {}",
        wallet_dir.display()
    );
    post_setup.kill_enforcer().await?;
    std::fs::remove_dir_all(&wallet_dir)?;
    post_setup
        .restart_enforcer(&bin_paths, [] as [&str; 0], res_tx.clone())
        .await?;
    wait_for_validator_synced(&post_setup.validator_service_client).await?;
    wait_for_wallet_sync(&mut post_setup).await?;

    anyhow::ensure!(
        listed_tapscript_outputs(&mut post_setup).await?.is_empty(),
        "a wiped wallet knows no tapscript outputs until told the leaves"
    );
    let (restored_index, restored_pubkey) = new_key(&mut post_setup).await?;
    anyhow::ensure!(
        restored_index == 0 && restored_pubkey == pubkey,
        "key 0 must re-derive"
    );
    let restored = create_address(&mut post_setup, &leaves).await?;
    anyhow::ensure!(
        restored.address == address,
        "same leaves must give the same address"
    );
    anyhow::ensure!(
        restored.discovered_outputs == 1,
        "the unspent output must be rediscovered, got {}",
        restored.discovered_outputs
    );
    let found = listed_tapscript_outputs(&mut post_setup).await?;
    anyhow::ensure!(
        found.iter().any(|o| {
            o.outpoint == kept_outpoint && o.spent_by.is_none() && o.value_sats == FUNDING_VALUE
        }),
        "the kept output must be tracked and unspent after the restore"
    );
    tracing::info!("tapscript wallet PASS");
    Ok(())
}
