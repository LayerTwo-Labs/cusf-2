//! `MiningService.SubmitTapscriptSpend` trial: an outside tool hands the
//! enforcer hand-built OP_CAT and OP_CHECKTEMPLATEVERIFY spends, and the
//! enforcer validates them, queues the good ones, and mines them from its own
//! block template. Validator-only, with the template server on, against stock
//! bitcoind (which would never relay these spends itself).

use bip360p_enforcer_lib::{
    proto::{
        common::ConsensusHex,
        mainchain::{
            GetCtvTemplateHashRequest, GetCtvTemplateHashResponse, SubmitTapscriptSpendRequest,
            SubmitTapscriptSpendResponse,
        },
    },
    validator::tapscript::interp::default_check_template_verify_hash,
};
use bitcoin::{
    Address, Amount, OutPoint, Transaction, TxOut, Txid, consensus::encode::serialize_hex,
};
use buffa::MessageField;
use connectrpc::ErrorCode;
use futures::channel::mpsc;

use crate::{
    bip360_enforce,
    bip360_flows::{VERDICT_TIMEOUT, block_txids, wallet_less_setup_opts},
    block_verdict::{Expect, assert_enforcer_verdict},
    mine,
    setup::{Mode, PostSetup, PreSetup},
    tapscript_build,
};

const FUNDING_VALUE: u64 = 100_000;
const SPEND_FEE: u64 = 1_000;

async fn submit(
    post_setup: &mut PostSetup,
    tx: &Transaction,
) -> Result<SubmitTapscriptSpendResponse, connectrpc::ConnectError> {
    post_setup
        .mining_service_client
        .submit_tapscript_spend(SubmitTapscriptSpendRequest {
            raw_transaction: MessageField::some(ConsensusHex::encode(tx)),
        })
        .await
        .map(|response| response.into_owned())
}

fn response_txid(response: SubmitTapscriptSpendResponse) -> anyhow::Result<Txid> {
    Ok(response
        .txid
        .into_option()
        .ok_or_else(|| anyhow::anyhow!("SubmitTapscriptSpend returned no txid"))?
        .decode::<SubmitTapscriptSpendResponse, _>("txid")?)
}

async fn expect_rejection(
    post_setup: &mut PostSetup,
    label: &str,
    tx: &Transaction,
    code: ErrorCode,
    message_contains: &str,
) -> anyhow::Result<()> {
    match submit(post_setup, tx).await {
        Ok(_) => anyhow::bail!("{label}: the enforcer accepted a spend it must refuse"),
        Err(err) => {
            anyhow::ensure!(
                err.code == code,
                "{label}: expected {code:?}, got {:?}: {err}",
                err.code
            );
            let message = err.message.as_deref().unwrap_or_default();
            anyhow::ensure!(
                message.contains(message_contains),
                "{label}: expected the message to mention `{message_contains}`, got: {err}"
            );
            tracing::info!(%label, "rejected as expected: {err}");
            Ok(())
        }
    }
}

pub async fn test_bip360_tapscript_submit(pre_setup: PreSetup) -> anyhow::Result<()> {
    let (res_tx, _res_rx) = mpsc::unbounded();
    let mut post_setup = pre_setup
        // Regtest's network parameters activate the rules from genesis. The
        // funding transaction travels through the node's mempool.
        .setup(Mode::GetBlockTemplate, wallet_less_setup_opts(), res_tx)
        .await?;

    // Mature coinbases to fund from, and a synced enforcer.
    mine::mine(&mut post_setup, 101).await?;
    bip360_enforce::wait_for_enforcer_synced(&post_setup).await?;

    // The outputs under test: a CAT leaf anyone can satisfy, and a CTV leaf
    // committing to one exact withdrawal.
    let destination: Address = post_setup.receive_address.clone();
    let (cat_spk, cat_address) = tapscript_build::leaf_output(&tapscript_build::cat_leaf());
    let ctv_target = TxOut {
        value: Amount::from_sat(FUNDING_VALUE - SPEND_FEE),
        script_pubkey: destination.script_pubkey(),
    };
    let (ctv_spk, ctv_address) = tapscript_build::leaf_output(&tapscript_build::ctv_leaf_for(
        &ctv_target,
        bitcoin::absolute::LockTime::ZERO,
    ));
    tracing::info!(%cat_address, %ctv_address, "funding the leaves");

    // The enforcer's GetCtvTemplateHash agrees with the local computation an
    // outside tool would otherwise do itself.
    let template = tapscript_build::single_input_tx(
        OutPoint::null(),
        ctv_target.clone(),
        bitcoin::absolute::LockTime::ZERO,
    );
    let response: GetCtvTemplateHashResponse = post_setup
        .validator_service_client
        .get_ctv_template_hash(GetCtvTemplateHashRequest {
            transaction: MessageField::some(ConsensusHex::encode(&template)),
            input_index: 0,
        })
        .await?
        .into_owned();
    let rpc_hash: [u8; 32] = response
        .hash
        .into_option()
        .ok_or_else(|| anyhow::anyhow!("GetCtvTemplateHash returned no hash"))?
        .decode::<GetCtvTemplateHashResponse, _>("hash")?;
    anyhow::ensure!(
        rpc_hash == default_check_template_verify_hash(&template, 0),
        "GetCtvTemplateHash disagrees with the local BIP119 hash"
    );
    let out_of_range = post_setup
        .validator_service_client
        .get_ctv_template_hash(GetCtvTemplateHashRequest {
            transaction: MessageField::some(ConsensusHex::encode(&template)),
            input_index: 1,
        })
        .await;
    anyhow::ensure!(
        out_of_range.as_ref().is_err_and(|err| {
            err.code == ErrorCode::InvalidArgument
                && err
                    .message
                    .as_deref()
                    .is_some_and(|m| m.contains("out of range"))
        }),
        "an out-of-range input_index must be InvalidArgument, got {out_of_range:?}"
    );

    // One funding transaction from the height-1 coinbase, signed by bitcoind's
    // wallet; the remainder goes back to the miner. Ordinary P2TR outputs,
    // so stock Core relays it.
    let coinbase_value = Amount::from_btc(50.0)?;
    let funding_fee = Amount::from_sat(10_000);
    let funding = bip360_enforce::coinbase_funding_tx(
        &post_setup,
        1,
        vec![
            TxOut {
                value: Amount::from_sat(FUNDING_VALUE),
                script_pubkey: cat_spk,
            },
            TxOut {
                value: Amount::from_sat(FUNDING_VALUE),
                script_pubkey: ctv_spk,
            },
            TxOut {
                value: coinbase_value - Amount::from_sat(2 * FUNDING_VALUE) - funding_fee,
                script_pubkey: post_setup.mining_address.script_pubkey(),
            },
        ],
    )
    .await?;
    let funding_txid = funding.compute_txid();
    let cat_prevout = OutPoint {
        txid: funding_txid,
        vout: 0,
    };
    let ctv_prevout = OutPoint {
        txid: funding_txid,
        vout: 1,
    };

    // 1. An ordinary transaction is not a tapscript spend: refused before any
    //    prevout lookup, and pointed at `sendrawtransaction`.
    expect_rejection(
        &mut post_setup,
        "plain-tx",
        &funding,
        ErrorCode::InvalidArgument,
        "no input reveals a BIP360+ tapscript leaf",
    )
    .await?;

    crate::util::node_rpc(
        &post_setup.bitcoind_client,
        "sendrawtransaction",
        [serialize_hex(&funding)],
    )
    .await?;
    // The enforcer learns of the mempool tx over ZMQ; mine only once its
    // template carries it, or the block would leave the funding unconfirmed.
    mine::wait_for_tx_in_block_template(&post_setup, &funding_txid).await?;
    mine::mine(&mut post_setup, 1).await?;
    bip360_enforce::wait_for_enforcer_synced(&post_setup).await?;

    let funding_value = Amount::from_sat(FUNDING_VALUE);
    let fee = Amount::from_sat(SPEND_FEE);

    // 2. A CAT spend whose pieces do not hash to the commitment: the leaf
    //    evaluates false and the rules refuse it. One the rules accept but
    //    whose lock time is far off: the node refuses a block carrying it.
    let bad_cat =
        tapscript_build::build_cat_spend(cat_prevout, funding_value, fee, &destination, false);
    expect_rejection(
        &mut post_setup,
        "invalid-cat",
        &bad_cat,
        ErrorCode::InvalidArgument,
        "script evaluated to false",
    )
    .await?;
    let mut non_final =
        tapscript_build::build_cat_spend(cat_prevout, funding_value, fee, &destination, true);
    non_final.lock_time = bitcoin::absolute::LockTime::from_height(10_000)?;
    non_final.input[0].sequence = bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME;
    expect_rejection(
        &mut post_setup,
        "non-final",
        &non_final,
        ErrorCode::InvalidArgument,
        "bad-txns-nonfinal",
    )
    .await?;

    // 3. The valid CAT spend is queued; resubmitting it is a no-op.
    let good_cat =
        tapscript_build::build_cat_spend(cat_prevout, funding_value, fee, &destination, true);
    let response = submit(&mut post_setup, &good_cat).await?;
    anyhow::ensure!(
        response.fee_sats == SPEND_FEE,
        "fee {} != {SPEND_FEE}",
        response.fee_sats
    );
    let cat_txid = response_txid(response)?;
    anyhow::ensure!(cat_txid == good_cat.compute_txid(), "txid mismatch");
    mine::wait_for_tx_in_block_template(&post_setup, &cat_txid).await?;
    let again = response_txid(submit(&mut post_setup, &good_cat).await?)?;
    anyhow::ensure!(again == cat_txid, "resubmission must return the same txid");

    // 4. A second spend of the same CAT output conflicts with the queued one.
    //    The refusal names the input, not the other submitter's txid.
    let conflicting = tapscript_build::build_cat_spend(
        cat_prevout,
        funding_value,
        Amount::from_sat(2 * SPEND_FEE),
        &destination,
        true,
    );
    expect_rejection(
        &mut post_setup,
        "conflict",
        &conflicting,
        ErrorCode::FailedPrecondition,
        &cat_prevout.to_string(),
    )
    .await?;

    // 5. A CTV spend that pays anything but the committed target is refused;
    //    the committed one is queued.
    let wrong_target = TxOut {
        value: ctv_target.value - Amount::from_sat(1),
        script_pubkey: ctv_target.script_pubkey.clone(),
    };
    let mut bad_ctv = tapscript_build::build_ctv_spend(ctv_prevout, &ctv_target);
    bad_ctv.output[0] = wrong_target;
    expect_rejection(
        &mut post_setup,
        "ctv-mismatch",
        &bad_ctv,
        ErrorCode::InvalidArgument,
        "template hash mismatch",
    )
    .await?;
    let good_ctv = tapscript_build::build_ctv_spend(ctv_prevout, &ctv_target);
    let ctv_txid = response_txid(submit(&mut post_setup, &good_ctv).await?)?;
    mine::wait_for_tx_in_block_template(&post_setup, &ctv_txid).await?;

    // 6. Both queued spends land in the next block from the enforcer's own
    //    template, which the enforcer then accepts.
    mine::mine(&mut post_setup, 1).await?;
    let best = crate::setup::best_block_hash(&post_setup.bitcoind_client).await?;
    assert_enforcer_verdict(&mut post_setup, best, Expect::Accepted, VERDICT_TIMEOUT).await?;
    let txids = block_txids(&post_setup, best).await?;
    anyhow::ensure!(
        txids.contains(&cat_txid),
        "CAT spend missing from block {best}"
    );
    anyhow::ensure!(
        txids.contains(&ctv_txid),
        "CTV spend missing from block {best}"
    );

    // 7. The CAT output is gone from the node's UTXO set, so the same spend
    //    can no longer be submitted.
    bip360_enforce::wait_for_enforcer_synced(&post_setup).await?;
    expect_rejection(
        &mut post_setup,
        "spent",
        &good_cat,
        ErrorCode::FailedPrecondition,
        "unknown to the node or already spent",
    )
    .await?;

    tracing::info!("tapscript submission PASS");
    Ok(())
}
