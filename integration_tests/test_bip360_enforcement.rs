//! BIP 360 enforcement trial: per scheme, a block containing a P2QH spend with a
//! tampered signature must be rejected by the enforcer (`invalidateblock`).
//!
//! Runs the enforcer validator-only (`enforcer_wallet: Disabled`,
//! `Mode::NoMempool`): the reject path needs nothing more, and the wallet
//! lifecycle has its own trial.
//!
//! Each leg builds a same-block funding tx (spends a mature coinbase → pays the
//! scheme's P2QH scriptPubKey) plus a valid spend of it whose signature is then
//! corrupted, assembles a block, submits it straight to bitcoind (which accepts
//! it — P2QH is anyone-can-spend to Core), and asserts the enforcer invalidates
//! it and logs the scheme's rejection reason.

use bip360p_enforcer_lib::validator::pqc::{
    pq::PqScheme,
    signer::{build_p2qh_spend_from_prevout, p2qh_output_for_scheme},
};
use bitcoin::{Amount, OutPoint, Transaction, TxOut, sighash::TapSighashType};
use futures::channel::mpsc;

use crate::{
    bip360_enforce,
    bip360_flows::{VERDICT_TIMEOUT, submit_and_expect, validator_only_setup, wallet_less_setup},
    block_verdict::Expect,
    setup::{Mode, PostSetup, PreSetup},
};

/// Sats paid into the P2QH funding output. The rest of the coinbase is fee,
/// which the hand-built block's coinbase forgoes (it claims the subsidy only).
const FUNDING_VALUE: u64 = 50_000;
/// Sats the (tampered) spend pays to the recipient.
const SPEND_OUTPUT: u64 = 40_000;

// Test-controlled entropy — the test holds these so it can build a valid spend
// and then corrupt the signature.
const MLDSA44_ENTROPY: [u8; 128] = [0x22; 128];
const MLDSA65_ENTROPY: [u8; 128] = [0x33; 128];
const SLH128S_ENTROPY: [u8; 128] = [0x88; 128];
const SLH192S_ENTROPY: [u8; 128] = [0x99; 128];
const MLDSA87_ENTROPY: [u8; 128] = [0x44; 128];
const SLH256S_ENTROPY: [u8; 128] = [0xaa; 128];

pub async fn test_bip360_enforcement(pre_setup: PreSetup) -> anyhow::Result<()> {
    // A coinbase matures after 100 blocks. Mine enough that the six low-height
    // coinbases we fund from (heights 1..=6) are all mature.
    let (res_tx, _res_rx) = mpsc::unbounded();
    let post_setup = validator_only_setup(pre_setup, vec![], 106, res_tx).await?;
    run_reject_cases(post_setup).await
}

/// [`test_bip360_enforcement`] with the enforcer in [`Mode::Mempool`]: a
/// block is judged the same whichever sync task hands it to the validator,
/// and the reject must reach the node from either.
pub async fn test_bip360_enforcement_mempool(pre_setup: PreSetup) -> anyhow::Result<()> {
    let (res_tx, _res_rx) = mpsc::unbounded();
    let post_setup = wallet_less_setup(pre_setup, Mode::Mempool, vec![], 106, res_tx).await?;
    run_reject_cases(post_setup).await
}

async fn run_reject_cases(mut post_setup: PostSetup) -> anyhow::Result<()> {
    let cases: [(u32, PqScheme, &[u8]); 6] = [
        (1, PqScheme::MlDsa44, &MLDSA44_ENTROPY),
        (2, PqScheme::MlDsa65, &MLDSA65_ENTROPY),
        (3, PqScheme::MlDsa87, &MLDSA87_ENTROPY),
        (4, PqScheme::SlhDsaSha2_128s, &SLH128S_ENTROPY),
        (5, PqScheme::SlhDsaSha2_192s, &SLH192S_ENTROPY),
        (6, PqScheme::SlhDsaShake256s, &SLH256S_ENTROPY),
    ];

    for (funding_height, scheme, entropy) in cases {
        run_reject_case(&mut post_setup, scheme, entropy, funding_height).await?;
    }

    Ok(())
}

async fn run_reject_case(
    post_setup: &mut PostSetup,
    scheme: PqScheme,
    entropy: &[u8],
    funding_height: u32,
) -> anyhow::Result<()> {
    let label = scheme.label();
    // The validator logs the rejection under the scheme's standard name.
    let reject_log = match scheme {
        PqScheme::MlDsa44 => "invalid ML-DSA-44 signature",
        PqScheme::MlDsa65 => "invalid ML-DSA-65 signature",
        PqScheme::SlhDsaSha2_128s => "invalid SLH-DSA-SHA2-128s signature",
        PqScheme::SlhDsaSha2_192s => "invalid SLH-DSA-SHA2-192s signature",
        PqScheme::MlDsa87 => "invalid ML-DSA-87 signature",
        PqScheme::SlhDsaShake256s => "invalid SLH-DSA-SHAKE-256s signature",
    };
    let txs = build_tampered_spend_txs(post_setup, scheme, entropy, funding_height).await?;

    // 4. One block: same-block funding + tampered spend, submitted straight to
    //    Core. The enforcer must invalidate it, logging the scheme's rejection
    //    reason. The reject reverts bitcoind's tip, so the helper waits for
    //    the enforcer to resettle before the next leg builds on that chain.
    submit_and_expect(
        post_setup,
        txs,
        Expect::Rejected {
            log_contains: reject_log,
        },
        VERDICT_TIMEOUT,
    )
    .await?;

    tracing::info!(%label, "enforcement PASS: tampered spend invalidated");
    Ok(())
}

/// A same-block funding tx (mature coinbase at `funding_height` → ML-DSA-44
/// P2QH output) plus a spend of it with a corrupted signature, for trials that
/// need a block the rules reject.
pub(crate) async fn tampered_mldsa44_spend_txs(
    post_setup: &mut PostSetup,
    funding_height: u32,
) -> anyhow::Result<Vec<Transaction>> {
    build_tampered_spend_txs(
        post_setup,
        PqScheme::MlDsa44,
        &MLDSA44_ENTROPY,
        funding_height,
    )
    .await
}

/// `[funding, tampered_spend]`: the funding tx pays a mature coinbase into the
/// scheme's P2QH output; the spend of it is valid except for its signature.
async fn build_tampered_spend_txs(
    post_setup: &mut PostSetup,
    scheme: PqScheme,
    entropy: &[u8],
    funding_height: u32,
) -> anyhow::Result<Vec<Transaction>> {
    let [funding, mut tampered] =
        build_spend_txs(post_setup, scheme, entropy, funding_height).await?;
    bip360_enforce::tamper_witness_signature(&mut tampered)?;
    Ok(vec![funding, tampered])
}

/// The entropy this trial derives `scheme`'s key from.
pub(crate) fn entropy_for(scheme: PqScheme) -> &'static [u8] {
    match scheme {
        PqScheme::MlDsa44 => &MLDSA44_ENTROPY,
        PqScheme::MlDsa65 => &MLDSA65_ENTROPY,
        PqScheme::SlhDsaSha2_128s => &SLH128S_ENTROPY,
        PqScheme::SlhDsaSha2_192s => &SLH192S_ENTROPY,
        PqScheme::MlDsa87 => &MLDSA87_ENTROPY,
        PqScheme::SlhDsaShake256s => &SLH256S_ENTROPY,
    }
}

/// `[funding, spend]`: the funding tx pays a mature coinbase into the scheme's
/// P2QH output, and the spend of it is valid.
pub(crate) async fn build_spend_txs(
    post_setup: &mut PostSetup,
    scheme: PqScheme,
    entropy: &[u8],
    funding_height: u32,
) -> anyhow::Result<[Transaction; 2]> {
    let label = scheme.label();
    // 1. The scheme's P2QH scriptPubKey from test-controlled entropy.
    let spk = p2qh_output_for_scheme(scheme, entropy)
        .map_err(|e| anyhow::anyhow!("{label}: build P2QH output: {e}"))?
        .0;

    // 2. Funding tx: spend a mature coinbase, pay the P2QH spk. Sign via bitcoind.
    let funding = bip360_enforce::coinbase_funding_tx(
        post_setup,
        funding_height,
        vec![TxOut {
            value: Amount::from_sat(FUNDING_VALUE),
            script_pubkey: spk.clone(),
        }],
    )
    .await?;
    let outpoint = OutPoint {
        txid: funding.compute_txid(),
        vout: 0,
    };
    let prevout = TxOut {
        value: Amount::from_sat(FUNDING_VALUE),
        script_pubkey: spk,
    };
    let spend_outputs = vec![TxOut {
        value: Amount::from_sat(SPEND_OUTPUT),
        script_pubkey: post_setup.mining_address.script_pubkey(),
    }];

    // 3. Build a valid spend from that prevout.
    let spend = build_p2qh_spend_from_prevout(
        scheme,
        entropy,
        TapSighashType::Default,
        outpoint,
        prevout,
        spend_outputs,
        bitcoin::absolute::LockTime::ZERO,
    )
    .map_err(|e| anyhow::anyhow!("{label}: build spend: {e}"))?;

    Ok([funding, spend])
}
