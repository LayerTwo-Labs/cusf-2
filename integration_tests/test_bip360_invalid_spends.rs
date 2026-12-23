//! P2QH spends that are wrong in every way but the signature itself, for
//! each of the six schemes, in blocks a non-enforcing miner hands the node.
//!
//! The node accepts every one of them: a witness-v2 output is anyone's to
//! spend as far as it knows. The enforcer must invalidate each block, and
//! keep the block holding the untouched spend.

use std::time::Duration;

use bip360p_enforcer_lib::validator::pqc::pq::PqScheme;
use bitcoin::{Transaction, Witness};
use futures::channel::mpsc;

use crate::{
    bip360_flows::{submit_and_expect, validator_only_setup},
    block_verdict::Expect,
    setup::{PostSetup, PreSetup},
    test_bip360_enforcement::{build_spend_txs, entropy_for},
};

/// One way to spoil a valid spend, whose witness is
/// `[signature, leaf script, control block]`.
#[derive(Clone, Copy, Debug)]
enum Spoil {
    /// Leave it valid: the block must stay.
    Nothing,
    /// Another merkle path: the leaf no longer hashes to the output's root.
    ControlBlockNode,
    /// Another key in the leaf: again not the committed leaf.
    LeafKey,
    /// The control byte's low bit cleared.
    ControlByteParity,
    /// A second signature the leaf has no site for.
    ExtraSignature,
    /// A signature of another scheme's length, against this scheme's key.
    OtherSchemeLength,
    /// A signature of no scheme's length.
    UnknownLength,
    /// A trailing sighash byte the signature was not made under.
    SighashByte,
}

impl Spoil {
    const ALL: [Self; 8] = [
        Self::Nothing,
        Self::ControlBlockNode,
        Self::LeafKey,
        Self::ControlByteParity,
        Self::ExtraSignature,
        Self::OtherSchemeLength,
        Self::UnknownLength,
        Self::SighashByte,
    ];

    /// What the enforcer's log says of the rejection; `None` if the block
    /// must be kept.
    fn rejection(self, scheme: PqScheme) -> Option<&'static str> {
        Some(match self {
            Self::Nothing => return None,
            Self::ControlBlockNode | Self::LeafKey => "merkle root mismatch",
            Self::ControlByteParity => "invalid P2QH control byte",
            Self::ExtraSignature => "witness signature count",
            Self::OtherSchemeLength => "incompatible with signature scheme",
            Self::UnknownLength => "unrecognized signature size",
            Self::SighashByte => match scheme {
                PqScheme::MlDsa44 => "invalid ML-DSA-44 signature",
                PqScheme::MlDsa65 => "invalid ML-DSA-65 signature",
                PqScheme::SlhDsaSha2_128s => "invalid SLH-DSA-SHA2-128s signature",
                PqScheme::SlhDsaSha2_192s => "invalid SLH-DSA-SHA2-192s signature",
                PqScheme::MlDsa87 => "invalid ML-DSA-87 signature",
                PqScheme::SlhDsaShake256s => "invalid SLH-DSA-SHAKE-256s signature",
            },
        })
    }

    fn apply(self, scheme: PqScheme, tx: &mut Transaction) {
        let [mut signature, mut leaf, mut control]: [Vec<u8>; 3] = tx.input[0]
            .witness
            .iter()
            .map(<[u8]>::to_vec)
            .collect::<Vec<_>>()
            .try_into()
            .expect("a P2QH witness of signature, leaf and control block");
        let mut extra = None;
        match self {
            Self::Nothing => (),
            Self::ControlBlockNode => *control.last_mut().expect("a merkle node") ^= 1,
            // The key is the leaf's push, ahead of its one-byte opcode.
            Self::LeafKey => {
                let index = leaf.len() - 2;
                leaf[index] ^= 1;
            }
            Self::ControlByteParity => control[0] &= 0xfe,
            Self::ExtraSignature => extra = Some(signature.clone()),
            Self::OtherSchemeLength => {
                let other = match scheme {
                    PqScheme::MlDsa44 => PqScheme::MlDsa65,
                    PqScheme::MlDsa65 => PqScheme::MlDsa44,
                    PqScheme::SlhDsaSha2_128s => PqScheme::SlhDsaSha2_192s,
                    PqScheme::SlhDsaSha2_192s => PqScheme::SlhDsaSha2_128s,
                    PqScheme::MlDsa87 => PqScheme::MlDsa65,
                    PqScheme::SlhDsaShake256s => PqScheme::SlhDsaSha2_192s,
                };
                signature.resize(other.sig_len(), 0x42);
            }
            Self::UnknownLength => {
                signature.truncate(signature.len() - 2);
            }
            Self::SighashByte => signature.push(0x01),
        }
        let mut witness = Witness::new();
        if let Some(extra) = extra {
            witness.push(extra);
        }
        witness.push(signature);
        witness.push(leaf);
        witness.push(control);
        tx.input[0].witness = witness;
    }
}

pub async fn test_bip360_invalid_spends(pre_setup: PreSetup) -> anyhow::Result<()> {
    // Each case funds from its own coinbase, which must be mature.
    let cases = PqScheme::ALL.len() * Spoil::ALL.len();
    let (res_tx, _res_rx) = mpsc::unbounded();
    let mut post_setup =
        validator_only_setup(pre_setup, vec![], 100 + cases as u32, res_tx).await?;
    let post_setup = &mut post_setup;

    let mut funding_height = 0;
    for scheme in PqScheme::ALL {
        for spoil in Spoil::ALL {
            funding_height += 1;
            run_case(post_setup, scheme, spoil, funding_height).await?;
        }
    }
    Ok(())
}

async fn run_case(
    post_setup: &mut PostSetup,
    scheme: PqScheme,
    spoil: Spoil,
    funding_height: u32,
) -> anyhow::Result<()> {
    let [funding, mut spend] =
        build_spend_txs(post_setup, scheme, entropy_for(scheme), funding_height).await?;
    spoil.apply(scheme, &mut spend);
    let expect = match spoil.rejection(scheme) {
        Some(log_contains) => Expect::Rejected { log_contains },
        None => Expect::Accepted,
    };
    submit_and_expect(
        post_setup,
        vec![funding, spend],
        expect,
        Duration::from_secs(30),
    )
    .await
    .map_err(|err| anyhow::anyhow!("{scheme} with {spoil:?}: {err:#}"))?;
    tracing::info!(%scheme, ?spoil, "verdict as expected");
    Ok(())
}
