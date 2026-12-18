//! P2QH spends of every shape the rules admit beyond the wallet's own (one
//! input, one `OP_CHECKSIG` site, SIGHASH_DEFAULT, a two-leaf tree), each in
//! a block a non-enforcing miner hands the node: once valid, once with one
//! thing wrong. The enforcer must keep the former and invalidate the latter,
//! which shows the shape was checked rather than waved through.
//!
//! The shapes: a single-leaf tree; an unknown leaf version, spent with no
//! signature; every hash type the signature can carry, ANYONECANPAY ones
//! with a co-input added after signing; an annex; multi-site leaves
//! (`OP_CHECKMULTISIG`, `OP_CHECKSIGVERIFY` then `OP_CHECKSIG`) of mixed
//! schemes; and multi-input spends, with a second P2QH input and with a
//! node-wallet input whose prevout the enforcer has to fetch.

use std::time::Duration;

use bip360p_enforcer_lib::validator::pqc::pq::PqScheme;
use bitcoin::{
    Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
    absolute::LockTime,
    script::Builder,
    sighash::{Prevouts, TapSighashType},
    transaction::Version,
};
use futures::channel::mpsc;

use crate::{
    bip360_enforce::{coinbase_funding_tx, coinbase_output_at_height, wallet_sign_inputs},
    bip360_flows::{submit_and_expect, validator_only_setup},
    block_verdict::Expect,
    p2qh_build::{
        Key, Leaf, Tree, UNKNOWN_LEAF_VERSION, checksig_leaf, checksigverify_pair_leaf,
        multisig_leaf, sign, witness,
    },
    setup::{PostSetup, PreSetup},
};

/// Sats each P2QH output is funded with.
const FUNDING_VALUE: u64 = 50_000;
/// Sats a spend of one such output pays out.
const SPEND_OUTPUT: u64 = 40_000;
/// Mature coinbases the trial can fund from: one per block it builds, and
/// one more for the node-wallet co-input, with room to spare.
const COINBASES: u32 = 32;

#[derive(Clone, Copy, Debug)]
enum Shape {
    /// A single-leaf tree: the control block is one byte.
    DepthZero,
    /// A leaf under version 0xfa, spent with no signature at all.
    UnknownLeafVersion,
    /// SIGHASH_ALL, with its explicit hash-type byte.
    SighashAll,
    /// SIGHASH_SINGLE: the other output changes after signing.
    Single,
    /// SIGHASH_ALL|ANYONECANPAY: a second input joins after signing.
    AllAnyoneCanPay,
    /// SIGHASH_NONE|ANYONECANPAY: the outputs change after signing.
    NoneAnyoneCanPay,
    /// An annex in the witness, covered by the signature.
    Annex,
    /// `OP_0 <pk> <pk> OP_2 OP_CHECKMULTISIG` with keys of two schemes.
    Multisig,
    /// `<pk> OP_CHECKSIGVERIFY <pk> OP_CHECKSIG` with keys of two schemes.
    CheckSigVerifyPair,
    /// A 2-of-2 of the two category-5 schemes, one of each family: the
    /// largest signatures the rules admit in one input.
    Category5Pair,
    /// Two P2QH inputs, each signature committing to both prevouts.
    TwoP2qhInputs,
    /// A P2QH input beside one the node's wallet signs.
    NodeCoInput,
}

impl Shape {
    const ALL: [Self; 12] = [
        Self::DepthZero,
        Self::UnknownLeafVersion,
        Self::SighashAll,
        Self::Single,
        Self::AllAnyoneCanPay,
        Self::NoneAnyoneCanPay,
        Self::Annex,
        Self::Multisig,
        Self::CheckSigVerifyPair,
        Self::Category5Pair,
        Self::TwoP2qhInputs,
        Self::NodeCoInput,
    ];

    /// What the enforcer's log says of the spoiled spend's rejection.
    fn rejection(self) -> &'static str {
        match self {
            Self::DepthZero => "P2QH witness stack is empty",
            Self::UnknownLeafVersion => "merkle root mismatch",
            Self::SighashAll
            | Self::Single
            | Self::AllAnyoneCanPay
            | Self::NoneAnyoneCanPay
            | Self::Annex
            | Self::NodeCoInput => "invalid ML-DSA-44 signature",
            Self::Multisig => "incompatible with signature scheme",
            Self::CheckSigVerifyPair => "witness signature count",
            Self::Category5Pair => "invalid SLH-DSA-SHAKE-256s signature",
            Self::TwoP2qhInputs => "invalid ML-DSA-65 signature",
        }
    }
}

/// The keys the shapes sign with.
struct Keys {
    mldsa44: Key,
    mldsa65: Key,
    mldsa87: Key,
    slh128s: Key,
    slh256s: Key,
}

/// The next mature coinbase to fund from.
#[derive(Default)]
struct Heights(u32);

impl Heights {
    fn next(&mut self) -> u32 {
        self.0 += 1;
        self.0
    }
}

pub async fn test_bip360_spend_shapes(pre_setup: PreSetup) -> anyhow::Result<()> {
    let (res_tx, _res_rx) = mpsc::unbounded();
    let mut post_setup = validator_only_setup(pre_setup, vec![], 100 + COINBASES, res_tx).await?;
    let keys = Keys {
        mldsa44: Key::from_seed(PqScheme::MlDsa44, 0x41)?,
        mldsa65: Key::from_seed(PqScheme::MlDsa65, 0x42)?,
        mldsa87: Key::from_seed(PqScheme::MlDsa87, 0x44)?,
        slh128s: Key::from_seed(PqScheme::SlhDsaSha2_128s, 0x43)?,
        slh256s: Key::from_seed(PqScheme::SlhDsaShake256s, 0x45)?,
    };
    let mut heights = Heights::default();
    for shape in Shape::ALL {
        for spoil in [false, true] {
            let txs = build(&mut post_setup, &keys, shape, spoil, &mut heights).await?;
            let expect = if spoil {
                Expect::Rejected {
                    log_contains: shape.rejection(),
                }
            } else {
                Expect::Accepted
            };
            submit_and_expect(&mut post_setup, txs, expect, Duration::from_secs(30))
                .await
                .map_err(|err| anyhow::anyhow!("{shape:?} (spoiled: {spoil}): {err:#}"))?;
            tracing::info!(?shape, spoil, "verdict as expected");
        }
    }
    Ok(())
}

/// A funding transaction and the P2QH outputs it pays.
struct Funded {
    tx: Transaction,
    coins: Vec<(OutPoint, TxOut)>,
}

/// A transaction paying `FUNDING_VALUE` into each of `script_pubkeys`, from
/// the next mature coinbase.
async fn fund(
    post_setup: &PostSetup,
    heights: &mut Heights,
    script_pubkeys: Vec<ScriptBuf>,
) -> anyhow::Result<Funded> {
    let outputs: Vec<TxOut> = script_pubkeys
        .into_iter()
        .map(|script_pubkey| TxOut {
            value: Amount::from_sat(FUNDING_VALUE),
            script_pubkey,
        })
        .collect();
    let tx = coinbase_funding_tx(post_setup, heights.next(), outputs).await?;
    let txid = tx.compute_txid();
    let coins = tx
        .output
        .iter()
        .enumerate()
        .map(|(vout, txout)| {
            (
                OutPoint {
                    txid,
                    vout: vout as u32,
                },
                txout.clone(),
            )
        })
        .collect();
    Ok(Funded { tx, coins })
}

fn unsigned(inputs: &[OutPoint], outputs: Vec<TxOut>) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: inputs
            .iter()
            .map(|outpoint| TxIn {
                previous_output: *outpoint,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            })
            .collect(),
        output: outputs,
    }
}

fn pay(post_setup: &PostSetup, sats: u64) -> TxOut {
    TxOut {
        value: Amount::from_sat(sats),
        script_pubkey: post_setup.mining_address.script_pubkey(),
    }
}

/// `txout` with one more sat: a prevout the signer gets wrong.
fn one_sat_more(txout: &TxOut) -> TxOut {
    TxOut {
        value: txout.value + Amount::ONE_SAT,
        script_pubkey: txout.script_pubkey.clone(),
    }
}

/// A `0x50`-prefixed annex.
fn annex_bytes() -> Vec<u8> {
    let mut annex = vec![0x50];
    annex.extend_from_slice(b"p2qh annex");
    annex
}

/// The block's transactions for `shape`: the funding transaction(s) and the
/// spend, spoiled in the one way [`Shape::rejection`] names if `spoil`.
async fn build(
    post_setup: &mut PostSetup,
    keys: &Keys,
    shape: Shape,
    spoil: bool,
    heights: &mut Heights,
) -> anyhow::Result<Vec<Transaction>> {
    let a = &keys.mldsa44;
    let b = &keys.mldsa65;
    let leaf_a = checksig_leaf(a)?;
    let one_output = vec![pay(post_setup, SPEND_OUTPUT)];
    match shape {
        Shape::DepthZero => {
            let tree = Tree::Leaf(leaf_a.clone());
            let funded = fund(post_setup, heights, vec![tree.script_pubkey()]).await?;
            let (outpoint, prevout) = funded.coins[0].clone();
            let mut tx = unsigned(&[outpoint], one_output);
            let prevouts = Prevouts::All(std::slice::from_ref(&prevout));
            let sig = sign(a, &tx, 0, &prevouts, &leaf_a, None, TapSighashType::Default)?;
            let control = tree.control_block(0);
            anyhow::ensure!(control == [0xc1], "a one-byte control block");
            let sigs = if spoil { vec![] } else { vec![sig] };
            tx.input[0].witness = witness(sigs, &leaf_a, control, None);
            Ok(vec![funded.tx, tx])
        }
        Shape::UnknownLeafVersion => {
            let unknown = Leaf {
                script: Builder::new().push_slice(b"BIP360").into_script(),
                version: UNKNOWN_LEAF_VERSION,
            };
            let tree = Tree::branch(Tree::Leaf(leaf_a.clone()), Tree::Leaf(unknown.clone()));
            let funded = fund(post_setup, heights, vec![tree.script_pubkey()]).await?;
            let (outpoint, _) = funded.coins[0].clone();
            let mut tx = unsigned(&[outpoint], one_output);
            let mut control = tree.control_block(1);
            anyhow::ensure!(control[0] == UNKNOWN_LEAF_VERSION | 1);
            if spoil {
                *control.last_mut().expect("a merkle node") ^= 1;
            }
            tx.input[0].witness = witness(vec![], &unknown, control, None);
            Ok(vec![funded.tx, tx])
        }
        Shape::SighashAll => {
            let tree = Tree::with_filler(leaf_a.clone());
            let funded = fund(post_setup, heights, vec![tree.script_pubkey()]).await?;
            let (outpoint, prevout) = funded.coins[0].clone();
            let mut tx = unsigned(&[outpoint], one_output);
            let prevouts = Prevouts::All(std::slice::from_ref(&prevout));
            let mut sig = sign(a, &tx, 0, &prevouts, &leaf_a, None, TapSighashType::All)?;
            anyhow::ensure!(sig.len() == PqScheme::MlDsa44.sig_len() + 1);
            if spoil {
                // Presented as SIGHASH_DEFAULT, which hashes differently.
                sig.pop();
            }
            tx.input[0].witness = witness(vec![sig], &leaf_a, tree.control_block(0), None);
            Ok(vec![funded.tx, tx])
        }
        Shape::Single => {
            let tree = Tree::with_filler(leaf_a.clone());
            let funded = fund(post_setup, heights, vec![tree.script_pubkey()]).await?;
            let (outpoint, prevout) = funded.coins[0].clone();
            let mut tx = unsigned(
                &[outpoint],
                vec![pay(post_setup, 20_000), pay(post_setup, 15_000)],
            );
            let prevouts = Prevouts::All(std::slice::from_ref(&prevout));
            let sig = sign(a, &tx, 0, &prevouts, &leaf_a, None, TapSighashType::Single)?;
            // Input 0's signature commits to output 0 alone.
            tx.output[1].value = Amount::from_sat(10_000);
            if spoil {
                tx.output[0].value = Amount::from_sat(19_000);
            }
            tx.input[0].witness = witness(vec![sig], &leaf_a, tree.control_block(0), None);
            Ok(vec![funded.tx, tx])
        }
        Shape::AllAnyoneCanPay => {
            let tree_a = Tree::with_filler(leaf_a.clone());
            let leaf_b = checksig_leaf(b)?;
            let tree_b = Tree::with_filler(leaf_b.clone());
            let funded = fund(
                post_setup,
                heights,
                vec![tree_a.script_pubkey(), tree_b.script_pubkey()],
            )
            .await?;
            let [(outpoint_a, prevout_a), (outpoint_b, prevout_b)] =
                <[_; 2]>::try_from(funded.coins.clone()).expect("two coins");
            // Signed alone: the signature commits to its own prevout and the
            // outputs, not to the input that joins afterwards.
            let alone = unsigned(&[outpoint_a], vec![pay(post_setup, 2 * SPEND_OUTPUT)]);
            let mut sig_a = sign(
                a,
                &alone,
                0,
                &Prevouts::One(0, prevout_a.clone()),
                &leaf_a,
                None,
                TapSighashType::AllPlusAnyoneCanPay,
            )?;
            if spoil {
                // Claims plain SIGHASH_ALL, which commits to every input.
                *sig_a.last_mut().expect("a hash-type byte") = TapSighashType::All as u8;
            }
            let mut tx = alone;
            tx.input
                .push(unsigned(&[outpoint_b], vec![]).input.remove(0));
            let both = [prevout_a, prevout_b];
            let sig_b = sign(
                b,
                &tx,
                1,
                &Prevouts::All(&both),
                &leaf_b,
                None,
                TapSighashType::Default,
            )?;
            tx.input[0].witness = witness(vec![sig_a], &leaf_a, tree_a.control_block(0), None);
            tx.input[1].witness = witness(vec![sig_b], &leaf_b, tree_b.control_block(0), None);
            Ok(vec![funded.tx, tx])
        }
        Shape::NoneAnyoneCanPay => {
            let tree = Tree::with_filler(leaf_a.clone());
            let funded = fund(post_setup, heights, vec![tree.script_pubkey()]).await?;
            let (outpoint, prevout) = funded.coins[0].clone();
            let mut tx = unsigned(&[outpoint], one_output);
            let mut sig = sign(
                a,
                &tx,
                0,
                &Prevouts::One(0, prevout),
                &leaf_a,
                None,
                TapSighashType::NonePlusAnyoneCanPay,
            )?;
            // The signature commits to no output: replace them all.
            tx.output = vec![pay(post_setup, 30_000), pay(post_setup, 9_000)];
            if spoil {
                // Claims plain SIGHASH_NONE, which commits to every input.
                *sig.last_mut().expect("a hash-type byte") = TapSighashType::None as u8;
            }
            tx.input[0].witness = witness(vec![sig], &leaf_a, tree.control_block(0), None);
            Ok(vec![funded.tx, tx])
        }
        Shape::Annex => {
            let tree = Tree::with_filler(leaf_a.clone());
            let funded = fund(post_setup, heights, vec![tree.script_pubkey()]).await?;
            let (outpoint, prevout) = funded.coins[0].clone();
            let mut tx = unsigned(&[outpoint], one_output);
            let prevouts = Prevouts::All(std::slice::from_ref(&prevout));
            let signed_annex = annex_bytes();
            let sig = sign(
                a,
                &tx,
                0,
                &prevouts,
                &leaf_a,
                Some(&signed_annex),
                TapSighashType::Default,
            )?;
            let mut annex = signed_annex;
            if spoil {
                // The annex is covered by the signature.
                *annex.last_mut().expect("annex bytes") ^= 1;
            }
            tx.input[0].witness = witness(vec![sig], &leaf_a, tree.control_block(0), Some(&annex));
            Ok(vec![funded.tx, tx])
        }
        Shape::Multisig => {
            let leaf = multisig_leaf(&[a, b]);
            let tree = Tree::with_filler(leaf.clone());
            let funded = fund(post_setup, heights, vec![tree.script_pubkey()]).await?;
            let (outpoint, prevout) = funded.coins[0].clone();
            let mut tx = unsigned(&[outpoint], one_output);
            let prevouts = Prevouts::All(std::slice::from_ref(&prevout));
            let sig_a = sign(a, &tx, 0, &prevouts, &leaf, None, TapSighashType::Default)?;
            let sig_b = sign(b, &tx, 0, &prevouts, &leaf, None, TapSighashType::Default)?;
            // One signature per site, in script order: swapped, each
            // signature's length names a scheme its site's key is not of.
            let sigs = if spoil {
                vec![sig_b, sig_a]
            } else {
                vec![sig_a, sig_b]
            };
            tx.input[0].witness = witness(sigs, &leaf, tree.control_block(0), None);
            Ok(vec![funded.tx, tx])
        }
        Shape::CheckSigVerifyPair => {
            let c = &keys.slh128s;
            let leaf = checksigverify_pair_leaf(c, a);
            let tree = Tree::with_filler(leaf.clone());
            let funded = fund(post_setup, heights, vec![tree.script_pubkey()]).await?;
            let (outpoint, prevout) = funded.coins[0].clone();
            let mut tx = unsigned(&[outpoint], one_output);
            let prevouts = Prevouts::All(std::slice::from_ref(&prevout));
            let sig_c = sign(c, &tx, 0, &prevouts, &leaf, None, TapSighashType::Default)?;
            let sig_a = sign(a, &tx, 0, &prevouts, &leaf, None, TapSighashType::Default)?;
            // Two sites want two signatures.
            let sigs = if spoil {
                vec![sig_c]
            } else {
                vec![sig_c, sig_a]
            };
            tx.input[0].witness = witness(sigs, &leaf, tree.control_block(0), None);
            Ok(vec![funded.tx, tx])
        }
        Shape::Category5Pair => {
            let (lattice, hash) = (&keys.mldsa87, &keys.slh256s);
            let leaf = multisig_leaf(&[lattice, hash]);
            let tree = Tree::with_filler(leaf.clone());
            let funded = fund(post_setup, heights, vec![tree.script_pubkey()]).await?;
            let (outpoint, prevout) = funded.coins[0].clone();
            let mut tx = unsigned(&[outpoint], one_output);
            let prevouts = Prevouts::All(std::slice::from_ref(&prevout));
            let sig_lattice = sign(
                lattice,
                &tx,
                0,
                &prevouts,
                &leaf,
                None,
                TapSighashType::Default,
            )?;
            let mut sig_hash = sign(
                hash,
                &tx,
                0,
                &prevouts,
                &leaf,
                None,
                TapSighashType::Default,
            )?;
            anyhow::ensure!(
                sig_lattice.len() + sig_hash.len()
                    > bip360p_enforcer_lib::validator::pqc::limits::MAX_PQC_SIG_WU_PER_INPUT / 2,
                "the pair is the cap's reason"
            );
            if spoil {
                sig_hash[0] ^= 1;
            }
            tx.input[0].witness = witness(
                vec![sig_lattice, sig_hash],
                &leaf,
                tree.control_block(0),
                None,
            );
            Ok(vec![funded.tx, tx])
        }
        Shape::TwoP2qhInputs => {
            let tree_a = Tree::with_filler(leaf_a.clone());
            let leaf_b = checksig_leaf(b)?;
            let tree_b = Tree::with_filler(leaf_b.clone());
            let funded = fund(
                post_setup,
                heights,
                vec![tree_a.script_pubkey(), tree_b.script_pubkey()],
            )
            .await?;
            let [(outpoint_a, prevout_a), (outpoint_b, prevout_b)] =
                <[_; 2]>::try_from(funded.coins.clone()).expect("two coins");
            let mut tx = unsigned(
                &[outpoint_a, outpoint_b],
                vec![pay(post_setup, 2 * SPEND_OUTPUT)],
            );
            let both = [prevout_a.clone(), prevout_b.clone()];
            let sig_a = sign(
                a,
                &tx,
                0,
                &Prevouts::All(&both),
                &leaf_a,
                None,
                TapSighashType::Default,
            )?;
            // Input 1's signature commits to input 0's prevout too: made
            // over the wrong amount of it, it does not verify.
            let seen_by_b = if spoil {
                [one_sat_more(&prevout_a), prevout_b]
            } else {
                both
            };
            let sig_b = sign(
                b,
                &tx,
                1,
                &Prevouts::All(&seen_by_b),
                &leaf_b,
                None,
                TapSighashType::Default,
            )?;
            tx.input[0].witness = witness(vec![sig_a], &leaf_a, tree_a.control_block(0), None);
            tx.input[1].witness = witness(vec![sig_b], &leaf_b, tree_b.control_block(0), None);
            Ok(vec![funded.tx, tx])
        }
        Shape::NodeCoInput => {
            let tree = Tree::with_filler(leaf_a.clone());
            let funded = fund(post_setup, heights, vec![tree.script_pubkey()]).await?;
            let (outpoint, prevout) = funded.coins[0].clone();
            // A mature coinbase of the node's wallet, spent directly.
            let (co_outpoint, co_prevout) =
                coinbase_output_at_height(post_setup, heights.next()).await?;
            let tx = unsigned(
                &[outpoint, co_outpoint],
                vec![pay(post_setup, co_prevout.value.to_sat() + SPEND_OUTPUT)],
            );
            // The node signs its input first: it would drop a P2QH witness.
            let mut tx =
                wallet_sign_inputs(post_setup, tx, &[(outpoint, prevout.clone())], &[1]).await?;
            // The P2QH signature commits to the co-input's prevout, which
            // the enforcer has to fetch from the node to check it.
            let seen = if spoil {
                [prevout, one_sat_more(&co_prevout)]
            } else {
                [prevout, co_prevout]
            };
            let sig = sign(
                a,
                &tx,
                0,
                &Prevouts::All(&seen),
                &leaf_a,
                None,
                TapSighashType::Default,
            )?;
            tx.input[0].witness = witness(vec![sig], &leaf_a, tree.control_block(0), None);
            Ok(vec![funded.tx, tx])
        }
    }
}
