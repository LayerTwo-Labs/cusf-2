//! Prevouts that block validation needs but cannot resolve locally.
//!
//! The validator indexes every P2QH output and sees every output a block
//! creates, so most inputs it has to inspect resolve from the P2QH UTXO set
//! or from earlier transactions in the same block. Two kinds of spend need
//! more: a multi-input P2QH spend (its `Prevouts::All` sighash commits to
//! every co-input's amount and scriptPubKey), and any spend revealing an
//! enforced Taproot-v1 leaf (only a P2TR prevout is enforced; a signature
//! opcode's BIP341 sighash and OP_VAULT's value checks cover every co-input).
//! Those prevouts are fetched from the node with
//! `getblock <hash> 3`, which returns every input's prevout without
//! requiring `txindex`.
//!
//! Both the live `connect_block` path and the batched sync path come through
//! here, so a block validates the same way however it reaches the enforcer.
//! Failing to obtain a prevout is a [`PrefetchPrevouts`] error, never a
//! verdict on the block: the node has already connected the block, so every
//! prevout exists, and an enforcer that cannot see it must stop rather than
//! `invalidateblock` a block its peers accept.

use std::collections::{HashMap, HashSet};

use bitcoin::{Amount, Block, BlockHash, OutPoint, ScriptBuf, TxOut, Txid};
use jsonrpsee::core::client::ClientT;

use super::error::PrefetchPrevouts;
use crate::validator::{pqc::p2qh_output, tapscript};

/// The outpoints `block` spends that validation must have resolved from the
/// node: every input of a prevout-dependent spend that is neither a locally
/// indexed P2QH output (`is_local_p2qh`) nor created earlier in the block.
pub(in crate::validator) fn wanted_external_prevouts(
    block: &Block,
    is_local_p2qh: impl Fn(&OutPoint) -> bool,
) -> HashSet<OutPoint> {
    // Every output the block creates, and whether it is P2QH.
    let same_block: HashMap<OutPoint, bool> = block
        .txdata
        .iter()
        .flat_map(|tx| {
            let txid = tx.compute_txid();
            tx.output.iter().enumerate().map(move |(vout, output)| {
                let outpoint = OutPoint {
                    txid,
                    vout: vout as u32,
                };
                (outpoint, p2qh_output::is_p2qh_script(&output.script_pubkey))
            })
        })
        .collect();
    let is_p2qh =
        |outpoint: &OutPoint| is_local_p2qh(outpoint) || same_block.get(outpoint) == Some(&true);

    let mut wanted = HashSet::new();
    for tx in block.txdata.iter().skip(1) {
        // An enforced leaf needs its own prevout (only P2TR spends are
        // enforced), and its sighash and vault amount checks need every
        // input's.
        let prevout_dependent_leaf = tx.input.iter().any(|input| {
            !is_p2qh(&input.previous_output)
                && tapscript::input_reveals_enforced_leaf(&input.witness)
        });
        // A multi-input P2QH spend needs its non-P2QH co-inputs for the
        // committing `Prevouts::All` sighash, whether the P2QH output it
        // spends is indexed or created earlier in this block.
        let multi_input_p2qh =
            tx.input.len() >= 2 && tx.input.iter().any(|input| is_p2qh(&input.previous_output));
        if !prevout_dependent_leaf && !multi_input_p2qh {
            continue;
        }
        for input in &tx.input {
            let outpoint = input.previous_output;
            if is_local_p2qh(&outpoint) || same_block.contains_key(&outpoint) {
                continue; // resolvable locally
            }
            wanted.insert(outpoint);
        }
    }
    wanted
}

/// For each of `blocks[fetch_from..]`, the outpoints [`wanted_external_prevouts`]
/// names. `chain_p2qh` is the indexed P2QH UTXO set as of the block before
/// `blocks[0]`; P2QH outputs created by earlier blocks of the batch count as
/// local for the later ones, since they are indexed by the time those connect.
/// Blocks before `fetch_from` (below the activation height) need nothing
/// themselves, but their P2QH outputs still count.
pub(in crate::validator) fn wanted_for_blocks(
    blocks: &[Block],
    fetch_from: usize,
    chain_p2qh: &HashSet<OutPoint>,
) -> Vec<(BlockHash, HashSet<OutPoint>)> {
    let mut batch_p2qh: HashSet<OutPoint> = HashSet::new();
    let mut wanted_per_block = Vec::new();
    for (index, block) in blocks.iter().enumerate() {
        if index >= fetch_from {
            let wanted = wanted_external_prevouts(block, |outpoint| {
                chain_p2qh.contains(outpoint) || batch_p2qh.contains(outpoint)
            });
            if !wanted.is_empty() {
                wanted_per_block.push((block.block_hash(), wanted));
            }
        }
        for tx in &block.txdata {
            let txid = tx.compute_txid();
            for (vout, output) in tx.output.iter().enumerate() {
                if p2qh_output::is_p2qh_script(output.script_pubkey.as_script()) {
                    batch_p2qh.insert(OutPoint {
                        txid,
                        vout: vout as u32,
                    });
                }
            }
        }
    }
    wanted_per_block
}

/// A prevout as `gettxout` and `getblock <hash> 3` both report it.
#[derive(serde::Deserialize)]
struct RpcPrevout {
    value: f64,
    #[serde(rename = "scriptPubKey")]
    script_pubkey: RpcScriptPubKey,
}

#[derive(serde::Deserialize)]
struct RpcScriptPubKey {
    hex: String,
}

impl RpcPrevout {
    /// Decode the prevout of `outpoint`, fetched while resolving `block_hash`.
    fn into_txout(
        self,
        block_hash: BlockHash,
        outpoint: OutPoint,
    ) -> Result<TxOut, PrefetchPrevouts> {
        let value = Amount::from_btc(self.value).map_err(|err| PrefetchPrevouts::Decode {
            block_hash,
            reason: format!("prevout `{outpoint}` value {}: {err}", self.value),
        })?;
        let script_pubkey =
            hex::decode(&self.script_pubkey.hex).map_err(|err| PrefetchPrevouts::Decode {
                block_hash,
                reason: format!("prevout `{outpoint}` scriptPubKey: {err}"),
            })?;
        Ok(TxOut {
            value,
            script_pubkey: ScriptBuf::from_bytes(script_pubkey),
        })
    }
}

/// Resolve the prevouts [`wanted_for_blocks`] names, one `getblock` per block
/// that needs any.
pub(in crate::validator) async fn prefetch_prevouts_for_blocks<C>(
    client: &C,
    blocks: &[Block],
    fetch_from: usize,
    chain_p2qh: &HashSet<OutPoint>,
) -> Result<HashMap<OutPoint, TxOut>, PrefetchPrevouts>
where
    C: ClientT + Sync,
{
    let mut resolved = HashMap::new();
    for (block_hash, wanted) in wanted_for_blocks(blocks, fetch_from, chain_p2qh) {
        resolved.extend(fetch_prevouts_getblock_v3(client, block_hash, &wanted).await?);
    }
    Ok(resolved)
}

/// Resolve `wanted` from the node's UTXO set (`gettxout`, mempool excluded),
/// for `block_hash`, a proposed block the node has not seen. An outpoint the
/// node does not have is left out: a block spending it is invalid anyway.
pub(in crate::validator) async fn fetch_unspent_prevouts<C>(
    client: &C,
    block_hash: BlockHash,
    wanted: &HashSet<OutPoint>,
) -> Result<HashMap<OutPoint, TxOut>, PrefetchPrevouts>
where
    C: ClientT + Sync,
{
    let mut resolved = HashMap::new();
    for outpoint in wanted {
        let params = jsonrpsee::rpc_params![outpoint.txid, outpoint.vout, false];
        let found: Option<RpcPrevout> = client
            .request("gettxout", params)
            .await
            .map_err(|source| PrefetchPrevouts::JsonRpc { block_hash, source })?;
        if let Some(found) = found {
            resolved.insert(*outpoint, found.into_txout(block_hash, *outpoint)?);
        }
    }
    Ok(resolved)
}

/// Resolve `wanted` via a single `getblock <hash> 3` call, which returns every
/// input's `prevout` (value + scriptPubKey). Every wanted outpoint must come
/// back: the node connected this block, so each of its inputs' prevouts
/// exists, and an absent one is an inconsistent response, not a bad block.
async fn fetch_prevouts_getblock_v3<C>(
    client: &C,
    block_hash: BlockHash,
    wanted: &HashSet<OutPoint>,
) -> Result<HashMap<OutPoint, TxOut>, PrefetchPrevouts>
where
    C: ClientT + Sync,
{
    #[derive(serde::Deserialize)]
    struct GbBlock {
        tx: Vec<GbTx>,
    }
    #[derive(serde::Deserialize)]
    struct GbTx {
        vin: Vec<GbVin>,
    }
    #[derive(serde::Deserialize)]
    struct GbVin {
        txid: Option<Txid>,
        vout: Option<u32>,
        prevout: Option<RpcPrevout>,
    }

    let params = jsonrpsee::rpc_params![block_hash, 3u8];
    let parsed: GbBlock = client
        .request("getblock", params)
        .await
        .map_err(|source| PrefetchPrevouts::JsonRpc { block_hash, source })?;

    let mut resolved = HashMap::new();
    for tx in parsed.tx {
        for vin in tx.vin {
            let (Some(txid), Some(vout), Some(prevout)) = (vin.txid, vin.vout, vin.prevout) else {
                continue; // coinbase input has no prevout
            };
            let outpoint = OutPoint { txid, vout };
            if !wanted.contains(&outpoint) {
                continue;
            }
            resolved.insert(outpoint, prevout.into_txout(block_hash, outpoint)?);
        }
    }
    if let Some(outpoint) = wanted
        .iter()
        .find(|outpoint| !resolved.contains_key(outpoint))
    {
        return Err(PrefetchPrevouts::Missing {
            block_hash,
            outpoint: *outpoint,
        });
    }
    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use bitcoin::{
        Amount, ScriptBuf, Sequence, Transaction, TxIn, Witness, hashes::Hash as _,
        locktime::absolute::LockTime, transaction::Version,
    };

    use super::*;
    use crate::validator::{pqc::signer::p2qh_script_pubkey, test_utils::test_block_header};

    fn outpoint(byte: u8, vout: u32) -> OutPoint {
        OutPoint {
            txid: Txid::from_byte_array([byte; 32]),
            vout,
        }
    }

    fn input(previous_output: OutPoint, witness_elems: usize) -> TxIn {
        let mut witness = Witness::new();
        for _ in 0..witness_elems {
            witness.push(vec![0u8; 64]);
        }
        TxIn {
            previous_output,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness,
        }
    }

    fn tx(inputs: Vec<TxIn>, outputs: usize) -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: inputs,
            output: (0..outputs)
                .map(|_| TxOut {
                    value: Amount::from_sat(1_000),
                    script_pubkey: ScriptBuf::new(),
                })
                .collect(),
        }
    }

    fn block(txdata: Vec<Transaction>) -> Block {
        Block {
            header: test_block_header(BlockHash::all_zeros()),
            txdata,
        }
    }

    fn coinbase() -> Transaction {
        tx(vec![input(OutPoint::null(), 0)], 1)
    }

    #[test]
    fn single_input_p2qh_spend_needs_nothing() {
        let p2qh = outpoint(1, 0);
        let b = block(vec![coinbase(), tx(vec![input(p2qh, 3)], 1)]);
        assert!(wanted_external_prevouts(&b, |o| *o == p2qh).is_empty());
    }

    #[test]
    fn multi_input_p2qh_spend_wants_its_external_co_inputs() {
        let p2qh = outpoint(1, 0);
        let co_input = outpoint(2, 1);
        let b = block(vec![
            coinbase(),
            tx(vec![input(p2qh, 3), input(co_input, 1)], 1),
        ]);
        let wanted = wanted_external_prevouts(&b, |o| *o == p2qh);
        assert_eq!(wanted, HashSet::from([co_input]));
    }

    #[test]
    fn same_block_co_inputs_resolve_locally() {
        let p2qh = outpoint(1, 0);
        let parent = tx(vec![input(outpoint(3, 0), 1)], 2);
        let same_block = OutPoint {
            txid: parent.compute_txid(),
            vout: 1,
        };
        let b = block(vec![
            coinbase(),
            parent,
            tx(vec![input(p2qh, 3), input(same_block, 1)], 1),
        ]);
        assert!(wanted_external_prevouts(&b, |o| *o == p2qh).is_empty());
    }

    #[test]
    fn same_block_p2qh_spend_wants_its_external_co_inputs() {
        let mut parent = tx(vec![input(outpoint(3, 0), 1)], 1);
        parent.output[0].script_pubkey = p2qh_script_pubkey([0; 32]);
        let p2qh = OutPoint {
            txid: parent.compute_txid(),
            vout: 0,
        };
        let co_input = outpoint(2, 1);
        let b = block(vec![
            coinbase(),
            parent,
            tx(vec![input(p2qh, 3), input(co_input, 1)], 1),
        ]);
        let wanted = wanted_external_prevouts(&b, |_| false);
        assert_eq!(wanted, HashSet::from([co_input]));
    }

    /// A P2QH output made below the activation height, in the same sync
    /// batch as an active block spending it beside an outside coin: that coin
    /// is still wanted.
    #[test]
    fn p2qh_outputs_of_skipped_blocks_still_count() {
        let mut funding = tx(vec![input(outpoint(6, 0), 1)], 1);
        funding.output[0].script_pubkey = p2qh_script_pubkey([0; 32]);
        let p2qh = OutPoint {
            txid: funding.compute_txid(),
            vout: 0,
        };
        let co_input = outpoint(7, 1);
        let b0 = block(vec![coinbase()]);
        let b1 = block(vec![coinbase(), funding]);
        let b2 = block(vec![
            coinbase(),
            tx(vec![input(p2qh, 3), input(co_input, 1)], 1),
        ]);
        let wanted = wanted_for_blocks(&[b0, b1, b2.clone()], 2, &HashSet::new());
        assert_eq!(wanted, vec![(b2.block_hash(), HashSet::from([co_input]))]);
    }

    #[test]
    fn plain_spends_need_nothing() {
        let b = block(vec![
            coinbase(),
            tx(vec![input(outpoint(4, 0), 1), input(outpoint(5, 0), 1)], 1),
        ]);
        assert!(wanted_external_prevouts(&b, |_| false).is_empty());
    }
}
