//! Generic Taproot trees the wallet builds from caller-supplied leaf scripts —
//! the construction side of OP_CAT and OP_CHECKTEMPLATEVERIFY — and the outputs
//! paying them, in the `tapscript_*` tables of `tapscript.mdb`.
//!
//! A tree is a list of raw tapscript leaves under the NUMS internal key. The
//! wallet remembers the leaves so it can reveal one later; it does not
//! interpret them. Keys a leaf may require are derived from the seed root
//! (`p2qh_derive::derive_tapscript_secret`) at an index this store hands out,
//! and never persisted. Leaf scripts, unlike keys, are not derivable from the
//! seed: a wallet restored from its words alone must be given the same leaves
//! again to find these coins.

use bitcoin::{OutPoint, ScriptBuf, Txid};
use serde::{Deserialize, Serialize};
use sneed::RwTxn;

use crate::wallet::{
    error::{self, Lmdb},
    taproot,
    tapscript_dbs::{self, TapscriptDbs, TapscriptMeta, Tracked},
};

/// A Taproot tree the wallet can reveal leaves of.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Tree {
    pub id: u32,
    /// Raw tapscript leaves (leaf version 0xc0), in the order supplied.
    pub leaves: Vec<Vec<u8>>,
    pub script_pubkey: Vec<u8>,
}

impl Tree {
    pub fn leaf_scripts(&self) -> Vec<ScriptBuf> {
        self.leaves
            .iter()
            .map(|leaf| ScriptBuf::from_bytes(leaf.clone()))
            .collect()
    }

    pub fn script_pubkey(&self) -> ScriptBuf {
        ScriptBuf::from_bytes(self.script_pubkey.clone())
    }
}

/// An output paying one of the wallet's trees.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TrackedOutput {
    pub txid: Txid,
    pub vout: u32,
    pub value_sats: u64,
    pub tree_id: u32,
    pub confirmed_height: Option<u32>,
    pub spent_by: Option<Txid>,
    /// Height of the block that confirmed `spent_by`. Both are set only from
    /// a connected block: a queued spend may never be mined.
    pub spent_height: Option<u32>,
}

impl TrackedOutput {
    pub fn outpoint(&self) -> OutPoint {
        OutPoint {
            txid: self.txid,
            vout: self.vout,
        }
    }

    pub fn is_unspent(&self) -> bool {
        self.spent_by.is_none()
    }
}

impl Tracked for TrackedOutput {
    fn outpoint(&self) -> OutPoint {
        self.outpoint()
    }

    fn chain_state(&mut self) -> (&mut Option<u32>, &mut Option<Txid>, &mut Option<u32>) {
        (
            &mut self.confirmed_height,
            &mut self.spent_by,
            &mut self.spent_height,
        )
    }
}

#[derive(Clone)]
pub(crate) struct TapscriptStore {
    dbs: TapscriptDbs,
}

impl TapscriptStore {
    pub(crate) fn new(dbs: TapscriptDbs) -> Self {
        Self { dbs }
    }

    fn meta_in(
        &self,
        rotxn: &sneed::RoTxn<'_, heed::AnyTls>,
    ) -> Result<TapscriptMeta, error::Tapscript> {
        Ok(self
            .dbs
            .tapscript
            .meta
            .try_get(rotxn, &())
            .map_err(Lmdb::db)?
            .unwrap_or_default())
    }

    /// Hand out the next key index. The key itself is derived from the seed
    /// root by the caller.
    pub(crate) fn allocate_key_index(&self) -> Result<u32, error::Tapscript> {
        let mut rwtxn = self.dbs.write_txn().map_err(Lmdb::from)?;
        let mut meta = self.meta_in(&rwtxn)?;
        let index = meta.next_key_index;
        meta.next_key_index = index
            .checked_add(1)
            .ok_or(error::Tapscript::KeyIndexExhausted)?;
        self.dbs
            .tapscript
            .meta
            .put(&mut rwtxn, &(), &meta)
            .map_err(Lmdb::db)?;
        rwtxn.commit().map_err(Lmdb::from)?;
        Ok(index)
    }

    /// How many keys have been handed out; valid indices are below this.
    pub(crate) fn key_count(&self) -> Result<u32, error::Tapscript> {
        let rotxn = self.dbs.read_txn().map_err(Lmdb::from)?;
        Ok(self.meta_in(&rotxn)?.next_key_index)
    }

    /// Commit `leaves` to a new tree and persist it. The same leaves again
    /// return the existing tree.
    pub(crate) fn add_tree(&self, leaves: Vec<ScriptBuf>) -> Result<Tree, error::Tapscript> {
        let info = taproot::leaf_tree(&leaves).map_err(error::Tapscript::BuildScript)?;
        let script_pubkey = taproot::script_pubkey(&info);
        let mut rwtxn = self.dbs.write_txn().map_err(Lmdb::from)?;
        if let Some(id) = self
            .dbs
            .tapscript
            .by_spk
            .try_get(&rwtxn, script_pubkey.as_bytes())
            .map_err(Lmdb::db)?
        {
            let tree = self
                .dbs
                .tapscript
                .trees
                .get(&rwtxn, &id)
                .map_err(Lmdb::db)?;
            return Ok(tree);
        }
        let mut meta = self.meta_in(&rwtxn)?;
        let id = meta.next_tree_id;
        meta.next_tree_id = id
            .checked_add(1)
            .ok_or(error::Tapscript::KeyIndexExhausted)?;
        let tree = Tree {
            id,
            leaves: leaves.into_iter().map(ScriptBuf::into_bytes).collect(),
            script_pubkey: script_pubkey.into_bytes(),
        };
        self.dbs
            .tapscript
            .meta
            .put(&mut rwtxn, &(), &meta)
            .map_err(Lmdb::db)?;
        self.dbs
            .tapscript
            .trees
            .put(&mut rwtxn, &id, &tree)
            .map_err(Lmdb::db)?;
        self.dbs
            .tapscript
            .by_spk
            .put(&mut rwtxn, &tree.script_pubkey, &id)
            .map_err(Lmdb::db)?;
        rwtxn.commit().map_err(Lmdb::from)?;
        Ok(tree)
    }

    pub(crate) fn tree(&self, id: u32) -> Result<Option<Tree>, error::Tapscript> {
        let rotxn = self.dbs.read_txn().map_err(Lmdb::from)?;
        Ok(self
            .dbs
            .tapscript
            .trees
            .try_get(&rotxn, &id)
            .map_err(Lmdb::db)?)
    }

    pub(crate) fn outputs(&self) -> Result<Vec<TrackedOutput>, error::Tapscript> {
        let rotxn = self.dbs.read_txn().map_err(Lmdb::from)?;
        Ok(tapscript_dbs::outputs_in(
            &self.dbs.tapscript.outputs,
            &rotxn,
        )?)
    }

    pub(crate) fn get(
        &self,
        outpoint: OutPoint,
    ) -> Result<Option<TrackedOutput>, error::Tapscript> {
        let rotxn = self.dbs.read_txn().map_err(Lmdb::from)?;
        Ok(self
            .dbs
            .tapscript
            .outputs
            .try_get(&rotxn, &outpoint)
            .map_err(Lmdb::db)?)
    }

    /// Whether any tree exists, i.e. whether a block can change anything here.
    pub(crate) fn has_state(&self) -> Result<bool, error::Tapscript> {
        let rotxn = self.dbs.read_txn().map_err(Lmdb::from)?;
        Ok(self.dbs.tapscript.trees.len(&rotxn).map_err(Lmdb::db)? > 0)
    }

    /// Start watching `output`; a no-op if it is already tracked.
    pub(crate) fn track(&self, output: TrackedOutput) -> Result<(), error::Tapscript> {
        Ok(self.dbs.track(&self.dbs.tapscript.outputs, &output)?)
    }

    /// Learn from a connected block: confirm tracked outputs, mark spends, and
    /// pick up payments to any tree. Runs inside the caller's per-block
    /// transaction.
    pub(crate) fn apply_block(
        &self,
        rwtxn: &mut RwTxn<'_>,
        block: &bitcoin::Block,
        height: u32,
    ) -> Result<(), error::Tapscript> {
        let mut outputs = tapscript_dbs::outputs_in(&self.dbs.tapscript.outputs, rwtxn)?;
        let mut changed: Vec<TrackedOutput> = Vec::new();
        for tx in &block.txdata {
            let txid = tx.compute_txid();
            for input in &tx.input {
                if let Some(o) = outputs
                    .iter_mut()
                    .find(|o| o.outpoint() == input.previous_output)
                    && (o.spent_by != Some(txid) || o.spent_height != Some(height))
                {
                    o.spent_by = Some(txid);
                    o.spent_height = Some(height);
                    changed.push(o.clone());
                }
            }
            for (vout, txout) in tx.output.iter().enumerate() {
                let outpoint = OutPoint {
                    txid,
                    vout: vout as u32,
                };
                if let Some(o) = outputs.iter_mut().find(|o| o.outpoint() == outpoint) {
                    if o.confirmed_height != Some(height) {
                        o.confirmed_height = Some(height);
                        changed.push(o.clone());
                    }
                    continue;
                }
                let tree_id = self
                    .dbs
                    .tapscript
                    .by_spk
                    .try_get(rwtxn, txout.script_pubkey.as_bytes())
                    .map_err(Lmdb::db)?;
                if let Some(tree_id) = tree_id {
                    let output = TrackedOutput {
                        txid,
                        vout: vout as u32,
                        value_sats: txout.value.to_sat(),
                        tree_id,
                        confirmed_height: Some(height),
                        spent_by: None,
                        spent_height: None,
                    };
                    outputs.push(output.clone());
                    changed.push(output);
                }
            }
        }
        for output in &changed {
            tapscript_dbs::put_output(&self.dbs.tapscript.outputs, rwtxn, output)?;
        }
        Ok(())
    }

    /// Undo block `height` and everything above it after a reorg (see
    /// [`tapscript_dbs::disconnect_block`]).
    pub(crate) fn disconnect_block(
        &self,
        rwtxn: &mut RwTxn<'_>,
        height: u32,
    ) -> Result<(), error::Tapscript> {
        Ok(tapscript_dbs::disconnect_block(
            &self.dbs.tapscript.outputs,
            rwtxn,
            height,
        )?)
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::{Amount, Sequence, TxOut, script::Builder};

    use super::*;

    fn leaf(byte: u8) -> ScriptBuf {
        Builder::new().push_slice([byte]).into_script()
    }

    #[test]
    fn trees_keys_and_outputs_round_trip() {
        let dir = temp_dir::TempDir::new().unwrap();
        let dbs = TapscriptDbs::new(dir.path()).unwrap();
        let store = TapscriptStore::new(dbs.clone());
        assert!(!store.has_state().unwrap());
        assert_eq!(store.allocate_key_index().unwrap(), 0);
        assert_eq!(store.allocate_key_index().unwrap(), 1);

        let tree = store.add_tree(vec![leaf(1), leaf(2)]).unwrap();
        assert_eq!(tree.id, 0);
        assert_eq!(
            store.add_tree(vec![leaf(1), leaf(2)]).unwrap(),
            tree,
            "same leaves, same tree"
        );
        assert_eq!(store.add_tree(vec![leaf(3)]).unwrap().id, 1);
        assert!(store.has_state().unwrap());
        assert_eq!(store.tree(0).unwrap().as_ref(), Some(&tree));
        assert!(store.tree(7).unwrap().is_none());

        // A payment to the tree is picked up on connect, spent on a later
        // connect, and both undone on disconnect.
        let deposit = taproot::single_input_tx(
            OutPoint::null(),
            vec![TxOut {
                value: Amount::from_sat(7_000),
                script_pubkey: tree.script_pubkey(),
            }],
            bitcoin::absolute::LockTime::ZERO,
            Sequence::MAX,
        );
        let apply = |b: &bitcoin::Block, height: u32| {
            let mut rwtxn = dbs.write_txn().unwrap();
            store.apply_block(&mut rwtxn, b, height).unwrap();
            rwtxn.commit().unwrap();
        };
        let disconnect = |height: u32| {
            let mut rwtxn = dbs.write_txn().unwrap();
            store.disconnect_block(&mut rwtxn, height).unwrap();
            rwtxn.commit().unwrap();
        };
        apply(&taproot::test_block(vec![deposit.clone()]), 5);
        let outputs = store.outputs().unwrap();
        assert_eq!(outputs.len(), 1);
        assert_eq!(
            (outputs[0].tree_id, outputs[0].confirmed_height),
            (0, Some(5))
        );
        let spend = taproot::single_input_tx(
            outputs[0].outpoint(),
            vec![],
            bitcoin::absolute::LockTime::ZERO,
            Sequence::MAX,
        );
        apply(&taproot::test_block(vec![spend.clone()]), 6);
        assert_eq!(
            store.get(outputs[0].outpoint()).unwrap().unwrap().spent_by,
            Some(spend.compute_txid())
        );
        disconnect(6);
        assert!(
            store
                .get(outputs[0].outpoint())
                .unwrap()
                .unwrap()
                .is_unspent()
        );
        disconnect(5);
        assert_eq!(
            store
                .get(outputs[0].outpoint())
                .unwrap()
                .unwrap()
                .confirmed_height,
            None
        );
    }
}
