//! Persistent P2QH UTXO set for cross-block prevout lookup during block
//! connect, plus the set of every P2QH scriptPubKey ever created. The latter
//! lets the wallet's key recovery count a spent-out address as used, the way
//! a full-history rescan would; it is never pruned, not even on reorg, since a
//! stale "seen" only skips a derivation index.

use std::collections::{HashMap, HashSet};

use bitcoin::{OutPoint, Script, TxOut};
use fallible_iterator::FallibleIterator;
use heed_types::{Bytes, SerdeBincode, Unit};
use sneed::{DatabaseUnique, Env, RoTxn, RwTxn, db, env};

#[derive(Clone)]
pub(in crate::validator) struct P2qhUtxoDbs {
    utxos: DatabaseUnique<SerdeBincode<OutPoint>, SerdeBincode<TxOut>>,
    /// Every P2QH scriptPubKey that has appeared in a connected block.
    spks_seen: DatabaseUnique<Bytes, Unit>,
}

impl P2qhUtxoDbs {
    pub fn new(env: &Env, rwtxn: &mut RwTxn) -> Result<Self, env::error::CreateDb> {
        let utxos = DatabaseUnique::create(env, rwtxn, "p2qh_utxos")?;
        let spks_seen = DatabaseUnique::create(env, rwtxn, "p2qh_spks_seen")?;
        Ok(Self { utxos, spks_seen })
    }

    /// Whether `spk` has ever been paid to on the connected chain.
    pub fn has_seen_spk(&self, rotxn: &RoTxn, spk: &Script) -> Result<bool, db::Error> {
        Ok(self.spks_seen.contains_key(rotxn, spk.as_bytes())?)
    }

    /// Load the confirmed-chain P2QH UTXO map.
    pub fn load_map(&self, rotxn: &RoTxn) -> Result<HashMap<OutPoint, TxOut>, db::Error> {
        let mut map = HashMap::new();
        let mut iter = self.utxos.iter(rotxn).map_err(db::error::Iter::from)?;
        while let Some((outpoint, txout)) = iter.next().map_err(db::error::Iter::from)? {
            map.insert(outpoint, txout);
        }
        Ok(map)
    }

    /// The P2QH UTXOs paying one of `spks`, in one pass over the set.
    pub fn load_paying(
        &self,
        rotxn: &RoTxn,
        spks: &HashSet<Vec<u8>>,
    ) -> Result<HashMap<OutPoint, TxOut>, db::Error> {
        let mut map = HashMap::new();
        let mut iter = self.utxos.iter(rotxn).map_err(db::error::Iter::from)?;
        while let Some((outpoint, txout)) = iter.next().map_err(db::error::Iter::from)? {
            if spks.contains(txout.script_pubkey.as_bytes()) {
                map.insert(outpoint, txout);
            }
        }
        Ok(map)
    }

    /// The P2QH UTXOs among `outpoints`, by point lookup.
    pub fn load_for(
        &self,
        rotxn: &RoTxn,
        outpoints: impl IntoIterator<Item = OutPoint>,
    ) -> Result<HashMap<OutPoint, TxOut>, db::Error> {
        let mut map = HashMap::new();
        for outpoint in outpoints {
            if let Some(txout) = self
                .utxos
                .try_get(rotxn, &outpoint)
                .map_err(db::Error::from)?
            {
                map.insert(outpoint, txout);
            }
        }
        Ok(map)
    }

    /// Apply a block's P2QH UTXO changes: remove spent outputs, add created ones.
    pub fn apply_diff(
        &self,
        rwtxn: &mut RwTxn,
        spent: &HashMap<OutPoint, TxOut>,
        created: &HashMap<OutPoint, TxOut>,
    ) -> Result<(), db::Error> {
        for outpoint in spent.keys() {
            // Require every spent key to exist on connect; a miss means validation/diff
            // diverged from DB state.
            drop(self.utxos.get(rwtxn, outpoint).map_err(db::Error::from)?);
            self.utxos.delete(rwtxn, outpoint)?;
        }
        for (outpoint, txout) in created {
            self.utxos.put(rwtxn, outpoint, txout)?;
            self.spks_seen
                .put(rwtxn, txout.script_pubkey.as_bytes(), &())?;
        }
        Ok(())
    }

    /// Undo a block's P2QH UTXO changes: remove created outputs, restore spent ones.
    pub fn undo_diff(
        &self,
        rwtxn: &mut RwTxn,
        spent: &HashMap<OutPoint, TxOut>,
        created: &HashMap<OutPoint, TxOut>,
    ) -> Result<(), db::Error> {
        for outpoint in created.keys() {
            let _ = self.utxos.delete(rwtxn, outpoint)?;
        }
        for (outpoint, txout) in spent {
            self.utxos.put(rwtxn, outpoint, txout)?;
        }
        Ok(())
    }
}
