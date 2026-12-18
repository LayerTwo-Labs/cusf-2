//! Persistent store for the wallet's BIP 360 (P2QH) keys and addresses, in
//! `p2qh.mdb`.
//!
//! Every key derives from the wallet seed's P2QH root (see `p2qh_derive`) at a
//! per-scheme index, so the 12-word mnemonic recovers all of them. The root is
//! installed in memory when the wallet loads or unlocks; the database keeps
//! only a fingerprint of it plus the derived records, which hold no secret:
//! signing re-derives the key from the root, so it needs an unlocked wallet.
//!
//! Like Core's keypool, the store keeps [`DEFAULT_LOOKAHEAD`] derived-but-unused
//! records per scheme so that a payment to a key minted elsewhere with the same
//! seed is recognised as it confirms. After a restore into a fresh data dir,
//! [`P2qhStore::recover`] walks the indices from 0 against the validator's set
//! of every P2QH scriptPubKey ever seen, so spent-out keys count as used too.

use bitcoin::{
    Address, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Weight, Witness,
    absolute::LockTime, params::Params, sighash::TapSighashType,
};
use fallible_iterator::FallibleIterator as _;
use serde::{Deserialize, Serialize};
use sneed::{RoTxn, RwTxn};

pub use crate::validator::pqc::pq::PqScheme as P2qhScheme;
use crate::{
    validator::pqc::{
        p2qh_output::is_p2qh_script,
        signer::{build_p2qh_spend_from_prevout, p2qh_output_for_scheme},
    },
    wallet::{
        error::{self, Lmdb},
        p2qh_dbs::{P2qhDbs, P2qhMeta},
        p2qh_derive::{Root, derive_entropy, root_fingerprint},
    },
};

/// Consecutive never-seen indices a recovery scan tries past the last seen one.
pub const DEFAULT_SCAN_GAP: u32 = 100;

/// Derived-but-unused records kept per scheme, like Core's keypool.
pub const DEFAULT_LOOKAHEAD: u32 = 20;

/// One P2QH address the wallet controls. Its key derives from the seed root at
/// `index`; the record keeps only what is public.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct P2qhAddressRecord {
    pub scheme: P2qhScheme,
    /// Derivation index under the root.
    pub index: u32,
    /// Whether the address has been given out (by `CreateP2qhAddress`, or
    /// because a payment to it appeared on chain). `false` marks a lookahead
    /// record.
    pub handed_out: bool,
    pub leaf_script: Vec<u8>,
    pub merkle_root: Vec<u8>,
    pub script_pubkey: Vec<u8>,
}

impl P2qhAddressRecord {
    /// The scriptPubKey as a `ScriptBuf`.
    #[must_use]
    pub fn script_pubkey(&self) -> ScriptBuf {
        ScriptBuf::from_bytes(self.script_pubkey.clone())
    }

    /// The weight of a spend of this address paying `outputs`. The signature,
    /// leaf and control block (one sibling) have fixed sizes, so it is exact.
    #[must_use]
    pub fn spend_weight(&self, outputs: Vec<TxOut>) -> Weight {
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::from_slice(&[
                    vec![0; self.scheme.sig_len()],
                    self.leaf_script.clone(),
                    vec![0; 33],
                ]),
            }],
            output: outputs,
        };
        tx.weight()
    }

    /// Render the witness-v2 bech32m address for the given network.
    pub fn address(&self, network: bitcoin::Network) -> Result<Address, error::P2qhStore> {
        Address::from_script(self.script_pubkey().as_script(), Params::from(network))
            .map_err(|source| error::P2qhStore::Address { source })
    }

    /// Build and sign a P2QH spend of `outpoint` (whose prevout is `prevout`)
    /// with the given `outputs` (the recipient output, plus an optional change
    /// output), using this address's key, re-derived from `root`. The implicit
    /// fee is `prevout − sum(outputs)`. Dispatches on the scheme. The returned
    /// tx is fully witnessed, with nLockTime `lock_time`.
    pub fn build_spend(
        &self,
        root: &Root,
        outpoint: OutPoint,
        prevout: TxOut,
        outputs: Vec<TxOut>,
        sighash_type: TapSighashType,
        lock_time: LockTime,
    ) -> Result<Transaction, error::P2qhStore> {
        let entropy = zeroize::Zeroizing::new(derive_entropy(root, self.scheme, self.index));
        build_p2qh_spend_from_prevout(
            self.scheme,
            &entropy,
            sighash_type,
            outpoint,
            prevout,
            outputs,
            lock_time,
        )
        .map_err(error::P2qhStore::BuildOutput)
    }
}

/// The records as loaded from the database: every record with its id, in id
/// order. Records are only ever added or updated, never removed, so the next
/// id is the count.
/// What one scheme's recovery walk found: `(scheme, index)` pairs of stored
/// records to mark handed out, and records derived fresh.
#[derive(Default)]
struct SchemeScan {
    mark_used: Vec<(P2qhScheme, u32)>,
    derived: Vec<P2qhAddressRecord>,
}

struct Records {
    meta: P2qhMeta,
    entries: Vec<(u32, P2qhAddressRecord)>,
}

impl Records {
    fn records(&self) -> impl Iterator<Item = &P2qhAddressRecord> {
        self.entries.iter().map(|(_, r)| r)
    }

    /// The next underived index for `scheme` (past every record, lookahead
    /// included).
    fn next_index(&self, scheme: P2qhScheme) -> u32 {
        self.records()
            .filter(|r| r.scheme == scheme)
            .map(|r| r.index)
            .max()
            .map_or(0, |i| i + 1)
    }

    /// The highest index handed out for `scheme`, if any.
    fn highest_handed_out(&self, scheme: P2qhScheme) -> Option<u32> {
        self.records()
            .filter(|r| r.scheme == scheme && r.handed_out)
            .map(|r| r.index)
            .max()
    }

    /// Unused records above the highest handed-out index. Unused records
    /// below it stay watched (a payment to them is still ours) but do not
    /// count: the next address is always past every index seen in use, so two
    /// wallets on one seed never hand out the same address.
    fn lookahead_len(&self, scheme: P2qhScheme) -> u32 {
        let floor = self.highest_handed_out(scheme);
        self.records()
            .filter(|r| r.scheme == scheme && !r.handed_out)
            .filter(|r| floor.is_none_or(|floor| r.index > floor))
            .count() as u32
    }

    fn has_derived_records(&self) -> bool {
        !self.entries.is_empty()
    }

    fn push(&mut self, record: P2qhAddressRecord) -> u32 {
        let id = self.entries.len() as u32;
        self.entries.push((id, record));
        id
    }
}

/// The wallet's P2QH key store.
pub(crate) struct P2qhStore {
    dbs: P2qhDbs,
    /// The seed-derived root, present while the wallet is unlocked. Copy it
    /// out; never hold the guard across an `.await`.
    root: parking_lot::RwLock<Option<Root>>,
    lookahead: u32,
}

impl P2qhStore {
    pub(crate) fn new(dbs: P2qhDbs) -> Self {
        Self::with_lookahead(dbs, DEFAULT_LOOKAHEAD)
    }

    pub(crate) fn with_lookahead(dbs: P2qhDbs, lookahead: u32) -> Self {
        Self {
            dbs,
            root: parking_lot::RwLock::new(None),
            lookahead,
        }
    }

    /// The installed root, if the wallet is unlocked.
    pub(crate) fn root(&self) -> Option<Root> {
        *self.root.read()
    }

    pub(crate) fn root_or_locked(&self) -> Result<Root, error::P2qhStore> {
        self.root().ok_or(error::P2qhStore::NoRoot)
    }

    fn load(&self, rotxn: &RoTxn<'_, heed::AnyTls>) -> Result<Records, error::P2qhStore> {
        let meta = self
            .dbs
            .meta
            .try_get(rotxn, &())
            .map_err(Lmdb::db)?
            .unwrap_or_default();
        let mut entries: Vec<_> = self
            .dbs
            .records
            .iter(rotxn)
            .map_err(Lmdb::db)?
            .collect()
            .map_err(Lmdb::db)?;
        entries.sort_by_key(|(id, _)| *id);
        Ok(Records { meta, entries })
    }

    /// Write every record back (the tables are small) plus the metadata and
    /// the scriptPubKey index.
    fn save(&self, rwtxn: &mut RwTxn<'_>, records: &Records) -> Result<(), error::P2qhStore> {
        self.dbs
            .meta
            .put(rwtxn, &(), &records.meta)
            .map_err(Lmdb::db)?;
        for (id, record) in &records.entries {
            self.dbs.records.put(rwtxn, id, record).map_err(Lmdb::db)?;
            self.dbs
                .by_spk
                .put(rwtxn, &record.script_pubkey, id)
                .map_err(Lmdb::db)?;
        }
        Ok(())
    }

    /// Build the record for `scheme` from `entropy` (not yet persisted).
    fn build_record(
        scheme: P2qhScheme,
        entropy: &[u8],
        index: u32,
        handed_out: bool,
    ) -> Result<P2qhAddressRecord, error::P2qhStore> {
        let (spk, leaf) =
            p2qh_output_for_scheme(scheme, entropy).map_err(error::P2qhStore::BuildOutput)?;
        Ok(P2qhAddressRecord {
            scheme,
            index,
            handed_out,
            leaf_script: leaf.into_bytes(),
            // The scriptPubKey is `0x52 0x20 <root>`.
            merkle_root: spk.as_bytes()[2..].to_vec(),
            script_pubkey: spk.into_bytes(),
        })
    }

    /// Derive the record at `index` for `scheme`. PQC key generation is CPU
    /// bound, so it runs via `block_in_place` (multi-thread runtime only).
    fn derive_record(
        root: &Root,
        scheme: P2qhScheme,
        index: u32,
        handed_out: bool,
    ) -> Result<P2qhAddressRecord, error::P2qhStore> {
        tokio::task::block_in_place(|| {
            Self::derive_record_blocking(root, scheme, index, handed_out)
        })
    }

    /// [`Self::derive_record`] for a thread that is not a runtime worker.
    fn derive_record_blocking(
        root: &Root,
        scheme: P2qhScheme,
        index: u32,
        handed_out: bool,
    ) -> Result<P2qhAddressRecord, error::P2qhStore> {
        let entropy = zeroize::Zeroizing::new(derive_entropy(root, scheme, index));
        Self::build_record(scheme, &entropy, index, handed_out)
    }

    /// Derive lookahead records for `scheme` until `self.lookahead` unused ones
    /// exist. Returns whether anything was added.
    fn top_up(
        &self,
        records: &mut Records,
        root: &Root,
        scheme: P2qhScheme,
    ) -> Result<bool, error::P2qhStore> {
        let mut added = false;
        while records.lookahead_len(scheme) < self.lookahead {
            let index = records.next_index(scheme);
            records.push(Self::derive_record(root, scheme, index, false)?);
            added = true;
        }
        Ok(added)
    }

    /// Install the wallet's root for this session. `generated` marks a root
    /// first installed right after this enforcer created its mnemonic, which
    /// has no coins to recover. Returns whether [`Self::recover`] still has to
    /// run, until it once succeeds. Refused when a different root already
    /// derived keys here.
    pub(crate) fn install_root(
        &self,
        root: Root,
        generated: bool,
    ) -> Result<bool, error::P2qhStore> {
        let mut rwtxn = self.dbs.write_txn().map_err(Lmdb::from)?;
        let mut records = self.load(&rwtxn)?;
        let fingerprint = root_fingerprint(&root);
        match &records.meta.root_fingerprint {
            Some(existing) if *existing == fingerprint => (),
            Some(_) if records.has_derived_records() => {
                return Err(error::P2qhStore::RootMismatch);
            }
            _ => {
                records.meta.root_fingerprint = Some(fingerprint);
                records.meta.recovered = generated;
                self.save(&mut rwtxn, &records)?;
            }
        }
        rwtxn.commit().map_err(Lmdb::from)?;
        *self.root.write() = Some(root);
        Ok(!records.meta.recovered)
    }

    /// Fill the lookahead of every scheme. Cheap once it is full.
    pub(crate) fn top_up_all(&self) -> Result<(), error::P2qhStore> {
        let root = self.root_or_locked()?;
        let mut rwtxn = self.dbs.write_txn().map_err(Lmdb::from)?;
        let mut records = self.load(&rwtxn)?;
        let mut changed = false;
        for scheme in P2qhScheme::ALL {
            changed |= self.top_up(&mut records, &root, scheme)?;
        }
        if changed {
            self.save(&mut rwtxn, &records)?;
        }
        rwtxn.commit().map_err(Lmdb::from)?;
        Ok(())
    }

    /// Hand out the next P2QH address for `scheme` and persist it. Requires
    /// the root (the wallet must be unlocked).
    pub(crate) fn create(&self, scheme: P2qhScheme) -> Result<P2qhAddressRecord, error::P2qhStore> {
        self.next_record(scheme, true)
    }

    /// The address [`Self::create`] would hand out next, without handing it
    /// out: a spend's change goes here, and [`Self::mark_handed_out`] follows
    /// only once the spend is queued, so a refused spend uses up no index.
    pub(crate) fn peek_next(
        &self,
        scheme: P2qhScheme,
    ) -> Result<P2qhAddressRecord, error::P2qhStore> {
        self.next_record(scheme, false)
    }

    /// Mark `record` handed out, as [`Self::create`] would have.
    pub(crate) fn mark_handed_out(
        &self,
        record: &P2qhAddressRecord,
    ) -> Result<(), error::P2qhStore> {
        let root = self.root_or_locked()?;
        let mut rwtxn = self.dbs.write_txn().map_err(Lmdb::from)?;
        let mut records = self.load(&rwtxn)?;
        if let Some((_, stored)) = records
            .entries
            .iter_mut()
            .find(|(_, r)| r.scheme == record.scheme && r.index == record.index)
        {
            stored.handed_out = true;
        }
        self.top_up(&mut records, &root, record.scheme)?;
        self.save(&mut rwtxn, &records)?;
        rwtxn.commit().map_err(Lmdb::from)?;
        Ok(())
    }

    fn next_record(
        &self,
        scheme: P2qhScheme,
        hand_out: bool,
    ) -> Result<P2qhAddressRecord, error::P2qhStore> {
        let root = self.root_or_locked()?;
        let mut rwtxn = self.dbs.write_txn().map_err(Lmdb::from)?;
        let mut records = self.load(&rwtxn)?;
        self.top_up(&mut records, &root, scheme)?;
        let floor = records.highest_handed_out(scheme);
        let (_, record) = records
            .entries
            .iter_mut()
            .filter(|(_, r)| {
                r.scheme == scheme && !r.handed_out && floor.is_none_or(|floor| r.index > floor)
            })
            .min_by_key(|(_, r)| r.index)
            .expect("lookahead is non-empty after top_up");
        record.handed_out |= hand_out;
        let record = record.clone();
        self.top_up(&mut records, &root, scheme)?;
        self.save(&mut rwtxn, &records)?;
        rwtxn.commit().map_err(Lmdb::from)?;
        Ok(record)
    }

    /// Learn from a connected block: a P2QH output paying a lookahead record
    /// marks it handed out (someone minted it from the same seed elsewhere)
    /// and refills the lookahead. Cheap when the block has no P2QH outputs or
    /// the wallet is locked: no write transaction is opened then.
    pub(crate) fn note_block(&self, block: &bitcoin::Block) -> Result<(), error::P2qhStore> {
        let paid: Vec<&[u8]> = block
            .txdata
            .iter()
            .flat_map(|tx| tx.output.iter())
            .filter(|o| is_p2qh_script(&o.script_pubkey))
            .map(|o| o.script_pubkey.as_bytes())
            .collect();
        if paid.is_empty() {
            return Ok(());
        }
        let Some(root) = self.root() else {
            return Ok(());
        };
        let mut rwtxn = self.dbs.write_txn().map_err(Lmdb::from)?;
        let mut records = self.load(&rwtxn)?;
        let mut touched = Vec::new();
        for (_, r) in &mut records.entries {
            if !r.handed_out && paid.contains(&r.script_pubkey.as_slice()) {
                r.handed_out = true;
                touched.push(r.scheme);
            }
        }
        if touched.is_empty() {
            return Ok(());
        }
        for scheme in touched {
            self.top_up(&mut records, &root, scheme)?;
        }
        self.save(&mut rwtxn, &records)?;
        rwtxn.commit().map_err(Lmdb::from)?;
        Ok(())
    }

    /// One scheme's share of [`Self::recover`]: walk its indices from 0 until
    /// `gap` consecutive ones were never paid to. Runs on a plain thread, so
    /// errors from `seen` are converted here rather than sent across.
    fn scan_scheme<E>(
        &self,
        snapshot: &Records,
        root: &Root,
        seen: &(impl Fn(&[u8]) -> Result<bool, E> + Sync),
        scheme: P2qhScheme,
        gap: u32,
    ) -> Result<SchemeScan, error::RecoverP2qh>
    where
        error::RecoverP2qh: From<E>,
    {
        let mut scan = SchemeScan::default();
        let mut index = 0u32;
        let mut unseen_run = 0u32;
        let mut last_used: Option<u32> = None;
        let mut fresh: Vec<P2qhAddressRecord> = Vec::new();
        while unseen_run < gap {
            let existing = snapshot
                .records()
                .find(|r| r.scheme == scheme && r.index == index);
            let used = match existing {
                Some(r) if r.handed_out => true,
                Some(r) => {
                    let paid = seen(&r.script_pubkey)?;
                    if paid {
                        scan.mark_used.push((scheme, index));
                    }
                    paid
                }
                None => {
                    let mut record = Self::derive_record_blocking(root, scheme, index, false)?;
                    let paid = seen(&record.script_pubkey)?;
                    record.handed_out = paid;
                    fresh.push(record);
                    paid
                }
            };
            if used {
                last_used = Some(index);
            }
            unseen_run = if used { 0 } else { unseen_run + 1 };
            index += 1;
        }
        // Unpaid records under the last used index stay watched; the first
        // ones past it fill the lookahead.
        let mut ahead = 0;
        for record in fresh {
            if last_used.is_some_and(|last| record.index <= last) {
                scan.derived.push(record);
            } else if ahead < self.lookahead {
                ahead += 1;
                scan.derived.push(record);
            }
        }
        Ok(scan)
    }

    /// Recover derived keys after a restore: for every scheme, walk the
    /// indices from 0, stopping `gap` never-seen indices past the last one
    /// `seen` reports as ever paid to (spent or not). Every index up to that
    /// last one is kept, paid or not, so a later payment to an address handed
    /// out before the restore is still noticed; the first unpaid ones past it
    /// become the lookahead. Returns the number of keys recovered.
    ///
    /// The walk derives hundreds of post-quantum keys, so it runs against a
    /// read snapshot, with one thread per scheme (the walks are independent
    /// and each is a chain of sequential key generations); the write
    /// transaction is taken only to merge the result, so block indexing is
    /// not held up meanwhile.
    pub(crate) fn recover<E>(
        &self,
        seen: impl Fn(&[u8]) -> Result<bool, E> + Sync,
        gap: u32,
    ) -> Result<u32, error::RecoverP2qh>
    where
        error::RecoverP2qh: From<E>,
    {
        let root = self.root_or_locked()?;
        let snapshot = {
            let rotxn = self
                .dbs
                .read_txn()
                .map_err(|err| error::P2qhStore::from(Lmdb::from(err)))?;
            self.load(&rotxn)?
        };
        let (seen, snapshot, root) = (&seen, &snapshot, &root);
        let scans = tokio::task::block_in_place(|| {
            std::thread::scope(|scope| {
                let handles: Vec<_> = P2qhScheme::ALL
                    .into_iter()
                    .map(|scheme| {
                        scope.spawn(move || self.scan_scheme(snapshot, root, seen, scheme, gap))
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|handle| handle.join().expect("P2QH recovery scan panicked"))
                    .collect::<Result<Vec<SchemeScan>, error::RecoverP2qh>>()
            })
        })?;
        // (scheme, index) pairs to mark handed out, and records derived fresh.
        let mut mark_used: Vec<(P2qhScheme, u32)> = Vec::new();
        let mut derived: Vec<P2qhAddressRecord> = Vec::new();
        for scan in scans {
            mark_used.extend(scan.mark_used);
            derived.extend(scan.derived);
        }

        let mut rwtxn = self
            .dbs
            .write_txn()
            .map_err(|err| error::P2qhStore::from(Lmdb::from(err)))?;
        let mut records = self.load(&rwtxn)?;
        let mut recovered = 0;
        for (scheme, index) in mark_used {
            if let Some((_, r)) = records
                .entries
                .iter_mut()
                .find(|(_, r)| r.scheme == scheme && r.index == index)
                && !r.handed_out
            {
                r.handed_out = true;
                recovered += 1;
            }
        }
        for record in derived {
            // Another writer may have derived the same index meanwhile.
            match records
                .entries
                .iter_mut()
                .find(|(_, r)| r.scheme == record.scheme && r.index == record.index)
            {
                Some((_, r)) => {
                    if record.handed_out && !r.handed_out {
                        r.handed_out = true;
                        recovered += 1;
                    }
                }
                None => {
                    recovered += u32::from(record.handed_out);
                    records.push(record);
                }
            }
        }
        for scheme in P2qhScheme::ALL {
            self.top_up(&mut records, root, scheme)?;
        }
        records.meta.recovered = true;
        self.save(&mut rwtxn, &records)?;
        rwtxn
            .commit()
            .map_err(|err| error::P2qhStore::from(Lmdb::from(err)))?;
        Ok(recovered)
    }

    /// All stored P2QH addresses.
    pub(crate) fn list(&self) -> Result<Vec<P2qhAddressRecord>, error::P2qhStore> {
        let rotxn = self.dbs.read_txn().map_err(Lmdb::from)?;
        Ok(self
            .load(&rotxn)?
            .entries
            .into_iter()
            .map(|(_, r)| r)
            .collect())
    }

    /// Find the record whose scriptPubKey matches `spk` (i.e. the key that can
    /// spend a UTXO with that scriptPubKey), if the wallet controls it.
    pub(crate) fn get_by_spk(
        &self,
        spk: &bitcoin::Script,
    ) -> Result<Option<P2qhAddressRecord>, error::P2qhStore> {
        let rotxn = self.dbs.read_txn().map_err(Lmdb::from)?;
        let Some(id) = self
            .dbs
            .by_spk
            .try_get(&rotxn, spk.as_bytes())
            .map_err(Lmdb::db)?
        else {
            return Ok(None);
        };
        Ok(self.dbs.records.try_get(&rotxn, &id).map_err(Lmdb::db)?)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use rand::Rng as _;

    use super::*;
    use crate::{
        validator::pqc::signer::{p2qh_merkle_root, unspendable_sibling},
        wallet::taproot::test_block,
    };

    const ROOT: Root = [0x24; 32];
    /// Small lookahead keeps the PQC key generation in tests cheap.
    const LOOKAHEAD: u32 = 2;

    fn dbs() -> (temp_dir::TempDir, P2qhDbs) {
        let dir = temp_dir::TempDir::new().unwrap();
        let dbs = P2qhDbs::new(dir.path()).unwrap();
        (dir, dbs)
    }

    fn store(dbs: &P2qhDbs) -> P2qhStore {
        let store = P2qhStore::with_lookahead(dbs.clone(), LOOKAHEAD);
        store.install_root(ROOT, true).unwrap();
        store
    }

    /// A record under [`ROOT`] at a random index.
    fn random_record(scheme: P2qhScheme) -> P2qhAddressRecord {
        let index = rand::rng().next_u32();
        P2qhStore::build_record(scheme, &derive_entropy(&ROOT, scheme, index), index, true).unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn create_list_and_lookup_each_scheme() {
        let (_dir, dbs) = dbs();
        let store = store(&dbs);
        for scheme in P2qhScheme::ALL {
            let rec = store.create(scheme).unwrap();
            assert_eq!(rec.scheme, scheme);
            assert_eq!(rec.index, 0);
            assert!(rec.handed_out);
            // scriptPubKey is a v2 witness program: 0x52 0x20 <32-byte root>.
            assert_eq!(rec.script_pubkey.len(), 34);
            assert_eq!(rec.script_pubkey[0], 0x52);
            assert_eq!(rec.script_pubkey[1], 0x20);
            assert_eq!(rec.merkle_root.len(), 32);
            assert_eq!(&rec.script_pubkey[2..], rec.merkle_root.as_slice());
            let addr = rec.address(bitcoin::Network::Regtest).unwrap();
            assert!(addr.to_string().starts_with("bcrt1"));
            let found = store
                .get_by_spk(rec.script_pubkey().as_script())
                .unwrap()
                .expect("record present");
            assert_eq!(found.index, rec.index);
            assert_eq!(found.scheme, scheme);
        }
        // One handed-out record plus a full lookahead per scheme.
        let schemes = P2qhScheme::ALL.len();
        let records = store.list().unwrap();
        assert_eq!(records.len(), schemes * (1 + LOOKAHEAD as usize));
        assert_eq!(records.iter().filter(|r| r.handed_out).count(), schemes);
    }

    /// Every record commits to the two-leaf tree (signing leaf + unspendable
    /// sibling), and its spend reveals the sibling in a 33-byte control block.
    #[tokio::test(flavor = "multi_thread")]
    async fn records_commit_to_the_two_leaf_tree() {
        let (_dir, dbs) = dbs();
        let store = store(&dbs);
        for scheme in P2qhScheme::ALL {
            let rec = store.create(scheme).unwrap();
            let leaf_script = ScriptBuf::from_bytes(rec.leaf_script.clone());
            assert_eq!(rec.merkle_root, p2qh_merkle_root(&leaf_script));
            let tx = rec
                .build_spend(
                    &ROOT,
                    dummy_outpoint(),
                    txout(50_000, rec.script_pubkey()),
                    vec![txout(40_000, ScriptBuf::new())],
                    TapSighashType::Default,
                    LockTime::ZERO,
                )
                .unwrap();
            let control_block = tx.input[0].witness.last().unwrap();
            assert_eq!(control_block.len(), 33);
            assert_eq!(control_block[0], 0xc1);
            assert_eq!(&control_block[1..], &unspendable_sibling());
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn unknown_spk_is_not_found() {
        let (_dir, dbs) = dbs();
        let store = store(&dbs);
        store.create(P2qhScheme::MlDsa44).unwrap();
        let other = random_record(P2qhScheme::SlhDsaSha2_128s);
        assert!(
            store
                .get_by_spk(other.script_pubkey().as_script())
                .unwrap()
                .is_none()
        );
    }

    fn dummy_outpoint() -> OutPoint {
        OutPoint {
            txid: "0000000000000000000000000000000000000000000000000000000000000000"
                .parse()
                .unwrap(),
            vout: 0,
        }
    }

    fn txout(value: u64, script_pubkey: ScriptBuf) -> TxOut {
        TxOut {
            value: bitcoin::Amount::from_sat(value),
            script_pubkey,
        }
    }

    /// A block whose one transaction pays `script_pubkey`.
    fn block_paying(script_pubkey: ScriptBuf) -> bitcoin::Block {
        test_block(vec![Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![txout(1_000, script_pubkey)],
        }])
    }

    /// A partial spend keeps a change output; the fee is the implicit remainder.
    #[test]
    fn build_spend_partial_keeps_change_output() {
        let record = random_record(P2qhScheme::MlDsa44);
        let dest = random_record(P2qhScheme::MlDsa65);
        let change = random_record(P2qhScheme::MlDsa44);
        let prevout = txout(100_000, record.script_pubkey());
        let outputs = vec![
            txout(60_000, dest.script_pubkey()),
            txout(38_000, change.script_pubkey()),
        ];
        let tx = record
            .build_spend(
                &ROOT,
                dummy_outpoint(),
                prevout,
                outputs,
                TapSighashType::Default,
                LockTime::ZERO,
            )
            .unwrap();
        assert_eq!(tx.output.len(), 2);
        assert_eq!(tx.output[0].value.to_sat(), 60_000);
        assert_eq!(tx.output[1].value.to_sat(), 38_000);
        assert_eq!(tx.output[1].script_pubkey, change.script_pubkey());
        // Implicit fee = 100_000 − (60_000 + 38_000) = 2_000. Witness present.
        assert!(!tx.input[0].witness.is_empty());
    }

    /// A replay-protected spend carries the lock time on a non-final input,
    /// and its signature covers both.
    #[test]
    fn build_spend_carries_the_replay_protection_lock_time() {
        let record = random_record(P2qhScheme::MlDsa44);
        let dest = random_record(P2qhScheme::MlDsa44);
        let prevout = txout(100_000, record.script_pubkey());
        let lock_time = LockTime::from_consensus(499_999_998);
        let tx = record
            .build_spend(
                &ROOT,
                dummy_outpoint(),
                prevout.clone(),
                vec![txout(99_000, dest.script_pubkey())],
                TapSighashType::Default,
                lock_time,
            )
            .unwrap();
        assert_eq!(tx.lock_time, lock_time);
        assert_eq!(
            tx.input[0].sequence,
            bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME
        );
        crate::validator::pqc::spend::validate_p2qh_input_spend(
            &tx,
            0,
            &prevout,
            &bitcoin::sighash::Prevouts::All(std::slice::from_ref(&prevout)),
        )
        .expect("the signature covers the lock time and sequence");
    }

    /// A full drain is a single output. Exercises the largest signature too.
    #[test]
    fn build_spend_drain_is_single_output_slh256s() {
        let record = random_record(P2qhScheme::SlhDsaShake256s);
        let dest = random_record(P2qhScheme::MlDsa44);
        let prevout = txout(100_000, record.script_pubkey());
        let tx = record
            .build_spend(
                &ROOT,
                dummy_outpoint(),
                prevout,
                vec![txout(99_000, dest.script_pubkey())],
                TapSighashType::Default,
                LockTime::ZERO,
            )
            .unwrap();
        assert_eq!(tx.output.len(), 1);
        assert_eq!(tx.output[0].value.to_sat(), 99_000);
        assert!(!tx.input[0].witness.is_empty());
    }

    /// The weight a default fee is priced at is the signed spend's, for every
    /// scheme.
    #[test]
    fn spend_weight_is_the_signed_spends() {
        for scheme in P2qhScheme::ALL {
            let record = random_record(scheme);
            let dest = random_record(P2qhScheme::MlDsa44);
            let outputs = vec![
                txout(60_000, dest.script_pubkey()),
                txout(30_000, record.script_pubkey()),
            ];
            let tx = record
                .build_spend(
                    &ROOT,
                    dummy_outpoint(),
                    txout(100_000, record.script_pubkey()),
                    outputs.clone(),
                    TapSighashType::Default,
                    LockTime::ZERO,
                )
                .unwrap();
            assert_eq!(record.spend_weight(outputs), tx.weight(), "{scheme:?}");
        }
    }

    /// Peeking at the next address hands nothing out; marking it does.
    #[tokio::test(flavor = "multi_thread")]
    async fn peek_next_hands_out_nothing_until_marked() {
        let (_dir, dbs) = dbs();
        let store = store(&dbs);
        let peeked = store.peek_next(P2qhScheme::MlDsa44).unwrap();
        assert_eq!(
            store.peek_next(P2qhScheme::MlDsa44).unwrap().index,
            peeked.index
        );
        store.mark_handed_out(&peeked).unwrap();
        assert_eq!(
            store.peek_next(P2qhScheme::MlDsa44).unwrap().index,
            peeked.index + 1
        );
    }

    /// Outputs summing above the prevout (negative fee) are rejected.
    #[test]
    fn build_spend_rejects_outputs_exceeding_prevout() {
        let record = random_record(P2qhScheme::SlhDsaSha2_128s);
        let dest = random_record(P2qhScheme::MlDsa44);
        let prevout = txout(100_000, record.script_pubkey());
        let result = record.build_spend(
            &ROOT,
            dummy_outpoint(),
            prevout,
            vec![txout(100_001, dest.script_pubkey())],
            TapSighashType::Default,
            LockTime::ZERO,
        );
        assert!(result.is_err());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn create_without_root_is_no_root() {
        let (_dir, dbs) = dbs();
        let store = P2qhStore::with_lookahead(dbs.clone(), LOOKAHEAD);
        assert!(matches!(
            store.create(P2qhScheme::MlDsa44),
            Err(error::P2qhStore::NoRoot)
        ));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn create_derives_sequential_indices_per_scheme() {
        let (_dir, dbs) = dbs();
        let store = store(&dbs);
        let a = store.create(P2qhScheme::MlDsa44).unwrap();
        let b = store.create(P2qhScheme::MlDsa44).unwrap();
        let c = store.create(P2qhScheme::MlDsa65).unwrap();
        assert_eq!((a.index, b.index, c.index), (0, 1, 0));
        assert_ne!(a.script_pubkey, b.script_pubkey);
        // Reinstalling the same root is a no-op, with nothing to recover.
        assert!(!store.install_root(ROOT, false).unwrap());
        assert_eq!(
            store
                .list()
                .unwrap()
                .iter()
                .filter(|r| r.handed_out)
                .count(),
            3
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn install_root_rejects_a_different_root_once_keys_derived() {
        let (_dir, dbs) = dbs();
        let first = store(&dbs);
        first.create(P2qhScheme::MlDsa44).unwrap();
        drop(first);
        // A fresh instance on the same database sees only the fingerprint.
        let second = P2qhStore::with_lookahead(dbs.clone(), LOOKAHEAD);
        assert!(matches!(
            second.install_root([0x99; 32], false),
            Err(error::P2qhStore::RootMismatch)
        ));
        assert!(second.root().is_none());
        assert!(!second.install_root(ROOT, false).unwrap());
    }

    /// A restored root owes a recovery on every start until one succeeds.
    #[tokio::test(flavor = "multi_thread")]
    async fn recovery_stays_pending_until_it_succeeds() {
        let (_dir, dbs) = dbs();
        let store = P2qhStore::with_lookahead(dbs.clone(), LOOKAHEAD);
        assert!(store.install_root(ROOT, false).unwrap());
        // A restart before recovery ran.
        let store = P2qhStore::with_lookahead(dbs.clone(), LOOKAHEAD);
        assert!(store.install_root(ROOT, false).unwrap());
        store
            .recover(|_| Ok::<_, error::P2qhStore>(false), 3)
            .unwrap();
        let store = P2qhStore::with_lookahead(dbs.clone(), LOOKAHEAD);
        assert!(!store.install_root(ROOT, false).unwrap());
    }

    /// Store A hands out index 3 of a scheme; store B (same seed, fresh dir)
    /// only has indices 0..LOOKAHEAD in its lookahead, so B first recovers
    /// against a "seen" set, then a block paying index 3 marks it used.
    #[tokio::test(flavor = "multi_thread")]
    async fn lookahead_recognises_externally_minted_key() {
        let (_dir_a, dbs_a) = dbs();
        let store_a = store(&dbs_a);
        let mut minted = Vec::new();
        for _ in 0..4 {
            minted.push(store_a.create(P2qhScheme::MlDsa65).unwrap());
        }
        let (_dir_b, dbs_b) = dbs();
        let store_b = store(&dbs_b);
        // Indices 0 and 1 were paid to before the restore.
        let seen: HashSet<Vec<u8>> = minted[..2]
            .iter()
            .map(|r| r.script_pubkey.clone())
            .collect();
        let recovered = store_b
            .recover(|spk| Ok::<_, error::P2qhStore>(seen.contains(spk)), 3)
            .unwrap();
        assert_eq!(recovered, 2);
        // Index 3 is minted on A after B's restore and gets paid.
        let paid = &minted[3];
        assert!(
            !store_b
                .get_by_spk(paid.script_pubkey().as_script())
                .unwrap()
                .unwrap()
                .handed_out,
            "index 3 must sit in B's lookahead"
        );
        store_b
            .note_block(&block_paying(paid.script_pubkey()))
            .unwrap();
        let got = store_b
            .get_by_spk(paid.script_pubkey().as_script())
            .unwrap()
            .unwrap();
        assert!(got.handed_out);
        assert_eq!(got.index, 3);
        // B's next address continues past everything it has seen: index 2 is
        // still watched but skipped, since A may already have handed it out.
        assert_eq!(store_b.create(P2qhScheme::MlDsa65).unwrap().index, 4);
        let records = store_b.list().unwrap();
        let unused: Vec<u32> = records
            .iter()
            .filter(|r| r.scheme == P2qhScheme::MlDsa65 && !r.handed_out)
            .map(|r| r.index)
            .collect();
        assert_eq!(unused, vec![2, 5, 6]);
    }

    /// Addresses handed out before the restore but never paid stay watched
    /// below the last paid one, so a payment to one afterwards is noticed.
    #[tokio::test(flavor = "multi_thread")]
    async fn recovery_keeps_unpaid_keys_below_the_last_paid_one() {
        let (_dir_a, dbs_a) = dbs();
        let store_a = store(&dbs_a);
        let minted: Vec<_> = (0..6)
            .map(|_| store_a.create(P2qhScheme::MlDsa44).unwrap())
            .collect();
        let seen: HashSet<Vec<u8>> = HashSet::from([minted[5].script_pubkey.clone()]);
        let (_dir_b, dbs_b) = dbs();
        let store_b = store(&dbs_b);
        let recovered = store_b
            .recover(|spk| Ok::<_, error::P2qhStore>(seen.contains(spk)), 10)
            .unwrap();
        assert_eq!(recovered, 1);
        for record in &minted[..5] {
            let got = store_b
                .get_by_spk(record.script_pubkey().as_script())
                .unwrap()
                .expect("watched after the restore");
            assert!(!got.handed_out);
        }
        store_b
            .note_block(&block_paying(minted[3].script_pubkey()))
            .unwrap();
        assert!(
            store_b
                .get_by_spk(minted[3].script_pubkey().as_script())
                .unwrap()
                .unwrap()
                .handed_out
        );
        // New addresses still continue past every index seen in use.
        assert_eq!(store_b.create(P2qhScheme::MlDsa44).unwrap().index, 6);
    }

    /// A run of spent-out indices longer than the gap does not hide a later
    /// key, because `seen` covers spent outputs too.
    #[tokio::test(flavor = "multi_thread")]
    async fn recover_counts_spent_as_used() {
        let (_dir_a, dbs_a) = dbs();
        let store_a = store(&dbs_a);
        let gap = 3;
        let mut minted = Vec::new();
        for _ in 0..(gap + 2) {
            minted.push(store_a.create(P2qhScheme::MlDsa44).unwrap());
        }
        // Every index was paid to; only the last still holds coins.
        let seen: HashSet<Vec<u8>> = minted.iter().map(|r| r.script_pubkey.clone()).collect();
        let (_dir_b, dbs_b) = dbs();
        let store_b = store(&dbs_b);
        let recovered = store_b
            .recover(|spk| Ok::<_, error::P2qhStore>(seen.contains(spk)), gap)
            .unwrap();
        assert_eq!(recovered, gap + 2);
        let last = minted.last().unwrap();
        let got = store_b
            .get_by_spk(last.script_pubkey().as_script())
            .unwrap()
            .expect("last key recovered");
        assert_eq!((got.index, got.handed_out), (last.index, true));
        // A second recovery finds nothing new and the next index continues.
        assert_eq!(
            store_b
                .recover(|spk| Ok::<_, error::P2qhStore>(seen.contains(spk)), gap)
                .unwrap(),
            0
        );
        assert_eq!(store_b.create(P2qhScheme::MlDsa44).unwrap().index, gap + 2);
    }
}
