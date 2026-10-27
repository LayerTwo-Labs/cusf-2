//! The wallet's state for the BIP360+ Tapscript opcodes, in LMDB
//! (`tapscript.mdb` in the wallet data dir): the BIP 345 vault parameters and
//! tracked vault / trigger outputs. Every table is updated inside one write
//! transaction per connected or disconnected block, together with
//! `stores_tip`, the last block applied.
//!
//! No secret lives here. Vault Key #1 derives from the seed root at a
//! recorded index whenever a signature is needed.

use std::path::Path;

use bitcoin::{BlockHash, OutPoint, Txid};
use fallible_iterator::FallibleIterator as _;
use heed_types::{Bytes, SerdeBincode};
use sneed::{DatabaseUnique, Env, RoTxn, RwTxn, UnitKey, env};

use crate::wallet::{error::Lmdb, lmdb, vault_store};

const DB_DIR_NAME: &str = "tapscript.mdb";
/// Bump when a table's encoding changes.
const DB_VERSION: u32 = 1;

/// What the vault and tapscript stores' tracked outputs share: where the
/// output is and what the chain has said about it so far.
pub(crate) trait Tracked {
    fn outpoint(&self) -> OutPoint;

    /// The record's `confirmed_height`, `spent_by` and `spent_height`.
    fn chain_state(&mut self) -> (&mut Option<u32>, &mut Option<Txid>, &mut Option<u32>);
}

/// A table of tracked outputs, keyed by outpoint.
pub(crate) type OutputsTable<T> = DatabaseUnique<SerdeBincode<OutPoint>, SerdeBincode<T>>;

/// Every output in `table`.
pub(crate) fn outputs_in<T>(
    table: &OutputsTable<T>,
    rotxn: &RoTxn<'_, heed::AnyTls>,
) -> Result<Vec<T>, Lmdb>
where
    T: serde::de::DeserializeOwned + 'static,
{
    table
        .iter(rotxn)
        .map_err(Lmdb::db)?
        .map(|(_, output)| Ok(output))
        .collect()
        .map_err(Lmdb::db)
}

pub(crate) fn put_output<T>(
    table: &OutputsTable<T>,
    rwtxn: &mut RwTxn<'_>,
    output: &T,
) -> Result<(), Lmdb>
where
    T: Tracked + serde::Serialize + 'static,
{
    table
        .put(rwtxn, &output.outpoint(), output)
        .map_err(Lmdb::db)
}

/// Undo block `height` and everything above it in `table` after a reorg:
/// outputs confirmed at or above it become unconfirmed again, and spends
/// confirmed at or above it are unmarked.
pub(crate) fn disconnect_block<T>(
    table: &OutputsTable<T>,
    rwtxn: &mut RwTxn<'_>,
    height: u32,
) -> Result<(), Lmdb>
where
    T: Tracked + serde::Serialize + serde::de::DeserializeOwned + 'static,
{
    for mut output in outputs_in(table, rwtxn)? {
        let (confirmed_height, spent_by, spent_height) = output.chain_state();
        let mut changed = false;
        if confirmed_height.is_some_and(|h| h >= height) {
            *confirmed_height = None;
            changed = true;
        }
        if spent_height.is_some_and(|h| h >= height) {
            *spent_by = None;
            *spent_height = None;
            changed = true;
        }
        if changed {
            put_output(table, rwtxn, &output)?;
        }
    }
    Ok(())
}

/// Vault parameters (no secret) and tracked vault / trigger outputs. `config`
/// is the current vault; `configs` holds every vault configured, keyed by its
/// scriptPubKey, so deposits to an older vault are still tracked.
#[derive(Clone)]
pub(crate) struct VaultTables {
    pub config: DatabaseUnique<UnitKey, SerdeBincode<vault_store::VaultParams>>,
    pub configs: DatabaseUnique<Bytes, SerdeBincode<vault_store::VaultParams>>,
    pub outputs: OutputsTable<vault_store::TrackedOutput>,
    /// The withdrawal of each trigger this wallet queued, by trigger txid: the
    /// target scriptPubKey and value, which the chain does not reveal.
    pub pending_triggers: DatabaseUnique<SerdeBincode<Txid>, SerdeBincode<(Vec<u8>, u64)>>,
}

impl VaultTables {
    const NUM_DBS: u32 = 4;

    fn new(env: &Env, rwtxn: &mut RwTxn) -> Result<Self, env::error::CreateDb> {
        Ok(Self {
            config: DatabaseUnique::create(env, rwtxn, "vault_config")?,
            configs: DatabaseUnique::create(env, rwtxn, "vault_configs")?,
            outputs: DatabaseUnique::create(env, rwtxn, "vault_outputs")?,
            pending_triggers: DatabaseUnique::create(env, rwtxn, "vault_pending_triggers")?,
        })
    }
}

#[derive(Clone)]
pub(crate) struct TapscriptDbs {
    env: Env,
    pub vault: VaultTables,
    /// The last block applied to the vault store, and its height. It follows
    /// the chain by this cursor rather than by the BDK wallet's tip.
    pub stores_tip: DatabaseUnique<UnitKey, SerdeBincode<(BlockHash, u32)>>,
}

impl TapscriptDbs {
    const NUM_DBS: u32 = VaultTables::NUM_DBS + 1;

    pub(crate) fn new(data_dir: &Path) -> Result<Self, lmdb::OpenEnvError> {
        let env = lmdb::open_env(data_dir, DB_DIR_NAME, DB_VERSION, Self::NUM_DBS)?;
        let mut rwtxn = env.write_txn()?;
        let vault = VaultTables::new(&env, &mut rwtxn)?;
        let stores_tip = DatabaseUnique::create(&env, &mut rwtxn, "stores_tip")?;
        let () = rwtxn.commit()?;
        Ok(Self {
            env,
            vault,
            stores_tip,
        })
    }

    pub(crate) fn read_txn(&self) -> Result<RoTxn<'_, heed::WithTls>, env::error::ReadTxn> {
        self.env.read_txn()
    }

    pub(crate) fn write_txn(&self) -> Result<RwTxn<'_>, env::error::WriteTxn> {
        self.env.write_txn()
    }

    /// Start watching `output` in `table`; a no-op if it is already tracked.
    pub(crate) fn track<T>(&self, table: &OutputsTable<T>, output: &T) -> Result<(), Lmdb>
    where
        T: Tracked + serde::Serialize + 'static,
    {
        let mut rwtxn = self.write_txn()?;
        let tracked = table
            .contains_key(&rwtxn, &output.outpoint())
            .map_err(Lmdb::db)?;
        if !tracked {
            put_output(table, &mut rwtxn, output)?;
        }
        rwtxn.commit()?;
        Ok(())
    }
}
