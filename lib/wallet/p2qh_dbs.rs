//! The wallet's P2QH key records, in LMDB (`p2qh.mdb` in the wallet data
//! dir). No secret lives here: every key's entropy derives from the seed root
//! held in memory while the wallet is unlocked, and the tables keep only a
//! fingerprint of that root plus each record's public parts.

use std::path::Path;

use heed_types::{Bytes, SerdeBincode};
use sneed::{DatabaseUnique, Env, RoTxn, RwTxn, UnitKey, env};

use crate::wallet::{lmdb, p2qh_store::P2qhAddressRecord};

const DB_DIR_NAME: &str = "p2qh.mdb";
/// Bump when a table's encoding changes.
const DB_VERSION: u32 = 1;

/// Store-wide metadata.
#[derive(Clone, Debug, Default, serde::Deserialize, Eq, PartialEq, serde::Serialize)]
pub(crate) struct P2qhMeta {
    /// Fingerprint of the root the derived records came from (never the root).
    pub root_fingerprint: Option<String>,
    /// The root's keys have been recovered from the chain, or it was generated
    /// here and had none to recover.
    pub recovered: bool,
}

/// `records` is keyed by insertion id (records are never deleted, so the next
/// id is the table length); `by_spk` indexes them by scriptPubKey.
#[derive(Clone)]
pub(crate) struct P2qhDbs {
    env: Env,
    pub meta: DatabaseUnique<UnitKey, SerdeBincode<P2qhMeta>>,
    pub records: DatabaseUnique<SerdeBincode<u32>, SerdeBincode<P2qhAddressRecord>>,
    pub by_spk: DatabaseUnique<Bytes, SerdeBincode<u32>>,
}

impl P2qhDbs {
    const NUM_DBS: u32 = 3;

    pub(crate) fn new(data_dir: &Path) -> Result<Self, lmdb::OpenEnvError> {
        let env = lmdb::open_env(data_dir, DB_DIR_NAME, DB_VERSION, Self::NUM_DBS)?;
        let mut rwtxn = env.write_txn()?;
        let meta = DatabaseUnique::create(&env, &mut rwtxn, "meta")?;
        let records = DatabaseUnique::create(&env, &mut rwtxn, "records")?;
        let by_spk = DatabaseUnique::create(&env, &mut rwtxn, "by_spk")?;
        let () = rwtxn.commit()?;
        Ok(Self {
            env,
            meta,
            records,
            by_spk,
        })
    }

    pub(crate) fn read_txn(&self) -> Result<RoTxn<'_, heed::WithTls>, env::error::ReadTxn> {
        self.env.read_txn()
    }

    pub(crate) fn write_txn(&self) -> Result<RwTxn<'_>, env::error::WriteTxn> {
        self.env.write_txn()
    }
}
