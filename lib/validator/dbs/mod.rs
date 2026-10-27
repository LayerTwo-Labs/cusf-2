//! The validator's LMDB databases.

use std::path::{Path, PathBuf};

use heed_types::SerdeBincode;
use sneed::{DatabaseUnique, Env, RoTxn, RwTxn, UnitKey, env, rwtxn};
use thiserror::Error;
use transitive::Transitive;

use crate::validator::rule_params::RuleParams;

mod block_hashes;
pub(in crate::validator) mod diff;
mod p2qh_utxos;

pub use self::block_hashes::{BlockHashDbs, error as block_hash_dbs_error};

/// On-disk schema version of the validator databases.
///
/// Bump this whenever the set of tables (or their encodings) changes.
/// Databases with any other version are incompatible; since the enforcer
/// state is fully chain-derivable, the fix is deleting the datadir and
/// resyncing.
const DB_VERSION: u32 = 1;

/// Name of the schema-version marker file inside the datadir.
const DB_VERSION_FILE: &str = "db_version";

#[derive(Debug, Error, Transitive)]
#[expect(clippy::duplicated_attributes)]
#[transitive(
    from(env::error::CreateDb, env::Error),
    from(env::error::OpenEnv, env::Error),
    from(env::error::WriteTxn, env::Error)
)]
pub enum CreateDbsError {
    #[error(transparent)]
    CommitWriteTxn(#[from] rwtxn::error::Commit),
    #[error("Error creating directory (`{path}`)")]
    CreateDirectory {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error(transparent)]
    Env(#[from] env::Error),
    #[error(
        "Validator database at `{path}` has schema version {found} but this \
         enforcer requires version {DB_VERSION}. Delete the datadir and \
         resync (the enforcer state is rebuilt from the chain)."
    )]
    IncompatibleSchema { path: PathBuf, found: u32 },
    #[error(
        "Validator database at `{path}` has no schema version marker. Delete \
         the datadir and resync (the enforcer state is rebuilt from the chain)."
    )]
    MissingSchemaVersion { path: PathBuf },
    #[error(transparent)]
    RuleParamsDb(#[from] sneed::db::Error),
    #[error(
        "this data dir holds a chain synced without recording the BIP360+ rule \
         parameters, so not under these rules; sync into a fresh data dir."
    )]
    RuleParamsMissing,
    #[error(
        "this data dir was synced with activation height {stored_activation_height} \
         and replay-protection lock time {stored_lock_time:?}, not \
         {activation_height} and {lock_time:?}; blocks it already judged would not be \
         judged again. Pass the same parameters, or sync into a fresh data dir."
    )]
    RuleParamsMismatch {
        stored_activation_height: u32,
        stored_lock_time: Option<u32>,
        activation_height: u32,
        lock_time: Option<u32>,
    },
    #[error("Error reading database version file (`{path}`)")]
    ReadVersion {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("Error writing database version file (`{path}`)")]
    WriteVersion {
        path: PathBuf,
        source: std::io::Error,
    },
}

/// Check or stamp the schema-version marker for a database directory.
///
/// * Fresh directory (no LMDB data file): stamp [`DB_VERSION`].
/// * Existing database with a matching marker: ok.
/// * Existing database with a missing or different marker: incompatible —
///   the caller must delete the datadir and resync.
fn check_or_stamp_db_version(db_dir: &Path) -> Result<(), CreateDbsError> {
    let version_path = db_dir.join(DB_VERSION_FILE);
    let has_existing_db = db_dir.join("data.mdb").exists();
    let found: Option<u32> = match std::fs::read_to_string(&version_path) {
        Ok(contents) => contents.trim().parse().ok(),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => {
            return Err(CreateDbsError::ReadVersion {
                path: version_path,
                source: err,
            });
        }
    };
    match found {
        Some(version) if version == DB_VERSION => Ok(()),
        Some(version) => Err(CreateDbsError::IncompatibleSchema {
            path: db_dir.to_owned(),
            found: version,
        }),
        None if has_existing_db => Err(CreateDbsError::MissingSchemaVersion {
            path: db_dir.to_owned(),
        }),
        None => std::fs::write(&version_path, format!("{DB_VERSION}\n")).map_err(|err| {
            CreateDbsError::WriteVersion {
                path: version_path,
                source: err,
            }
        }),
    }
}

#[derive(Clone)]
pub(super) struct Dbs {
    env: Env,
    pub block_hashes: BlockHashDbs,
    /// Tip that the enforcer is synced to
    pub current_chain_tip: DatabaseUnique<UnitKey, SerdeBincode<bitcoin::BlockHash>>,
    /// Unspent P2QH outputs, providing prevouts for validating P2QH spends
    /// (which reference outputs the block-only `connect_block` does not carry).
    pub p2qh_utxos: p2qh_utxos::P2qhUtxoDbs,
    /// The activation height and replay-protection lock time the data dir
    /// was synced under.
    rule_params: DatabaseUnique<UnitKey, SerdeBincode<(u32, Option<u32>)>>,
}

impl Dbs {
    /// Block hashes, the current chain tip, the P2QH UTXO set, the set of
    /// P2QH scriptPubKeys ever seen, and the rule parameters.
    const NUM_DBS: u32 = BlockHashDbs::NUM_DBS + 1 + 2 + 1;

    pub fn new(data_dir: &Path, network: bitcoin::Network) -> Result<Self, CreateDbsError> {
        let db_dir = data_dir.join(format!("{network}.mdb"));
        if let Err(err) = std::fs::create_dir_all(&db_dir) {
            let err = CreateDbsError::CreateDirectory {
                path: db_dir,
                source: err,
            };
            return Err(err);
        }
        let () = check_or_stamp_db_version(&db_dir)?;
        let env = {
            // 1 GB
            const GB: usize = 1024 * 1024 * 1024;
            // 10 GB
            const DB_MAP_SIZE: usize = 10 * GB;
            let mut env_opts = env::OpenOptions::new();
            let _: &mut env::OpenOptions = env_opts.max_dbs(Self::NUM_DBS).map_size(DB_MAP_SIZE);
            unsafe { Env::open(&env_opts, &db_dir) }?
        };
        let mut rwtxn = env.write_txn()?;
        let block_hashes = BlockHashDbs::new(&env, &mut rwtxn)?;
        let current_chain_tip = DatabaseUnique::create(&env, &mut rwtxn, "current_chain_tip")?;
        let p2qh_utxos = p2qh_utxos::P2qhUtxoDbs::new(&env, &mut rwtxn)?;
        let rule_params = DatabaseUnique::create(&env, &mut rwtxn, "rule_params")?;
        let () = rwtxn.commit()?;

        tracing::info!("Created validator DBs in {}", db_dir.display());
        Ok(Self {
            env,
            block_hashes,
            current_chain_tip,
            p2qh_utxos,
            rule_params,
        })
    }

    /// Stamp `params` on a fresh data dir, or refuse one synced under other
    /// parameters, or under none (a chain synced without these rules): the
    /// blocks it already accepted or rejected would never be judged again.
    pub fn check_or_stamp_rule_params(&self, params: RuleParams) -> Result<(), CreateDbsError> {
        let wanted = (params.activation_height, params.replay_protection_lock_time);
        let mut rwtxn = self.env.write_txn()?;
        match self
            .rule_params
            .try_get(&rwtxn, &())
            .map_err(sneed::db::Error::from)?
        {
            Some(stored) if stored == wanted => Ok(()),
            Some((stored_activation_height, stored_lock_time)) => {
                Err(CreateDbsError::RuleParamsMismatch {
                    stored_activation_height,
                    stored_lock_time,
                    activation_height: wanted.0,
                    lock_time: wanted.1,
                })
            }
            None if self
                .current_chain_tip
                .try_get(&rwtxn, &())
                .map_err(sneed::db::Error::from)?
                .is_some() =>
            {
                Err(CreateDbsError::RuleParamsMissing)
            }
            None => {
                self.rule_params
                    .put(&mut rwtxn, &(), &wanted)
                    .map_err(sneed::db::Error::from)?;
                rwtxn.commit()?;
                Ok(())
            }
        }
    }

    pub fn read_txn(&self) -> Result<RoTxn<'_, heed::WithTls>, env::error::ReadTxn> {
        self.env.read_txn()
    }

    pub fn nested_write_txn<'p>(
        &'p self,
        parent: &'p mut RwTxn<'_>,
    ) -> Result<RwTxn<'p>, env::error::NestedWriteTxn> {
        self.env.nested_write_txn(parent)
    }

    pub fn write_txn(&self) -> Result<RwTxn<'_>, env::error::WriteTxn> {
        self.env.write_txn()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_datadir_is_stamped_with_current_version() {
        let dir = temp_dir::TempDir::new().unwrap();
        let dbs = Dbs::new(dir.path(), bitcoin::Network::Regtest);
        assert!(dbs.is_ok());
        let marker = dir.path().join("regtest.mdb").join(DB_VERSION_FILE);
        let contents = std::fs::read_to_string(marker).unwrap();
        assert_eq!(contents.trim(), DB_VERSION.to_string());
        // Re-opening succeeds against the stamped marker.
        drop(dbs);
        assert!(Dbs::new(dir.path(), bitcoin::Network::Regtest).is_ok());
    }

    /// A data dir remembers the rule parameters it was synced under.
    #[test]
    fn rule_params_are_stamped_and_checked() {
        let dir = temp_dir::TempDir::new().unwrap();
        let dbs = Dbs::new(dir.path(), bitcoin::Network::Regtest).unwrap();
        let params = RuleParams::active_from(100);
        dbs.check_or_stamp_rule_params(params).unwrap();
        dbs.check_or_stamp_rule_params(params).unwrap();
        assert!(matches!(
            dbs.check_or_stamp_rule_params(RuleParams::active_from(0)),
            Err(CreateDbsError::RuleParamsMismatch {
                stored_activation_height: 100,
                activation_height: 0,
                ..
            })
        ));
    }

    /// A data dir holding a chain but no rule parameters was synced by
    /// something that did not apply these rules; it is refused, not stamped.
    #[test]
    fn a_chain_without_rule_params_is_refused() {
        let dir = temp_dir::TempDir::new().unwrap();
        let dbs = Dbs::new(dir.path(), bitcoin::Network::Regtest).unwrap();
        let mut rwtxn = dbs.write_txn().unwrap();
        dbs.current_chain_tip
            .put(
                &mut rwtxn,
                &(),
                &<bitcoin::BlockHash as bitcoin::hashes::Hash>::all_zeros(),
            )
            .unwrap();
        rwtxn.commit().unwrap();
        assert!(matches!(
            dbs.check_or_stamp_rule_params(RuleParams::active_from(100)),
            Err(CreateDbsError::RuleParamsMissing)
        ));
    }

    #[test]
    fn unversioned_existing_database_is_rejected() {
        let dir = temp_dir::TempDir::new().unwrap();
        let db_dir = dir.path().join("regtest.mdb");
        std::fs::create_dir_all(&db_dir).unwrap();
        std::fs::write(db_dir.join("data.mdb"), b"stale").unwrap();
        let Err(err) = Dbs::new(dir.path(), bitcoin::Network::Regtest) else {
            panic!("expected MissingSchemaVersion error");
        };
        assert!(
            matches!(err, CreateDbsError::MissingSchemaVersion { .. }),
            "expected MissingSchemaVersion, got: {err}"
        );
    }

    #[test]
    fn other_version_marker_is_rejected() {
        let dir = temp_dir::TempDir::new().unwrap();
        let db_dir = dir.path().join("regtest.mdb");
        std::fs::create_dir_all(&db_dir).unwrap();
        std::fs::write(db_dir.join(DB_VERSION_FILE), b"2\n").unwrap();
        let Err(err) = Dbs::new(dir.path(), bitcoin::Network::Regtest) else {
            panic!("expected IncompatibleSchema error");
        };
        assert!(
            matches!(err, CreateDbsError::IncompatibleSchema { found: 2, .. }),
            "expected IncompatibleSchema, got: {err}"
        );
    }
}
