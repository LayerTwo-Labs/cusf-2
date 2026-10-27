//! Opening the wallet's LMDB environments (`p2qh_dbs`, `tapscript_dbs`) the
//! way the validator opens its own: a directory per environment under the
//! wallet data dir, with a schema-version marker file. Unlike the validator's
//! chain state, wallet state is not chain-derivable, so an unknown version is
//! refused rather than deleted.

use std::path::{Path, PathBuf};

use sneed::{Env, env};
use thiserror::Error;

const DB_VERSION_FILE: &str = "db_version";

/// These environments hold at most a few thousand small records; the map is
/// reserved address space, not memory.
const DB_MAP_SIZE: usize = 1024 * 1024 * 1024;

#[derive(Debug, Error, transitive::Transitive)]
#[expect(clippy::duplicated_attributes)]
#[transitive(
    from(env::error::CreateDb, env::Error),
    from(env::error::OpenEnv, env::Error),
    from(env::error::WriteTxn, env::Error)
)]
pub enum OpenEnvError {
    #[error(transparent)]
    CommitWriteTxn(#[from] sneed::rwtxn::error::Commit),
    #[error("Error creating directory (`{path}`)")]
    CreateDirectory {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error(transparent)]
    Env(#[from] env::Error),
    #[error(
        "Wallet database at `{path}` has schema version {found} but this enforcer \
         requires version {required}; it cannot be migrated automatically"
    )]
    IncompatibleSchema {
        path: PathBuf,
        found: u32,
        required: u32,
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

/// Check or stamp the schema-version marker for `db_dir`.
fn check_or_stamp_db_version(db_dir: &Path, required: u32) -> Result<(), OpenEnvError> {
    let version_path = db_dir.join(DB_VERSION_FILE);
    let has_existing_db = db_dir.join("data.mdb").exists();
    let found: Option<u32> = match std::fs::read_to_string(&version_path) {
        Ok(contents) => contents.trim().parse().ok(),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => {
            return Err(OpenEnvError::ReadVersion {
                path: version_path,
                source: err,
            });
        }
    };
    match found {
        Some(version) if version == required => Ok(()),
        Some(version) => Err(OpenEnvError::IncompatibleSchema {
            path: db_dir.to_owned(),
            found: version,
            required,
        }),
        None if has_existing_db => Err(OpenEnvError::IncompatibleSchema {
            path: db_dir.to_owned(),
            found: 0,
            required,
        }),
        None => std::fs::write(&version_path, format!("{required}\n")).map_err(|err| {
            OpenEnvError::WriteVersion {
                path: version_path,
                source: err,
            }
        }),
    }
}

/// Open (creating if needed) the environment at `data_dir/<dir_name>`.
pub(crate) fn open_env(
    data_dir: &Path,
    dir_name: &str,
    version: u32,
    max_dbs: u32,
) -> Result<Env, OpenEnvError> {
    let db_dir = data_dir.join(dir_name);
    if let Err(err) = std::fs::create_dir_all(&db_dir) {
        return Err(OpenEnvError::CreateDirectory {
            path: db_dir,
            source: err,
        });
    }
    let () = check_or_stamp_db_version(&db_dir, version)?;
    let mut env_opts = env::OpenOptions::new();
    let _: &mut env::OpenOptions = env_opts.max_dbs(max_dbs).map_size(DB_MAP_SIZE);
    let env = unsafe { Env::open(&env_opts, &db_dir) }?;
    tracing::info!("Opened wallet DB {}", db_dir.display());
    Ok(env)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_dir_is_stamped_and_reopens() {
        let dir = temp_dir::TempDir::new().unwrap();
        let env = open_env(dir.path(), "x.mdb", 3, 2).unwrap();
        let marker = dir.path().join("x.mdb").join(DB_VERSION_FILE);
        assert_eq!(std::fs::read_to_string(marker).unwrap().trim(), "3");
        drop(env);
        assert!(open_env(dir.path(), "x.mdb", 3, 2).is_ok());
    }

    #[test]
    fn other_versions_are_refused() {
        let dir = temp_dir::TempDir::new().unwrap();
        let db_dir = dir.path().join("x.mdb");
        std::fs::create_dir_all(&db_dir).unwrap();
        std::fs::write(db_dir.join("data.mdb"), b"stale").unwrap();
        assert!(matches!(
            open_env(dir.path(), "x.mdb", 1, 2),
            Err(OpenEnvError::IncompatibleSchema { found: 0, .. })
        ));
        std::fs::write(db_dir.join(DB_VERSION_FILE), b"2\n").unwrap();
        assert!(matches!(
            open_env(dir.path(), "x.mdb", 1, 2),
            Err(OpenEnvError::IncompatibleSchema { found: 2, .. })
        ));
    }
}
