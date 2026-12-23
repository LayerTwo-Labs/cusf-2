//! Errors of the wallet.

use std::{fmt::Debug, path::PathBuf};

use bdk_esplora::esplora_client;
use bitcoin_jsonrpsee::jsonrpsee::core::client::Error as JsonRpcError;
use connectrpc::error::ErrorCode;
use cusf_enforcer_mempool::cusf_enforcer::CusfEnforcer;
use miette::Diagnostic;
use serde::Deserialize;
use thiserror::Error;

pub use crate::block_producer::error::{
    BitcoinCoreRPC, FinalizeBlockTemplate, InitialBlockTemplate,
};
use crate::{
    proto::{StatusBuilder, ToStatus},
    validator::{self, Validator},
};

/// The gRPC code for a failed `sendrawtransaction`.
///
/// A JSON-RPC error means the node looked at the transaction and refused it,
/// most often as non-standard. Retrying is futile until the node itself is
/// changed, which is what `FailedPrecondition` tells a caller. Anything else is a failure to reach the node at all.
fn broadcast_error_code(err: &JsonRpcError) -> connectrpc::ErrorCode {
    match err {
        JsonRpcError::Call(_) => connectrpc::ErrorCode::FailedPrecondition,
        _ => connectrpc::ErrorCode::Unavailable,
    }
}

#[derive(Clone, Debug, Deserialize, Diagnostic, Error)]
#[diagnostic(
    code(electrum_error),
    help("The error is from the Electrum server. Check the message for more details.")
)]
#[error("electrum error `{code}`: `{message}`")]
pub struct Electrum {
    code: i32,
    message: String,
}

impl ToStatus for Electrum {
    fn builder(&self) -> StatusBuilder<'_> {
        StatusBuilder::new(self).code(match self.code {
            // https://github.com/bitcoin/bitcoin/blob/e8f72aefd20049eac81b150e7f0d33709acd18ed/src/common/messages.cpp
            -25 => connectrpc::ErrorCode::InvalidArgument,
            _ => connectrpc::ErrorCode::Unknown,
        })
    }
}

#[derive(Clone, Debug, Deserialize, Diagnostic, Error)]
#[diagnostic(code(esplora_error))]
#[error("esplora error `{code}`: `{message}`")]
pub struct Esplora {
    code: i32,
    message: String,
}

/// Wallet not synced
#[derive(Debug, Diagnostic, Error)]
#[diagnostic(code(wallet_not_synced))]
#[error("enforcer wallet not synced")]
pub struct NotSynced;

impl ToStatus for NotSynced {
    fn builder(&self) -> StatusBuilder<'_> {
        StatusBuilder::new(self)
    }
}

/// Wallet not unlocked
#[derive(Debug, Diagnostic, Error)]
#[diagnostic(code(wallet_not_unlocked))]
#[error("enforcer wallet not unlocked")]
#[help("use the cusf.mainchain.v1.WalletService/UnlockWallet RPC to unlock the wallet")]
pub struct NotUnlocked;

impl ToStatus for NotUnlocked {
    fn builder(&self) -> StatusBuilder<'_> {
        StatusBuilder::new(self)
    }
}

/// Wallet data mismatch. The field is BDK's account of what differs, without
/// which the report cannot say whether the fix is a different data dir or a
/// different build.
#[derive(Debug, Diagnostic, Error)]
#[diagnostic(code(wallet_data_mismatch))]
#[error(
    "enforcer wallet data mismatch, data directory content does not line up \
     with wallet descriptor: {0}"
)]
pub struct DataMismatch(String);

impl ToStatus for DataMismatch {
    fn builder(&self) -> StatusBuilder<'_> {
        StatusBuilder::new(self)
    }
}

/// Errors related to creating/unlocking wallets.
#[derive(Debug, Diagnostic, Error)]
pub enum WalletInitialization {
    #[error("another CreateWallet or UnlockWallet call is in progress, retry later")]
    #[diagnostic(code(wallet_initialization_busy))]
    Busy,
    #[error("wallet password worker failed")]
    #[diagnostic(code(wallet_password_worker_failed))]
    Worker(#[source] tokio::task::JoinError),
    #[error("enforcer wallet already exists (but might not be initialized)")]
    #[diagnostic(code(wallet_already_exists))]
    AlreadyExists,
    #[error("enforcer wallet already unlocked")]
    #[diagnostic(code(wallet_already_unlocked))]
    AlreadyUnlocked,
    /// This means you've been fooling around with different mnemonics and data directories!
    /// Wallet directory probably needs to be wiped.
    #[error(transparent)]
    #[diagnostic(transparent)]
    DataMismatch(#[from] DataMismatch),
    #[error("invalid password for enforcer wallet")]
    #[diagnostic(code(wallet_invalid_password))]
    InvalidPassword,
    #[error("enforcer wallet not found (can be created with CreateWallet RPC)")]
    #[diagnostic(code(wallet_not_found))]
    NotFound,
    // These errors are strictly speaking not related to wallet initialization...
    // The wallet is not synced to the blockchain
    #[error(transparent)]
    #[diagnostic(transparent)]
    NotSynced(#[from] NotSynced),
}

impl ToStatus for WalletInitialization {
    fn builder(&self) -> StatusBuilder<'_> {
        StatusBuilder::new(self).code(match self {
            Self::NotSynced(_) => connectrpc::ErrorCode::FailedPrecondition,
            Self::InvalidPassword => connectrpc::ErrorCode::InvalidArgument,
            Self::DataMismatch(_) => connectrpc::ErrorCode::Internal,
            Self::NotFound => connectrpc::ErrorCode::NotFound,
            Self::AlreadyExists => connectrpc::ErrorCode::AlreadyExists,
            Self::Busy => connectrpc::ErrorCode::Aborted,
            Self::Worker(_) => connectrpc::ErrorCode::Internal,
            Self::AlreadyUnlocked => connectrpc::ErrorCode::AlreadyExists,
        })
    }
}

#[derive(Debug, Diagnostic, Error)]
pub enum WalletSignTransaction {
    #[error(transparent)]
    ExtractTx(#[from] bdk_wallet::bitcoin::psbt::ExtractTxError),
    #[error(transparent)]
    NotUnlocked(#[from] NotUnlocked),
    #[error(transparent)]
    SignerError(#[from] bdk_wallet::signer::SignerError),
    #[error("unable to sign transaction")]
    #[diagnostic(code(unable_to_sign_transaction))]
    UnableToSign,
}

impl ToStatus for WalletSignTransaction {
    fn builder(&self) -> StatusBuilder<'_> {
        match self {
            Self::NotUnlocked(err) => err.builder(),
            Self::SignerError(err) => StatusBuilder::new(err),
            Self::ExtractTx(err) => StatusBuilder::new(err),
            Self::UnableToSign => StatusBuilder::new(self),
        }
    }
}

#[derive(Debug, Diagnostic, Error)]
#[diagnostic(code(bdk_wallet_persist))]
#[error("unable to persist BDK wallet DB `{file_path}`")]
pub struct BdkWalletPersist {
    pub file_path: PathBuf,
    pub source: tokio_rusqlite::Error,
}

#[derive(Debug, Diagnostic, Error)]
pub enum WalletSync {
    #[error(transparent)]
    #[diagnostic(code(bdk_wallet_connect))]
    BdkWalletConnect(#[from] bdk_wallet::chain::local_chain::CannotConnectError),
    #[error(transparent)]
    #[diagnostic(transparent)]
    BdkWalletPersist(#[from] BdkWalletPersist),
    #[error(transparent)]
    #[diagnostic(code(electrum_sync))]
    ElectrumSync(#[from] bdk_electrum::electrum_client::Error),
    #[error(transparent)]
    #[diagnostic(code(esplora_sync))]
    EsploraSync(#[from] Box<bdk_esplora::esplora_client::Error>),
    #[error(transparent)]
    #[diagnostic(code(wallet_not_unlocked))]
    WalletNotUnlocked(#[from] NotUnlocked),
}

#[derive(Debug, Diagnostic, Error)]
#[error("failed to parse mnemonic")]
#[repr(transparent)]
pub struct ParseMnemonic(#[from] bdk_wallet::bip39::Error);

impl ToStatus for ParseMnemonic {
    fn builder(&self) -> StatusBuilder<'_> {
        StatusBuilder::new(self)
    }
}

/// Persisting the seed of a newly created wallet.
#[derive(Debug, Diagnostic, Error)]
pub enum InsertSeed {
    #[error("a wallet seed already exists")]
    AlreadyExists,
    #[error("failed to write the seed file")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Diagnostic, Error)]
pub(crate) enum ReadSeedInner {
    #[error("failed to read the seed file")]
    Io(#[source] std::io::Error),
    #[error("unexpected seed IV length ({length})")]
    Iv { length: usize },
    #[error("failed to parse the seed file")]
    Json(#[source] serde_json::Error),
    #[error(transparent)]
    ParseMnemonic(#[from] ParseMnemonic),
}

impl ToStatus for ReadSeedInner {
    fn builder(&self) -> StatusBuilder<'_> {
        match self {
            Self::ParseMnemonic(err) => err.builder(),
            Self::Io(_) | Self::Iv { .. } | Self::Json(_) => StatusBuilder::new(self),
        }
    }
}

#[derive(Debug, Diagnostic, Error)]
#[error("failed to read wallet seed")]
#[repr(transparent)]
pub struct ReadSeed(#[source] ReadSeedInner);

impl<T> From<T> for ReadSeed
where
    ReadSeedInner: From<T>,
{
    fn from(err: T) -> Self {
        Self(err.into())
    }
}

impl ToStatus for ReadSeed {
    fn builder(&self) -> StatusBuilder<'_> {
        StatusBuilder::with_code(self, self.0.builder())
    }
}

#[derive(Debug, Diagnostic, Error)]
#[error("failed to stretch password into AES key")]
#[repr(transparent)]
pub struct StretchPassword(#[from] argon2::Error);

impl ToStatus for StretchPassword {
    fn builder(&self) -> StatusBuilder<'_> {
        StatusBuilder::new(self)
    }
}

#[derive(Debug, Diagnostic, Error)]
pub enum EncryptMnemonic {
    #[error("failed to encrypt mnemonic")]
    Encrypt(#[from] aes_gcm::Error),
    #[error(transparent)]
    StretchPassword(#[from] StretchPassword),
}

impl ToStatus for EncryptMnemonic {
    fn builder(&self) -> StatusBuilder<'_> {
        match self {
            Self::Encrypt(_) => StatusBuilder::new(self),
            Self::StretchPassword(err) => err.builder(),
        }
    }
}

#[derive(Debug, Diagnostic, Error)]
pub enum DecryptMnemonic {
    #[error("failed to decrypt mnemonic")]
    Decrypt(#[from] aes_gcm::Error),
    #[error(transparent)]
    ParseMnemonic(#[from] ParseMnemonic),
    #[error(transparent)]
    StretchPassword(#[from] StretchPassword),
    #[error("failed to convert mnemonic to string")]
    Utf8(#[from] std::string::FromUtf8Error),
}

#[derive(Debug, Diagnostic, Error)]
pub enum UnlockExistingWallet {
    #[error(transparent)]
    InitWalletFromMnemonic(Box<InitWalletFromMnemonic>),
    #[error("wallet is not encrypted")]
    NotEncrypted,
    #[error("failed to install the P2QH root")]
    P2qhRoot(#[source] P2qhStore),
    #[error(transparent)]
    ReadSeed(#[from] ReadSeed),
    #[error(transparent)]
    WalletInitialization(#[from] WalletInitialization),
}

impl From<InitWalletFromMnemonic> for UnlockExistingWallet {
    fn from(err: InitWalletFromMnemonic) -> Self {
        Self::InitWalletFromMnemonic(Box::new(err))
    }
}

impl ToStatus for UnlockExistingWallet {
    fn builder(&self) -> StatusBuilder<'_> {
        match self {
            Self::InitWalletFromMnemonic(err) => err.builder(),
            Self::NotEncrypted => StatusBuilder::new(self),
            Self::P2qhRoot(err) => StatusBuilder::with_code(self, err.builder()),
            Self::ReadSeed(err) => err.builder(),
            Self::WalletInitialization(err) => err.builder(),
        }
    }
}

#[derive(Debug, Diagnostic, Error)]
pub enum InitEsploraClient {
    #[error("failed to build esplora client")]
    BuildEsploraClient(#[source] esplora_client::Error),
    #[error("failed to get esplora height")]
    EsploraClientHeight(#[source] esplora_client::Error),
    #[error(
        "esplora URL must be explicitly provided for {}", 
        if network == &bitcoin::Network::Bitcoin {"mainnet".to_string()} else {network.to_string()}
    )]
    MissingUrl { network: bitcoin::Network },
    #[error(transparent)]
    ParseUrl(#[from] url::ParseError),
}

#[derive(Debug, Diagnostic, Error)]
pub enum InitElectrumClient {
    #[error(
        "electrum server (`{}`) is not on the same chain as the wallet (`{}`)",
        .electrum_block_hash,
        .wallet_chain_hash
    )]
    ChainMismatch {
        electrum_block_hash: bitcoin::BlockHash,
        wallet_chain_hash: bitcoin::blockdata::constants::ChainHash,
    },
    #[error("failed to create electrum client")]
    CreateElectrumClient(#[source] bdk_electrum::electrum_client::Error),
    #[error("failed to get initial block header")]
    GetInitialBlockHeader(#[source] bdk_electrum::electrum_client::Error),
    #[error("electrum host and port must be explicitly provided for {network}")]
    MissingHostPort { network: bitcoin::Network },
}

impl InitElectrumClient {
    /// Whether the error is expected to clear up once electrs is reachable
    /// (vs. a config / wrong-chain error that retrying will never fix).
    fn is_transient(&self) -> bool {
        matches!(
            self,
            Self::CreateElectrumClient(_) | Self::GetInitialBlockHeader(_)
        )
    }
}

impl InitEsploraClient {
    /// Whether the error is expected to clear up once the esplora server is
    /// reachable (vs. a config error that retrying will never fix).
    fn is_transient(&self) -> bool {
        matches!(self, Self::EsploraClientHeight(_))
    }
}

#[derive(Debug, Diagnostic, Error)]
pub enum InitChainSourceClient {
    #[error("failed to initialize electrum client")]
    Electrum(#[from] InitElectrumClient),
    #[error("failed to initialize esplora client")]
    Esplora(#[from] InitEsploraClient),
}

impl InitChainSourceClient {
    /// A transient error means the sync backend isn't reachable yet (e.g. electrs
    /// still starting up) and the connection should be retried.
    pub(crate) fn is_transient(&self) -> bool {
        match self {
            Self::Electrum(err) => err.is_transient(),
            Self::Esplora(err) => err.is_transient(),
        }
    }
}

type Persistence = <crate::wallet::Persistence as bdk_wallet::AsyncWalletPersister>::Error;

#[derive(Debug, Diagnostic, Error)]
pub enum InitWalletFromMnemonic {
    #[error("failed to create wallet")]
    CreateWallet(#[source] Box<bdk_wallet::CreateWithPersistError<Persistence>>),
    #[diagnostic(transparent)]
    #[error("wallet data mismatch (wipe your data directory and try again)")]
    DataMismatch(#[source] DataMismatch),
    #[error("failed to derive wallet keys")]
    DeriveKeys(#[from] bitcoin::bip32::Error),
    #[error("invalid wallet descriptor")]
    Descriptor(#[from] bdk_wallet::descriptor::DescriptorError),
    #[error("failed to load wallet")]
    LoadWallet(#[source] Box<bdk_wallet::LoadWithPersistError<Persistence>>),
}

impl From<bdk_wallet::CreateWithPersistError<Persistence>> for InitWalletFromMnemonic {
    fn from(err: bdk_wallet::CreateWithPersistError<Persistence>) -> Self {
        Self::CreateWallet(Box::new(err))
    }
}

impl From<bdk_wallet::LoadWithPersistError<Persistence>> for InitWalletFromMnemonic {
    fn from(err: bdk_wallet::LoadWithPersistError<Persistence>) -> Self {
        // Matched on the variant, not the rendered message: BDK has no one
        // phrase common to its mismatches, so a substring test recognizes
        // none of them.
        match &err {
            bdk_wallet::LoadWithPersistError::InvalidChangeSet(
                bdk_wallet::LoadError::Mismatch(mismatch),
            ) => Self::DataMismatch(DataMismatch(mismatch.to_string())),
            _ => Self::LoadWallet(Box::new(err)),
        }
    }
}

impl ToStatus for InitWalletFromMnemonic {
    fn builder(&self) -> StatusBuilder<'_> {
        match self {
            Self::DataMismatch(source) => StatusBuilder::with_code(self, source.builder()),
            Self::CreateWallet(_)
            | Self::DeriveKeys(_)
            | Self::Descriptor(_)
            | Self::LoadWallet(_) => StatusBuilder::new(self),
        }
    }
}

#[derive(Debug, Diagnostic, Error)]
pub enum CreateNewWallet<RngError>
where
    RngError: std::error::Error + 'static,
{
    #[error(transparent)]
    EncryptMnemonic(#[from] EncryptMnemonic),
    #[error("failed to fetch the node tip for the wallet birthday")]
    FetchBirthdayHeight(#[source] BitcoinCoreRPC),
    #[error("failed to generate mnemonic")]
    GenerateMnemonic(#[from] bdk_wallet::bip39::Error),
    #[error(transparent)]
    InitFromMnemonic(Box<InitWalletFromMnemonic>),
    #[error("failed to persist wallet seed")]
    InsertSeed(#[source] InsertSeed),
    #[error("failed to install the P2QH root")]
    P2qhRoot(#[source] P2qhStore),
    #[error(transparent)]
    ReadSeed(#[from] ReadSeed),
    #[error("RNG error")]
    Rng(#[source] RngError),
    #[error("rusqlite error")]
    Rusqlite(#[from] rusqlite::Error),
    #[error(transparent)]
    WalletInitialization(#[from] WalletInitialization),
}

impl<RngError> From<InsertSeed> for CreateNewWallet<RngError>
where
    RngError: std::error::Error + 'static,
{
    fn from(err: InsertSeed) -> Self {
        // Preserve the `AlreadyExists` gRPC status: a second CreateWallet call
        // must still report that a wallet is already there, not an opaque
        // DB error.
        match err {
            InsertSeed::AlreadyExists => {
                Self::WalletInitialization(WalletInitialization::AlreadyExists)
            }
            err => Self::InsertSeed(err),
        }
    }
}

impl<RngError> From<InitWalletFromMnemonic> for CreateNewWallet<RngError>
where
    RngError: std::error::Error + 'static,
{
    fn from(err: InitWalletFromMnemonic) -> Self {
        Self::InitFromMnemonic(Box::new(err))
    }
}

impl<RngError> ToStatus for CreateNewWallet<RngError>
where
    RngError: std::error::Error + 'static,
{
    fn builder(&self) -> StatusBuilder<'_> {
        match self {
            Self::EncryptMnemonic(err) => err.builder(),
            Self::FetchBirthdayHeight(err) => err.builder(),
            Self::GenerateMnemonic(_) => StatusBuilder::new(self),
            Self::InitFromMnemonic(err) => err.builder(),
            // `AlreadyExists` never lands here: `From<InsertSeed>` maps it to
            // `WalletInitialization`, keeping its status code.
            Self::InsertSeed(_) => StatusBuilder::new(self),
            Self::P2qhRoot(err) => StatusBuilder::with_code(self, err.builder()),
            Self::ReadSeed(err) => err.builder(),
            Self::Rng(_) => StatusBuilder::new(self),
            Self::Rusqlite(_) => StatusBuilder::new(self),
            Self::WalletInitialization(err) => err.builder(),
        }
    }
}

#[derive(Debug, Diagnostic, Error)]
pub enum InitWallet {
    #[error("failed to create the node client for UTXO set scans")]
    CreateScanClient(#[source] crate::rpc_client::Error),
    #[error(transparent)]
    InitChainSourceClient(#[from] InitChainSourceClient),
    // `#[source]`: a bare `Box<_>` is not a source to thiserror, and without
    // it the report says initialization failed and not a word of why.
    #[error("failed to initialize wallet from mnemonic")]
    InitFromMnemonic(#[source] Box<InitWalletFromMnemonic>),
    #[error("no signet challenge found")]
    NoSignetChallengeFound,
    #[error("failed to open connection to wallet DB")]
    OpenConnection(#[source] tokio_rusqlite::Error),
    #[error("failed to open a wallet database")]
    OpenLmdb(#[from] crate::wallet::lmdb::OpenEnvError),
    #[error("failed to install the P2QH root")]
    P2qhRoot(#[source] P2qhStore),
    #[error(transparent)]
    ParseNetwork(#[from] bitcoin::network::ParseNetworkError),
    #[error(transparent)]
    ReadSeed(#[from] ReadSeed),
}

impl From<InitWalletFromMnemonic> for InitWallet {
    fn from(err: InitWalletFromMnemonic) -> Self {
        Self::InitFromMnemonic(Box::new(err))
    }
}

#[derive(Debug, Diagnostic, Error)]
#[non_exhaustive]
pub enum ChainSourceClient {
    #[error("electrum client error")]
    Electrum(#[from] bdk_electrum::electrum_client::Error),
    #[error("esplora client error")]
    Esplora(#[from] bdk_esplora::esplora_client::Error),
}

pub mod full_scan {
    use miette::Diagnostic;
    use thiserror::Error;

    use crate::{
        proto::{StatusBuilder, ToStatus},
        wallet::{
            WalletSyncSource,
            error::{ChainSourceClient, NotUnlocked, SqliteError},
        },
    };

    #[derive(Debug, Diagnostic, Error)]
    pub enum Error {
        #[error(transparent)]
        CannotConnect(#[from] bdk_wallet::chain::local_chain::CannotConnectError),
        #[error(transparent)]
        ChainSourceClient(#[from] ChainSourceClient),
        #[error("unable to create checkpoint from headers{}", .last_successful_header.as_ref().map_or(String::new(), |cp| format!(", last successful header at height {}", cp.height())))]
        #[diagnostic(code(create_checkpoint_from_headers))]
        CreateCheckPointFromHeaders {
            last_successful_header: Option<bdk_chain::CheckPoint>,
        },
        #[error("no chain source client available for a full scan (sync source: {:?})", .sync_source)]
        #[diagnostic(code(invalid_sync_source))]
        InvalidSyncSource { sync_source: WalletSyncSource },
        #[error(transparent)]
        ListHeaders(#[from] crate::validator::ListHeadersError),
        #[error("no mainchain tip: the validator has not synced a chain tip yet")]
        #[diagnostic(code(no_mainchain_tip))]
        NoMainchainTip,
        #[error("unable to persist wallet post scan")]
        PersistWallet(#[source] SqliteError),
        #[error("a wallet full scan is already in progress")]
        #[diagnostic(code(full_scan_in_progress))]
        ScanInProgress,
        #[error(transparent)]
        TryGetMainchainTip(#[from] crate::validator::TryGetMainchainTipError),
        #[error(transparent)]
        WalletNotUnlocked(#[from] NotUnlocked),
    }

    impl ToStatus for Error {
        fn builder(&self) -> StatusBuilder<'_> {
            match self {
                Self::WalletNotUnlocked(err) => err.builder(),
                Self::InvalidSyncSource { .. } | Self::NoMainchainTip => {
                    StatusBuilder::new(self).code(connectrpc::ErrorCode::FailedPrecondition)
                }
                // A concurrency conflict rather than a bad request: the same
                // call succeeds once the running scan finishes.
                Self::ScanInProgress => {
                    StatusBuilder::new(self).code(connectrpc::ErrorCode::Aborted)
                }
                Self::TryGetMainchainTip(err) => err.builder(),
                Self::ChainSourceClient(err) => {
                    StatusBuilder::new(err).code(connectrpc::ErrorCode::Unavailable)
                }
                Self::ListHeaders(err) => {
                    StatusBuilder::new(err).code(connectrpc::ErrorCode::Internal)
                }
                Self::CannotConnect(err) => {
                    StatusBuilder::new(err).code(connectrpc::ErrorCode::Internal)
                }
                Self::CreateCheckPointFromHeaders { .. } | Self::PersistWallet(_) => {
                    StatusBuilder::new(self).code(connectrpc::ErrorCode::Internal)
                }
            }
        }
    }
}

pub use self::full_scan::Error as FullScan;

/// Applying an unconfirmed transaction to the wallet and persisting it
#[derive(Debug, Diagnostic, Error)]
pub enum ApplyUnconfirmedTx {
    #[error(transparent)]
    NotUnlocked(#[from] NotUnlocked),
    #[error("failed to persist wallet after applying unconfirmed tx")]
    Persist(#[from] Persistence),
}

impl ToStatus for ApplyUnconfirmedTx {
    fn builder(&self) -> StatusBuilder<'_> {
        match self {
            Self::NotUnlocked(err) => err.builder(),
            Self::Persist(err) => StatusBuilder::new(err),
        }
    }
}

#[derive(Debug, Error)]
pub enum SqliteError {
    #[error(transparent)]
    Rusqlite(#[from] rusqlite::Error),
    #[error(transparent)]
    TokioRusqlite(#[from] tokio_rusqlite::Error),
}

#[derive(Debug, Diagnostic, Error)]
pub(in crate::wallet) enum HandleConnectBlockInner {
    #[error("rusqlite error")]
    Sqlite(#[from] SqliteError),
    #[error(transparent)]
    WalletNotUnlocked(#[from] NotUnlocked),
}

impl From<tokio_rusqlite::Error> for HandleConnectBlockInner {
    fn from(error: tokio_rusqlite::Error) -> Self {
        Self::Sqlite(SqliteError::TokioRusqlite(error))
    }
}

impl From<rusqlite::Error> for HandleConnectBlockInner {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(SqliteError::Rusqlite(error))
    }
}

#[derive(Debug, Diagnostic, Error)]
#[error(transparent)]
#[repr(transparent)]
pub struct HandleConnectBlock(HandleConnectBlockInner);

impl<Err> From<Err> for HandleConnectBlock
where
    HandleConnectBlockInner: From<Err>,
{
    fn from(err: Err) -> Self {
        Self(err.into())
    }
}

#[derive(Debug, Diagnostic, Error)]
pub(in crate::wallet) enum ConnectMissingBlockInner {
    #[error("failed connecting block at height {block_height} to BDK chain")]
    #[diagnostic(code(connect_block_error))]
    BdkConnect {
        block_height: u32,
        source: bdk_wallet::chain::local_chain::CannotConnectError,
    },
    #[error("unable to fetch block from mainchain")]
    #[diagnostic(code(fetch_block_error))]
    GetBlock(#[source] BitcoinCoreRPC),
    #[error("unable to fetch block hash from mainchain")]
    #[diagnostic(code(fetch_block_hash_error))]
    GetBlockHash(#[source] BitcoinCoreRPC),
    #[error(transparent)]
    GetBlockInfos(#[from] validator::GetBlockInfosError),
    #[error("failed to handle connecting block to wallet")]
    HandleConnectBlock(#[from] HandleConnectBlock),
}

#[derive(Debug, Diagnostic, Error)]
#[error(transparent)]
#[repr(transparent)]
pub struct ConnectMissingBlock(ConnectMissingBlockInner);

impl<Err> From<Err> for ConnectMissingBlock
where
    ConnectMissingBlockInner: From<Err>,
{
    fn from(err: Err) -> Self {
        Self(err.into())
    }
}

#[derive(Debug, Diagnostic, Error)]
pub(in crate::wallet) enum SyncWalletToTipInner {
    #[error("failed to catch wallet chain up to tip")]
    ChainCatchUp(#[from] FullScan),
    #[error("failed to connect missing block to wallet")]
    ConnectMissingBlock(#[from] ConnectMissingBlock),
    #[error("unable to fetch block from mainchain")]
    #[diagnostic(code(fetch_block_error))]
    GetBlock(#[source] BitcoinCoreRPC),
    #[error(transparent)]
    GetBlockInfos(#[from] validator::GetBlockInfosError),
    #[error(transparent)]
    GetHeaderInfo(#[from] validator::GetHeaderInfoError),
    #[error("failed to handle connecting block to wallet")]
    HandleConnectBlock(#[from] HandleConnectBlock),
    #[error(transparent)]
    WalletNotUnlocked(#[from] NotUnlocked),
}

#[derive(Debug, Diagnostic, Error)]
#[error(transparent)]
#[repr(transparent)]
pub struct SyncWalletToTip(SyncWalletToTipInner);

impl<Err> From<Err> for SyncWalletToTip
where
    SyncWalletToTipInner: From<Err>,
{
    fn from(err: Err) -> Self {
        Self(err.into())
    }
}

#[derive(Debug, Diagnostic, Error)]
pub enum InitialSync {
    #[error(transparent)]
    GetMainchainTip(#[from] validator::GetMainchainTipError),
    #[error("received shutdown signal")]
    Shutdown,
    #[error(transparent)]
    Validator(#[from] <Validator as CusfEnforcer>::SyncError),
    #[error(transparent)]
    Wallet(#[from] SyncWalletToTip),
}

#[derive(Debug, Diagnostic, Error)]
pub enum ConnectBlock {
    #[error(transparent)]
    NotUnlocked(#[from] NotUnlocked),
    #[error("failed to persist wallet after evicting mempool transactions")]
    PersistEviction(#[source] SqliteError),
    #[error(transparent)]
    SyncWalletToTip(#[from] SyncWalletToTip),
    #[error(transparent)]
    Validator(#[from] <Validator as CusfEnforcer>::ConnectBlockError),
}

#[derive(Debug, Diagnostic, Error)]
pub enum GetWalletBalance {
    #[error(transparent)]
    NotSynced(#[from] NotSynced),
    #[error(transparent)]
    NotUnlocked(#[from] NotUnlocked),
}

impl ToStatus for GetWalletBalance {
    fn builder(&self) -> StatusBuilder<'_> {
        match self {
            Self::NotSynced(err) => err.builder(),
            Self::NotUnlocked(err) => err.builder(),
        }
    }
}

#[derive(Debug, Diagnostic, Error)]
pub enum ListWalletTransactions {
    #[error("unable to fetch wallet transaction")]
    FetchTransaction {
        txid: bitcoin::Txid,
        source: BitcoinCoreRPC,
    },
    #[error(transparent)]
    DeserializeHex(#[from] bitcoin::consensus::encode::FromHexError),
    #[error(transparent)]
    NotUnlocked(#[from] NotUnlocked),
}

impl ToStatus for ListWalletTransactions {
    fn builder(&self) -> StatusBuilder<'_> {
        match self {
            Self::FetchTransaction { txid, source } => StatusBuilder::new(source)
                .message(move |f| write!(f, "unable to fetch wallet transaction `{txid:?}`")),
            Self::DeserializeHex(err) => StatusBuilder::new(err),
            Self::NotUnlocked(err) => err.builder(),
        }
    }
}

#[derive(Debug, Diagnostic, Error)]
pub enum CreateSendPsbt {
    #[error(transparent)]
    CreateTx(#[from] bdk_wallet::error::CreateTxError),
    #[error(transparent)]
    NotUnlocked(#[from] NotUnlocked),
    #[error(transparent)]
    Script(#[from] bitcoin::script::PushBytesError),
    #[error(
        "UTXO `{}:{}` pays the fee of a queued vault spend; spending it would drop that spend",
        .0.txid, .0.vout
    )]
    ReservedUtxo(bitcoin::OutPoint),
    #[diagnostic(code(create_send_transaction_add_utxo))]
    #[error("UTXO is not in wallet (`{}:{}`)", .0.txid, .0.vout)]
    UnknownUTXO(bitcoin::OutPoint),
}

impl ToStatus for CreateSendPsbt {
    fn builder(&self) -> StatusBuilder<'_> {
        match self {
            Self::UnknownUTXO(_) => {
                StatusBuilder::new(self).code(connectrpc::ErrorCode::InvalidArgument)
            }
            Self::ReservedUtxo(_) => {
                StatusBuilder::new(self).code(connectrpc::ErrorCode::FailedPrecondition)
            }
            Self::NotUnlocked(err) => err.builder(),
            Self::CreateTx(err) => StatusBuilder::new(err),
            Self::Script(err) => StatusBuilder::new(err),
        }
    }
}

#[derive(Debug, Diagnostic, Error)]
pub enum SendWalletTransaction {
    #[error(transparent)]
    ApplyUnconfirmedTx(#[from] ApplyUnconfirmedTx),
    #[error("failed to broadcast tx")]
    BroadcastTx(#[source] jsonrpsee::core::ClientError),
    #[error(transparent)]
    CreateSendPsbt(#[from] CreateSendPsbt),
    #[error(
        "failed to broadcast nonstandard transaction (make sure your node has 'acceptnonstdtxn=1' in its configuration)"
    )]
    NonstandardTxNotSupported,
    #[error(transparent)]
    SignTransaction(#[from] WalletSignTransaction),
}

impl ToStatus for SendWalletTransaction {
    fn builder(&self) -> StatusBuilder<'_> {
        match self {
            Self::CreateSendPsbt(err) => err.builder(),
            Self::SignTransaction(err) => err.builder(),
            Self::BroadcastTx(err) => StatusBuilder::new(self).code(broadcast_error_code(err)),
            Self::NonstandardTxNotSupported => {
                StatusBuilder::new(self).code(connectrpc::ErrorCode::FailedPrecondition)
            }
            Self::ApplyUnconfirmedTx(err) => err.builder(),
        }
    }
}

#[derive(Debug, Diagnostic, Error)]
pub enum GetNewAddress {
    #[error(transparent)]
    NotUnlocked(#[from] NotUnlocked),
    #[error(transparent)]
    Persistence(#[from] Persistence),
}

impl ToStatus for GetNewAddress {
    fn builder(&self) -> StatusBuilder<'_> {
        match self {
            Self::NotUnlocked(err) => err.builder(),
            Self::Persistence(err) => StatusBuilder::new(err),
        }
    }
}

/// One of the wallet's LMDB databases (`p2qh.mdb`, `tapscript.mdb`) failed.
#[derive(Debug, Diagnostic, Error)]
pub enum Lmdb {
    #[error(transparent)]
    Commit(#[from] sneed::rwtxn::error::Commit),
    #[error(transparent)]
    Db(#[from] sneed::db::Error),
    #[error(transparent)]
    ReadTxn(#[from] sneed::env::error::ReadTxn),
    #[error(transparent)]
    WriteTxn(#[from] sneed::env::error::WriteTxn),
}

impl Lmdb {
    /// Wrap any table operation error.
    pub(crate) fn db<E: Into<sneed::db::Error>>(err: E) -> Self {
        Self::Db(err.into())
    }
}

#[derive(Debug, Diagnostic, Error)]
pub enum P2qhStore {
    #[error("failed to render P2QH address")]
    Address {
        source: bitcoin::address::FromScriptError,
    },
    #[error("failed to build P2QH output: {0}")]
    BuildOutput(String),
    #[error("wallet P2QH database (`p2qh.mdb`) error")]
    Db(#[from] Lmdb),
    #[error("enforcer wallet not unlocked: no P2QH root")]
    #[help("use the cusf.mainchain.v1.WalletService/UnlockWallet RPC to unlock the wallet")]
    NoRoot,
    #[error(
        "the BIP360+ rules activate at height {activation_height} and the validator's tip is \
         {tip:?}; until then an output paying these keys is anyone-can-spend"
    )]
    NotActive {
        activation_height: u32,
        tip: Option<u32>,
    },
    #[error("a different wallet seed already derived P2QH keys in this data dir")]
    #[help("wipe the wallet data directory, or restore the seed those keys came from")]
    RootMismatch,
}

impl ToStatus for P2qhStore {
    fn builder(&self) -> StatusBuilder<'_> {
        StatusBuilder::new(self).code(match self {
            Self::NoRoot | Self::NotActive { .. } | Self::RootMismatch => {
                connectrpc::error::ErrorCode::FailedPrecondition
            }
            _ => connectrpc::error::ErrorCode::Internal,
        })
    }
}

/// Indexing a connected or disconnected block into the wallet's vault and
/// tapscript stores.
#[derive(Debug, Diagnostic, Error)]
pub enum IndexBlock {
    #[error(transparent)]
    Db(#[from] Lmdb),
    #[error(transparent)]
    GetTip(#[from] crate::validator::TryGetMainchainTipError),
    #[error("failed to fetch a block to apply")]
    GetBlock(#[source] BitcoinCoreRPC),
    #[error(transparent)]
    GetHeader(#[from] crate::validator::GetHeaderInfoError),
    #[error(transparent)]
    Tapscript(#[from] Tapscript),
    #[error(transparent)]
    Vault(#[from] Vault),
}

/// Reading the wallet's P2QH keys against the validator's P2QH UTXO set.
#[derive(Debug, Diagnostic, Error)]
pub enum ListP2qhOutputs {
    #[error(transparent)]
    GetP2qhUtxos(#[from] crate::validator::GetP2qhUtxosError),
    #[error(transparent)]
    Store(#[from] P2qhStore),
}

impl ToStatus for ListP2qhOutputs {
    fn builder(&self) -> StatusBuilder<'_> {
        match self {
            Self::GetP2qhUtxos(err) => err.builder(),
            Self::Store(err) => err.builder(),
        }
    }
}

/// Recovering derived P2QH keys from the chain after a restore.
pub type RecoverP2qh = ListP2qhOutputs;

#[derive(Debug, Diagnostic, Error)]
pub enum SpendP2qh {
    #[error("spend amount {amount} is below the dust limit for {script_pubkey}")]
    AmountBelowDust {
        amount: bitcoin::Amount,
        script_pubkey: bitcoin::ScriptBuf,
    },
    #[error(transparent)]
    BitcoinCoreRPC(#[from] crate::block_producer::error::BitcoinCoreRPC),
    #[error("amount {amount} + fee {fee} exceeds prevout value {prevout_value}")]
    FeeExceedsRemainder {
        amount: bitcoin::Amount,
        fee: bitcoin::Amount,
        prevout_value: bitcoin::Amount,
    },
    #[error(transparent)]
    GetP2qhUtxos(#[from] crate::validator::GetP2qhUtxosError),
    #[error("the signed spend breaks a BIP360+ rule")]
    Invalid(#[source] crate::validator::rules::RuleError),
    #[error(
        "this enforcer is not serving block templates \
         (`--enable-mempool --enable-block-template-server`); a queued spend would never be mined"
    )]
    NoBlockTemplateServer,
    #[error("P2QH UTXO at `{outpoint}` is not controlled by this wallet")]
    NotOurs { outpoint: bitcoin::OutPoint },
    #[error(transparent)]
    QueueSpend(#[from] crate::block_producer::error::QueueSpend),
    #[error(transparent)]
    Store(#[from] P2qhStore),
    #[error("no known P2QH UTXO at outpoint `{outpoint}`")]
    UnknownUtxo { outpoint: bitcoin::OutPoint },
}

impl ToStatus for SpendP2qh {
    fn builder(&self) -> StatusBuilder<'_> {
        match self {
            Self::GetP2qhUtxos(err) => err.builder(),
            Self::Store(err) => err.builder(),
            Self::BitcoinCoreRPC(err) => err.builder(),
            Self::QueueSpend(err) => err.builder(),
            Self::NoBlockTemplateServer => {
                StatusBuilder::new(self).code(connectrpc::error::ErrorCode::FailedPrecondition)
            }
            Self::UnknownUtxo { .. } => {
                StatusBuilder::new(self).code(connectrpc::error::ErrorCode::NotFound)
            }
            Self::Invalid(_) => {
                StatusBuilder::new(self).code(connectrpc::error::ErrorCode::Internal)
            }
            Self::NotOurs { .. }
            | Self::AmountBelowDust { .. }
            | Self::FeeExceedsRemainder { .. } => {
                StatusBuilder::new(self).code(connectrpc::error::ErrorCode::InvalidArgument)
            }
        }
    }
}

#[derive(Debug, Diagnostic, Error)]
pub enum Vault {
    #[error("vault output at `{outpoint}` is already spent")]
    AlreadySpent { outpoint: bitcoin::OutPoint },
    #[error("amount {amount} is not spendable from an output of {available}")]
    BadAmount {
        amount: bitcoin::Amount,
        available: bitcoin::Amount,
    },
    #[error("funding PSBT refused: {0}")]
    BadFundingPsbt(String),
    #[error("failed to build vault script: {0}")]
    BuildScript(String),
    #[error("wallet tapscript database (`tapscript.mdb`) error")]
    Db(#[from] Lmdb),
    #[error("failed to pay the vault spend's fee from the wallet")]
    FundFee(#[from] FundVaultSpend),
    #[error(transparent)]
    GetHeader(#[from] crate::validator::GetHeaderInfoError),
    #[error(transparent)]
    GetTip(#[from] crate::validator::GetMainchainTipError),
    #[error("invalid recovery key: {0}")]
    InvalidRecoveryKey(String),
    #[error("spend delay must be between 1 and 65535 blocks")]
    InvalidSpendDelay,
    #[error("the wallet seed does not derive this vault's Key #1 (recorded at index {index})")]
    #[help("the vault was created from a different seed; restore that seed to spend it")]
    KeyMismatch { index: u32 },
    #[error(transparent)]
    Keys(#[from] P2qhStore),
    #[error(
        "trigger at `{outpoint}` was not made by this wallet, so its withdrawal is unknown; \
         it can only be recovered"
    )]
    ForeignTrigger { outpoint: bitcoin::OutPoint },
    #[error("output at `{outpoint}` is not a trigger output")]
    NotATrigger { outpoint: bitcoin::OutPoint },
    #[error("withdrawal at `{outpoint}` unlocks at height {unlock_height}, tip is {tip}")]
    NotMatured {
        outpoint: bitcoin::OutPoint,
        unlock_height: u32,
        tip: u32,
    },
    #[error("output at `{outpoint}` is not vaulted")]
    NotVaulted { outpoint: bitcoin::OutPoint },
    #[error("failed to apply recent blocks to the vault store")]
    ReplayBlocks(#[source] Box<IndexBlock>),
    #[error("failed to scan the node's UTXO set for vault outputs")]
    ScanUtxoSet(#[source] BitcoinCoreRPC),
    #[error(transparent)]
    Submit(#[from] crate::block_producer::error::SubmitTapscriptSpend),
    #[error("vault output at `{outpoint}` is not confirmed yet")]
    Unconfirmed { outpoint: bitcoin::OutPoint },
    #[error("no tracked vault output at `{outpoint}`")]
    UnknownOutput { outpoint: bitcoin::OutPoint },
    #[error(
        "withdrawal fee {fee} is below the {min} the spend queue requires now; \
         the trigger fixes it, so a lower one could not complete"
    )]
    WithdrawalFeeTooLow {
        fee: bitcoin::Amount,
        min: bitcoin::Amount,
    },
}

/// Paying a vault spend's fee with an extra input from the wallet.
#[derive(Debug, Diagnostic, Error)]
pub enum FundVaultSpend {
    #[error(transparent)]
    AddForeignUtxo(#[from] bdk_wallet::tx_builder::AddForeignUtxoError),
    #[error(transparent)]
    BitcoinCoreRPC(#[from] BitcoinCoreRPC),
    #[error("the wallet cannot fund the fee from its confirmed coins")]
    CreateTx(#[from] bdk_wallet::error::CreateTxError),
    #[error("the wallet left input {input_index} without its prevout")]
    MissingPrevout { input_index: usize },
    #[error(transparent)]
    NotUnlocked(#[from] NotUnlocked),
    #[error("the wallet reordered the vault spend's outputs")]
    ReorderedOutputs,
    #[error(transparent)]
    Sign(#[from] bdk_wallet::signer::SignerError),
}

impl ToStatus for FundVaultSpend {
    fn builder(&self) -> StatusBuilder<'_> {
        match self {
            Self::BitcoinCoreRPC(err) => err.builder(),
            Self::NotUnlocked(err) => err.builder(),
            Self::CreateTx(_) => StatusBuilder::new(self).code(ErrorCode::FailedPrecondition),
            Self::AddForeignUtxo(_)
            | Self::MissingPrevout { .. }
            | Self::ReorderedOutputs
            | Self::Sign(_) => StatusBuilder::new(self).code(ErrorCode::Internal),
        }
    }
}

/// The wallet's generic tapscript trees (`CreateTapscriptAddress`,
/// `SpendTapscript`, `NewTapscriptKey`).
#[derive(Debug, Diagnostic, Error)]
pub enum Tapscript {
    #[error("tapscript output at `{outpoint}` is already spent")]
    AlreadySpent { outpoint: bitcoin::OutPoint },
    #[error("witness item {index} must set exactly one of `raw` and `wallet_signature_key`")]
    BadWitnessItem { index: usize },
    #[error("failed to broadcast the spend of a plain Taproot leaf")]
    Broadcast(#[source] BitcoinCoreRPC),
    #[error("failed to build tapscript tree: {0}")]
    BuildScript(String),
    #[error("wallet tapscript database (`tapscript.mdb`) error")]
    Db(#[from] Lmdb),
    #[error(transparent)]
    GetHeader(#[from] crate::validator::GetHeaderInfoError),
    #[error(transparent)]
    GetTip(#[from] crate::validator::GetMainchainTipError),
    #[error("leaf {index} is not a valid script: {reason}")]
    InvalidLeaf { index: usize, reason: String },
    #[error("no tapscript key index left")]
    KeyIndexExhausted,
    #[error(transparent)]
    Keys(#[from] P2qhStore),
    #[error("outputs ({outputs}) exceed the input ({input})")]
    NegativeFee {
        input: bitcoin::Amount,
        outputs: bitcoin::Amount,
    },
    #[error("output {index} of {amount} is below the dust limit for {script_pubkey}")]
    OutputBelowDust {
        index: usize,
        amount: bitcoin::Amount,
        script_pubkey: bitcoin::ScriptBuf,
    },
    #[error("the node rejected the spend of a plain Taproot leaf from its mempool")]
    RejectedByNode,
    #[error("failed to scan the node's UTXO set for tapscript outputs")]
    ScanUtxoSet(#[source] BitcoinCoreRPC),
    #[error(transparent)]
    Submit(#[from] crate::block_producer::error::SubmitTapscriptSpend),
    #[error("tapscript output at `{outpoint}` is not confirmed yet")]
    Unconfirmed { outpoint: bitcoin::OutPoint },
    #[error("no tapscript key at index {index}; derive one with NewTapscriptKey first")]
    UnknownKey { index: u32 },
    #[error("tree {tree_id} has no leaf {leaf_index}")]
    UnknownLeaf { tree_id: u32, leaf_index: u32 },
    #[error("no tracked tapscript output at `{outpoint}`")]
    UnknownOutput { outpoint: bitcoin::OutPoint },
    #[error("tree {tree_id} is not known to this wallet")]
    UnknownTree { tree_id: u32 },
}

impl ToStatus for Tapscript {
    fn builder(&self) -> StatusBuilder<'_> {
        match self {
            Self::GetTip(err) => err.builder(),
            Self::GetHeader(err) => err.builder(),
            Self::Keys(err) => err.builder(),
            Self::ScanUtxoSet(err) | Self::Broadcast(err) => err.builder(),
            Self::Submit(err) => err.builder(),
            Self::Unconfirmed { .. } | Self::KeyIndexExhausted | Self::RejectedByNode => {
                StatusBuilder::new(self).code(ErrorCode::FailedPrecondition)
            }
            Self::UnknownOutput { .. } | Self::UnknownTree { .. } => {
                StatusBuilder::new(self).code(ErrorCode::NotFound)
            }
            Self::BuildScript(_)
            | Self::InvalidLeaf { .. }
            | Self::UnknownKey { .. }
            | Self::UnknownLeaf { .. }
            | Self::AlreadySpent { .. }
            | Self::BadWitnessItem { .. }
            | Self::OutputBelowDust { .. }
            | Self::NegativeFee { .. } => StatusBuilder::new(self).code(ErrorCode::InvalidArgument),
            Self::Db(_) => StatusBuilder::new(self).code(ErrorCode::Internal),
        }
    }
}

impl ToStatus for Vault {
    fn builder(&self) -> StatusBuilder<'_> {
        match self {
            Self::GetTip(err) => err.builder(),
            Self::GetHeader(err) => err.builder(),
            Self::Keys(err) => err.builder(),
            Self::ScanUtxoSet(err) => err.builder(),
            Self::Submit(err) => err.builder(),
            Self::FundFee(err) => err.builder(),
            Self::WithdrawalFeeTooLow { .. }
            | Self::Unconfirmed { .. }
            | Self::NotMatured { .. }
            | Self::KeyMismatch { .. } => {
                StatusBuilder::new(self).code(ErrorCode::FailedPrecondition)
            }
            Self::UnknownOutput { .. } => StatusBuilder::new(self).code(ErrorCode::NotFound),
            Self::InvalidRecoveryKey(_)
            | Self::InvalidSpendDelay
            | Self::AlreadySpent { .. }
            | Self::ForeignTrigger { .. }
            | Self::NotATrigger { .. }
            | Self::NotVaulted { .. }
            | Self::BadAmount { .. }
            | Self::BadFundingPsbt(_) => StatusBuilder::new(self).code(ErrorCode::InvalidArgument),
            Self::Db(_) | Self::BuildScript(_) | Self::ReplayBlocks(_) => {
                StatusBuilder::new(self).code(ErrorCode::Internal)
            }
        }
    }
}
