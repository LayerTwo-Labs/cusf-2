//! Errors of block connection, disconnection and sync.

use bitcoin_jsonrpsee::jsonrpsee;
use error_fatality::{Fatality, Split};
use sneed::{db, env, rwtxn};
use thiserror::Error;
use transitive::Transitive;

use crate::{
    errors::Splittable,
    validator::{dbs, main_rest_client::MainRestClientError, parse_block_files, rules::RuleError},
};

#[derive(Debug, Error, Transitive)]
#[expect(clippy::duplicated_attributes)]
#[transitive(from(db::error::Get, db::Error), from(db::error::TryGet, db::Error))]
pub(in crate::validator::task) enum ValidateTransactionInner {
    #[error(transparent)]
    Db(Box<db::Error>),
    #[error(transparent)]
    NestedWriteTxn(#[from] env::error::NestedWriteTxn),
    #[error("No chain tip")]
    NoChainTip,
}

impl From<db::Error> for ValidateTransactionInner {
    fn from(err: db::Error) -> Self {
        Self::Db(Box::new(err))
    }
}

#[derive(Debug, Error)]
#[error(transparent)]
#[repr(transparent)]
pub struct ValidateTransaction(ValidateTransactionInner);

impl<Err> From<Err> for ValidateTransaction
where
    ValidateTransactionInner: From<Err>,
{
    fn from(err: Err) -> Self {
        Self(err.into())
    }
}

#[derive(Debug, Error, Fatality, Split, Transitive)]
#[expect(clippy::duplicated_attributes)]
#[split(attrs(derive(Debug, Error)))]
#[transitive(
    from(db::error::Delete, db::Error),
    from(db::error::First, db::Error),
    from(db::error::Get, db::Error),
    from(db::error::Len, db::Error),
    from(db::error::Put, db::Error),
    from(db::error::TryGet, db::Error)
)]
pub(in crate::validator) enum ConnectBlock {
    #[error("Block parent `{parent}` does not match tip `{tip}` at height {tip_height}")]
    #[fatal(true)]
    BlockParent {
        parent: bitcoin::BlockHash,
        tip: bitcoin::BlockHash,
        tip_height: u32,
        #[source]
        source: crate::validator::enforcer::ResyncRequired,
    },
    #[error(transparent)]
    #[fatal(true)]
    Db(Box<db::Error>),
    #[error("Block has no transactions (missing coinbase)")]
    #[fatal(false)]
    NoCoinbase,
    #[error(transparent)]
    #[fatal(true)]
    PutBlockInfo(#[from] dbs::block_hash_dbs_error::PutBlockInfo),
    #[error("BIP 360 P2QH validation failed for block `{block_hash}`, tx `{txid}`")]
    #[fatal(false)]
    P2qh {
        block_hash: bitcoin::BlockHash,
        txid: bitcoin::Txid,
        #[source]
        source: crate::validator::pqc::spend::SpendError,
    },
    /// A prevout the rules need is missing from the enforcer's own view. The
    /// prefetch resolves every one at block connect, so this is a fault in the
    /// enforcer, never a verdict on the block.
    #[error("block `{block_hash}`, tx `{txid}`: a prevout the rules need was not fetched")]
    #[fatal(true)]
    MissingPrevout {
        block_hash: bitcoin::BlockHash,
        txid: bitcoin::Txid,
        #[source]
        source: Box<crate::validator::rules::RuleError>,
    },
    #[error("BIP360+ tapscript validation failed for block `{block_hash}`, tx `{txid}`")]
    #[fatal(false)]
    Tapscript {
        block_hash: bitcoin::BlockHash,
        txid: bitcoin::Txid,
        #[source]
        source: crate::validator::tapscript::TapscriptError,
    },
}

impl ConnectBlock {
    /// A rule violation in `block_hash`, keeping the rule group that fired.
    pub(in crate::validator) fn from_rule(
        block_hash: bitcoin::BlockHash,
        err: crate::validator::rules::RuleError,
    ) -> Self {
        use crate::validator::{pqc::spend::SpendError, tapscript::TapscriptError};
        match err {
            RuleError::P2qh {
                txid,
                source: SpendError::MissingPrevout { .. } | SpendError::UnverifiableSpend { .. },
            }
            | RuleError::Tapscript {
                txid,
                source:
                    TapscriptError::Interp {
                        source: crate::validator::tapscript::InterpError::MissingPrevout,
                        ..
                    },
            } => Self::MissingPrevout {
                block_hash,
                txid,
                source: Box::new(err),
            },
            RuleError::P2qh { txid, source } => Self::P2qh {
                block_hash,
                txid,
                source,
            },
            RuleError::Tapscript { txid, source } => Self::Tapscript {
                block_hash,
                txid,
                source,
            },
        }
    }
}

impl From<db::Error> for ConnectBlock {
    fn from(err: db::Error) -> Self {
        Self::Db(Box::new(err))
    }
}

#[derive(Debug, Error, Transitive)]
#[expect(clippy::duplicated_attributes)]
#[transitive(
    from(db::error::Delete, db::Error),
    from(db::error::Get, db::Error),
    from(db::error::Put, db::Error),
    from(db::error::TryGet, db::Error)
)]
pub(in crate::validator) enum DisconnectBlock {
    #[error(transparent)]
    Db(Box<db::Error>),
    #[error(transparent)]
    GetHeaderInfo(#[from] dbs::block_hash_dbs_error::GetHeaderInfo),
    #[error("Block hash `{block_hash}` does not match tip `{tip_hash}`")]
    TipHash {
        #[source]
        source: crate::validator::enforcer::ResyncRequired,
        block_hash: bitcoin::BlockHash,
        tip_hash: bitcoin::BlockHash,
    },
    #[error(transparent)]
    Undo(#[from] dbs::diff::UndoError),
}

impl From<db::Error> for DisconnectBlock {
    fn from(err: db::Error) -> Self {
        Self::Db(Box::new(err))
    }
}

#[derive(Debug, Error, Fatality, Split, Transitive)]
#[expect(clippy::duplicated_attributes)]
#[split(attrs(derive(Debug, Error)))]
#[transitive(
    from(db::error::Get, db::Error),
    from(db::error::Put, db::Error),
    from(db::error::TryGet, db::Error),
    from(env::error::ReadTxn, env::Error),
    from(env::error::WriteTxn, env::Error)
)]
pub(in crate::validator) enum Sync {
    #[error("Batch JSON RPC error: {}", .errors.join(", "))]
    #[fatal(true)]
    BatchJsonRpc { errors: Vec<String> },
    #[error(transparent)]
    #[fatal(true)]
    BlockDirectorySyncTask(#[from] tokio::task::JoinError),
    #[error(transparent)]
    #[fatal(true)]
    BlockDirectoryParser(#[from] parse_block_files::BlockDirectoryParserError),
    #[error("failed to set byte offset in block file parser")]
    #[fatal(true)]
    BlockFileParserSetOffset(#[source] std::io::Error),
    #[error("Block not in active chain: `{block_hash}`")]
    #[fatal(true)]
    BlockNotInActiveChain { block_hash: bitcoin::BlockHash },
    #[error(transparent)]
    #[fatal(true)]
    CommitWriteTxn(#[from] rwtxn::error::Commit),
    #[error(transparent)]
    #[fatal(forward)]
    ConnectBlock(Box<Splittable<ConnectBlock>>),
    #[error(transparent)]
    #[fatal(true)]
    Db(#[from] db::Error),
    #[error(transparent)]
    #[fatal(false)]
    Decode(#[from] bitcoin::consensus::encode::Error),
    #[error(transparent)]
    #[fatal(false)]
    DeserializeHex(#[from] bitcoin::consensus::encode::FromHexError),
    #[error(transparent)]
    #[fatal(true)]
    DisconnectBlock(#[from] DisconnectBlock),
    #[error(transparent)]
    #[fatal(true)]
    Env(#[from] env::Error),
    #[error(transparent)]
    #[fatal(true)]
    FetchBlockIndex(#[from] parse_block_files::FetchBlockIndexError),
    #[error(transparent)]
    #[fatal(true)]
    GetHeaderInfo(#[from] dbs::block_hash_dbs_error::GetHeaderInfo),
    #[error("Header sync already in progress")]
    #[fatal(false)]
    HeaderSyncInProgress,
    #[error(transparent)]
    #[fatal(false)]
    Hex(#[from] hex::FromHexError),
    #[error("JSON RPC error (`{method}`)")]
    #[fatal(true)]
    JsonRpc {
        method: String,
        source: jsonrpsee::core::ClientError,
    },
    #[error("JSON serialization error")]
    #[fatal(true)]
    JsonSerialize(#[source] serde_json::Error),
    #[error(transparent)]
    #[fatal(true)]
    LastCommonAncestor(#[from] dbs::block_hash_dbs_error::LastCommonAncestor),
    #[error(transparent)]
    #[fatal(true)]
    MissingBackgroundChainstate(#[from] super::chainstates::MissingBackgroundChainstate),
    #[error(transparent)]
    #[fatal(true)]
    NestedWriteTxn(#[from] env::error::NestedWriteTxn),
    #[error(transparent)]
    #[fatal(true)]
    ParseBlockFiles(#[from] parse_block_files::ParseBlockFileError),
    #[error(transparent)]
    #[fatal(true)]
    PrefetchPrevouts(#[from] PrefetchPrevouts),
    #[error(transparent)]
    #[fatal(true)]
    Rest(#[from] MainRestClientError),
    #[error("Shutdown signal received")]
    #[fatal(true)]
    Shutdown,
    #[error(
        "the node is background-validating an assumeutxo snapshot with base block \
         `{snapshot_blockhash}`, but that header is not in the enforcer's database"
    )]
    #[fatal(true)]
    SnapshotBaseHeaderUnknown {
        snapshot_blockhash: bitcoin::BlockHash,
    },
}

impl From<ConnectBlock> for Sync {
    fn from(err: ConnectBlock) -> Self {
        Self::ConnectBlock(Box::new(Splittable(err)))
    }
}

/// Failure to obtain, from the node, prevouts that a block's enforced spends
/// need (`getblock` verbosity 3, see `task::prevouts`). Never evidence about
/// the block's validity: the node has already connected the block, so every
/// prevout exists. These are therefore fatal (the sync aborts and is
/// retried), and never an invalid-block verdict that would drive
/// `invalidateblock`.
#[derive(Debug, Error)]
pub enum PrefetchPrevouts {
    #[error("JSON RPC error fetching the prevouts of block `{block_hash}`")]
    JsonRpc {
        block_hash: bitcoin::BlockHash,
        #[source]
        source: jsonrpsee::core::ClientError,
    },
    #[error("undecodable prevout in the `getblock` response for block `{block_hash}`: {reason}")]
    Decode {
        block_hash: bitcoin::BlockHash,
        reason: String,
    },
    #[error(
        "prevout `{outpoint}` spent by block `{block_hash}` is missing from the node's `getblock` \
         response"
    )]
    Missing {
        block_hash: bitcoin::BlockHash,
        outpoint: bitcoin::OutPoint,
    },
}

#[cfg(test)]
mod tests {
    use bitcoin::hashes::Hash as _;

    use super::*;

    /// A failure to fetch a block's prevouts says nothing about the block, so
    /// it must abort the sync (fatal), never become an invalid-block verdict.
    #[test]
    fn prefetch_failure_is_fatal() {
        let err = Sync::from(PrefetchPrevouts::Missing {
            block_hash: bitcoin::BlockHash::all_zeros(),
            outpoint: bitcoin::OutPoint::null(),
        });
        assert!(err.is_fatal());
    }

    /// A P2QH spend the enforcer cannot verify for want of a prevout it
    /// should have fetched halts it; a bad signature is a verdict.
    #[test]
    fn unverifiable_spend_is_fatal_but_a_bad_one_is_not() {
        use crate::validator::{
            pqc::{schemes::SchemeError, spend::SpendError},
            rules::RuleError,
        };
        let rule = |source| RuleError::P2qh {
            txid: bitcoin::Txid::all_zeros(),
            source,
        };
        let block_hash = bitcoin::BlockHash::all_zeros();
        let unverifiable = ConnectBlock::from_rule(
            block_hash,
            rule(SpendError::UnverifiableSpend { input_index: 0 }),
        );
        assert!(unverifiable.is_fatal());
        let bad = ConnectBlock::from_rule(
            block_hash,
            rule(SpendError::Scheme(SchemeError::UnrecognizedSize {
                size: 1,
            })),
        );
        assert!(!bad.is_fatal());
    }
}
