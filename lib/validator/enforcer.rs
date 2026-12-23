//! Implementation of [`cusf_enforcer_mempool::cusf_enforcer::CusfEnforcer`]

use std::{
    collections::{HashMap, HashSet},
    future::Future,
};

use bitcoin::{Block, BlockHash, OutPoint, Transaction, TxOut, Txid, hashes::Hash as _};
use cusf_enforcer_mempool::cusf_enforcer::{
    ConnectBlockAction, CusfEnforcer, DisconnectBlockAction, SyncToTipError, TxAcceptAction,
};
use error_fatality::{Nested as _, Split};
use miette::Diagnostic;
use sneed::{RwTxn, db, env, rwtxn};
use thiserror::Error;
use tokio::sync::broadcast::error::SendError;
use tokio_util::sync::CancellationToken;

use crate::{
    errors::ErrorChain,
    proto::mainchain::HeaderSyncProgress,
    types::Event,
    validator::{
        Validator,
        task::{self, BlockHandler, error::ValidateTransaction as ValidateTransactionError},
    },
};

#[derive(Debug, Diagnostic, Error)]
#[error(transparent)]
#[repr(transparent)]
pub struct SyncError(#[from] task::error::Sync);

/// Reason a block was rejected by the enforcer's own rules while syncing to
/// tip. Surfaced as [`SyncToTipError::InvalidBlock`] so the
/// cusf-enforcer-mempool driver calls `invalidateblock` and re-syncs.
#[derive(Debug, Diagnostic, Error)]
#[error(transparent)]
#[repr(transparent)]
pub struct InvalidBlockReason(Box<<task::error::ConnectBlock as Split>::Jfyi>);

/// What [`CusfEnforcer::validate_block`] answers for a block that does not
/// build on this enforcer's tip, as Bitcoin Core does in proposal mode.
pub const NOT_BEST_PREVBLK: &str = "inconclusive-not-best-prevblk";

/// Error from the read-only [`CusfEnforcer::validate_block`] dry run (DB reads).
#[derive(Debug, Diagnostic, Error)]
pub enum ValidateBlockError {
    #[error(transparent)]
    P2qhUtxos(#[from] crate::validator::GetP2qhUtxosError),
    #[error(transparent)]
    Prevouts(#[from] task::error::PrefetchPrevouts),
}

/// Local chain context is stale. This must never drive invalidateblock.
/// Kept as a source through wallet, producer and driver error wrappers.
#[derive(Debug, Error)]
#[error("chain state requires resynchronization")]
pub struct ResyncRequired;

#[derive(Debug, Diagnostic, Error)]
enum ConnectBlockErrorInner {
    #[error("{reason}")]
    StaleChainContext {
        reason: RejectReason,
        #[source]
        source: ResyncRequired,
    },
    #[error(transparent)]
    CommitWriteTxn(#[from] rwtxn::error::Commit),
    #[error(transparent)]
    ConnectBlock(#[from] Box<<task::error::ConnectBlock as Split>::Fatal>),
    #[error(transparent)]
    DbPut(#[from] db::error::Put),
    #[error(transparent)]
    DbRange(Box<db::error::Range>),
    #[error(transparent)]
    DbTryGet(#[from] db::error::TryGet),
    #[error(transparent)]
    NestedWriteTxn(#[from] env::error::NestedWriteTxn),
    #[error(transparent)]
    P2qhUtxos(#[from] crate::validator::GetP2qhUtxosError),
    #[error(transparent)]
    PrefetchPrevouts(#[from] task::error::PrefetchPrevouts),
    #[error(transparent)]
    TipHeight(#[from] crate::validator::TryGetMainchainTipHeightError),
    #[error(transparent)]
    WriteTxn(#[from] env::error::WriteTxn),
}

impl From<db::error::Range> for ConnectBlockErrorInner {
    fn from(err: db::error::Range) -> Self {
        Self::DbRange(Box::new(err))
    }
}

impl From<<task::error::ConnectBlock as Split>::Fatal> for ConnectBlockErrorInner {
    fn from(err: <task::error::ConnectBlock as Split>::Fatal) -> Self {
        Self::from(Box::new(err))
    }
}

#[derive(Debug, Diagnostic, Error)]
#[error(transparent)]
#[repr(transparent)]
pub struct ConnectBlockError(ConnectBlockErrorInner);

impl<Err> From<Err> for ConnectBlockError
where
    ConnectBlockErrorInner: From<Err>,
{
    fn from(err: Err) -> Self {
        Self(err.into())
    }
}

#[derive(Debug, Diagnostic, Error)]
enum DisconnectBlockErrorInner {
    #[error(transparent)]
    CommitWriteTxn(#[from] rwtxn::error::Commit),
    #[error(transparent)]
    DisconnectBlock(#[from] task::error::DisconnectBlock),
    #[error(transparent)]
    WriteTxn(#[from] env::error::WriteTxn),
}

#[derive(Debug, Diagnostic, Error)]
#[error(transparent)]
#[repr(transparent)]
pub struct DisconnectBlockError(DisconnectBlockErrorInner);

impl<Err> From<Err> for DisconnectBlockError
where
    DisconnectBlockErrorInner: From<Err>,
{
    fn from(err: Err) -> Self {
        Self(err.into())
    }
}

#[derive(Debug, Diagnostic, Error)]
enum AcceptTxErrorInner {
    #[error(transparent)]
    Commit(#[from] rwtxn::error::Commit),
    #[error(transparent)]
    Db(#[from] db::Error),
    #[error(transparent)]
    ValidateTransaction(#[from] ValidateTransactionError),
    #[error(transparent)]
    WriteTxn(#[from] env::error::WriteTxn),
}

#[derive(Debug, Diagnostic, Error)]
#[error(transparent)]
#[repr(transparent)]
pub struct AcceptTxError(AcceptTxErrorInner);

impl<Err> From<Err> for AcceptTxError
where
    AcceptTxErrorInner: From<Err>,
{
    fn from(err: Err) -> Self {
        Self(err.into())
    }
}

#[derive(Debug, Error)]
enum RejectReason {
    #[error(transparent)]
    ConnectBlock(#[from] <task::error::ConnectBlock as Split>::Jfyi),
    #[error("Missing parent (`{parent}`) height for block hash `{block_hash}`")]
    MissingParentHeight {
        block_hash: BlockHash,
        parent: BlockHash,
    },
    #[error("Block parent `{parent}` does not match tip `{tip}` at height {tip_height}")]
    ParentNotTip {
        parent: BlockHash,
        tip: BlockHash,
        tip_height: u32,
    },
}

impl RejectReason {
    /// Whether the block could not be judged from the current tip, as opposed
    /// to being invalid.
    fn is_stale_chain_context(&self) -> bool {
        match self {
            Self::MissingParentHeight { .. } | Self::ParentNotTip { .. } => true,
            Self::ConnectBlock(_) => false,
        }
    }
}

/// Separate the reasons to reject a block from fatal errors. A parent that is
/// not the tip is fatal to a sync, but here the mode decides what it means.
fn split_reject_reason<T>(
    res: Result<T, task::error::ConnectBlock>,
) -> Result<Result<T, RejectReason>, ConnectBlockError> {
    match res {
        Err(task::error::ConnectBlock::BlockParent {
            parent,
            tip,
            tip_height,
            source: ResyncRequired,
        }) => Ok(Err(RejectReason::ParentNotTip {
            parent,
            tip,
            tip_height,
        })),
        res => Ok(res.into_nested()?.map_err(RejectReason::ConnectBlock)),
    }
}

/// Connect a block, leaving `mode` to commit or abort the result.
/// The block connect happens in a child rwtxn nested in the rwtxn that
/// stores its header, so that in commit mode a rejected block still keeps
/// its header.
fn connect_block_with_mode<'validator, Mode>(
    mode: Mode,
    validator: &'validator Validator,
    block: &Block,
    extra_prevouts: HashMap<OutPoint, TxOut>,
) -> Result<Mode::Output, ConnectBlockError>
where
    Mode: ConnectBlockMode<'validator>,
{
    let block_hash = block.block_hash();
    let parent = block.header.prev_blockhash;
    let mut parent_rwtxn = validator.dbs.write_txn()?;
    if !validator
        .dbs
        .block_hashes
        .contains_header(&parent_rwtxn, &block_hash)?
    {
        let height = if parent == BlockHash::all_zeros() {
            0
        } else if let Some(parent_height) = validator
            .dbs
            .block_hashes
            .height()
            .try_get(&parent_rwtxn, &parent)?
        {
            parent_height + 1
        } else {
            let reject_reason = RejectReason::MissingParentHeight { block_hash, parent };
            return Mode::reject(parent_rwtxn, reject_reason);
        };
        tracing::trace!("Storing header");
        validator
            .dbs
            .block_hashes
            .put_headers(&mut parent_rwtxn, &[(block.header, height)])?;
    }
    let mut child_rwtxn = validator.dbs.nested_write_txn(&mut parent_rwtxn)?;
    let handler = BlockHandler::new(&validator.dbs, validator.network, validator.network_params);
    match split_reject_reason(handler.connect_block(&mut child_rwtxn, block, &extra_prevouts))? {
        Ok(event) => {
            let accepted = mode.finish_child(child_rwtxn, event, HashSet::new())?;
            Mode::finish_parent(validator, parent_rwtxn, accepted)
        }
        Err(reject_reason) => {
            child_rwtxn.abort();
            Mode::reject(parent_rwtxn, reject_reason)
        }
    }
}

/// Used to specify commit/dry-run modes
trait ConnectBlockMode<'validator>: Sized {
    type Output;
    /// Carried from finishing the child rwtxn to finishing the parent
    type Accepted;

    fn connect_block(
        self,
        validator: &'validator Validator,
        block: &Block,
        extra_prevouts: HashMap<OutPoint, TxOut>,
    ) -> Result<Self::Output, ConnectBlockError>;

    /// The block was accepted in `child_rwtxn`. Commit or abort it.
    fn finish_child(
        self,
        child_rwtxn: RwTxn<'_>,
        event: Event,
        remove_mempool_txs: HashSet<Txid>,
    ) -> Result<Self::Accepted, ConnectBlockError>;

    /// Commit or abort the parent rwtxn, once the child is finished.
    fn finish_parent(
        validator: &'validator Validator,
        parent_rwtxn: RwTxn<'_>,
        accepted: Self::Accepted,
    ) -> Result<Self::Output, ConnectBlockError>;

    /// The block was rejected. `header_rwtxn` holds its header, if newly
    /// stored.
    fn reject(
        header_rwtxn: RwTxn<'_>,
        reason: RejectReason,
    ) -> Result<Self::Output, ConnectBlockError>;
}

/// Used to implement `ConnectBlockMode`.
/// Connects and commits a block.
struct ConnectBlockCommit;

impl<'validator> ConnectBlockMode<'validator> for ConnectBlockCommit {
    type Output = ConnectBlockAction;
    type Accepted = (Event, HashSet<Txid>);

    fn connect_block(
        self,
        validator: &'validator Validator,
        block: &Block,
        extra_prevouts: HashMap<OutPoint, TxOut>,
    ) -> Result<Self::Output, ConnectBlockError> {
        connect_block_with_mode(self, validator, block, extra_prevouts)
    }

    fn finish_child(
        self,
        child_rwtxn: RwTxn<'_>,
        event: Event,
        remove_mempool_txs: HashSet<Txid>,
    ) -> Result<Self::Accepted, ConnectBlockError> {
        tracing::info!("accepted block");
        child_rwtxn.commit()?;
        Ok((event, remove_mempool_txs))
    }

    fn finish_parent(
        validator: &'validator Validator,
        parent_rwtxn: RwTxn<'_>,
        (event, remove_mempool_txs): Self::Accepted,
    ) -> Result<Self::Output, ConnectBlockError> {
        parent_rwtxn.commit()?;
        // Send events only once the DB txs are committed, so that a
        // subscriber reacting to one never reads state from before it.
        let _send_err: Result<usize, SendError<_>> = validator.events_tx.send(event);
        Ok(ConnectBlockAction::Accept { remove_mempool_txs })
    }

    fn reject(
        header_rwtxn: RwTxn<'_>,
        reason: RejectReason,
    ) -> Result<Self::Output, ConnectBlockError> {
        if reason.is_stale_chain_context() {
            return Err(ConnectBlockErrorInner::StaleChainContext {
                reason,
                source: ResyncRequired,
            }
            .into());
        }
        tracing::info!("rejecting block: {:#}", ErrorChain::new(&reason));
        header_rwtxn.commit()?;
        Ok(ConnectBlockAction::Reject)
    }
}

impl Validator {
    /// Fetch from bitcoind the prevouts that validating `block` needs but the
    /// synchronous connect path cannot resolve locally (see
    /// [`task::prevouts`]). Failing to obtain them is an error, never a
    /// verdict on the block.
    async fn prefetch_external_prevouts(
        &self,
        block: &Block,
    ) -> Result<HashMap<OutPoint, TxOut>, ConnectBlockError> {
        // A block connects on the enforcer's tip. Below the activation height
        // the rules are never checked, so it needs nothing from the node.
        let height = self.try_get_block_height()?.map_or(0, |tip| tip + 1);
        if !self.rule_params().is_active(height) {
            return Ok(HashMap::new());
        }
        let chain_p2qh: HashSet<OutPoint> = self
            .p2qh_utxos_for(super::spent_outpoints(&block.txdata))?
            .into_keys()
            .collect();
        let prevouts = task::prevouts::prefetch_prevouts_for_blocks(
            &self.mainchain_client,
            std::slice::from_ref(block),
            0,
            &chain_p2qh,
        )
        .await?;
        Ok(prevouts)
    }
}

impl CusfEnforcer for Validator {
    type SyncError = SyncError;
    type InvalidBlockReason = InvalidBlockReason;

    async fn sync_to_tip<Signal>(
        &mut self,
        shutdown_signal: Signal,
        tip: BlockHash,
    ) -> Result<(), SyncToTipError<Self::InvalidBlockReason, Self::SyncError>>
    where
        Signal: Future<Output = ()> + Send,
    {
        let cancel = CancellationToken::new();

        let header_sync_progress_tx = {
            let mut header_sync_progress_rx_write = self.header_sync_progress_rx.write();
            if header_sync_progress_rx_write.is_some() {
                return Err(SyncToTipError::Other(SyncError(
                    task::error::Sync::HeaderSyncInProgress,
                )));
            }
            let (header_sync_progress_tx, header_sync_progress_rx) =
                tokio::sync::watch::channel(HeaderSyncProgress {
                    current_height: None,
                });
            *header_sync_progress_rx_write = Some(header_sync_progress_rx);
            header_sync_progress_tx
        };
        tracing::debug!(block_hash = %tip, "Syncing to tip");

        let handler = BlockHandler::new(&self.dbs, self.network, self.network_params);
        let sync_future = handler.sync_to_tip(
            &self.mainchain_client,
            self.mainchain_rest_client.as_ref(),
            self.mainchain_blocks_dir.clone(),
            tip,
            task::SyncSignals {
                cancel: cancel.clone(),
                header_sync_progress_tx,
                event_tx: self.events_tx.clone(),
            },
        );

        tokio::select! {
            result = sync_future => {
                *self.header_sync_progress_rx.write() = None;
                match result {
                    Ok(None) => Ok(()),
                    // A block was rejected by our rules while syncing: signal the
                    // driver so it `invalidateblock`s and re-syncs.
                    Ok(Some(invalid_block)) => Err(SyncToTipError::InvalidBlock {
                        block_hash: invalid_block.block_hash,
                        reason: InvalidBlockReason(invalid_block.reason),
                    }),
                    Err(err) => Err(SyncToTipError::Other(SyncError(err))),
                }
            }
            _ = shutdown_signal => {
                cancel.cancel();
                *self.header_sync_progress_rx.write() = None;
                Err(SyncToTipError::Other(SyncError(
                    crate::validator::task::error::Sync::Shutdown,
                )))
            }
        }
    }

    type ConnectBlockError = ConnectBlockError;

    async fn connect_block(
        &mut self,
        block: &Block,
    ) -> Result<ConnectBlockAction, Self::ConnectBlockError> {
        // Fetched before entering the write txn. A fetch failure is an
        // error, not a rejection.
        let extra_prevouts = self.prefetch_external_prevouts(block).await?;
        ConnectBlockCommit.connect_block(self, block, extra_prevouts)
    }

    type DisconnectBlockError = DisconnectBlockError;

    async fn disconnect_block(
        &mut self,
        block_hash: BlockHash,
    ) -> Result<DisconnectBlockAction, Self::DisconnectBlockError> {
        let mut rwtxn = self.dbs.write_txn()?;
        let handler = BlockHandler::new(&self.dbs, self.network, self.network_params);
        let mut events = Vec::new();
        let () = handler.disconnect_block(&mut rwtxn, &mut events, block_hash)?;
        rwtxn.commit()?;
        crate::validator::task::broadcast_events(&self.events_tx, events);
        Ok(DisconnectBlockAction::default())
    }

    type AcceptTxError = AcceptTxError;

    fn accept_tx(&mut self, tx: &Transaction) -> Result<TxAcceptAction, Self::AcceptTxError> {
        let mut rwtxn = self.dbs.write_txn()?;
        // A fatal error here isn't something that means we should
        // call out to the `invalidateblock` RPC. It simply means
        // the transaction will not be accepted into the mempool.
        let handler = BlockHandler::new(&self.dbs, self.network, self.network_params);
        let res = if handler.validate_tx(&mut rwtxn, tx)? {
            TxAcceptAction::Accept {
                conflicts_with: HashSet::new(),
                weight_tweak: 0,
            }
        } else {
            TxAcceptAction::Reject
        };
        Ok(res)
    }

    type ValidateBlockError = ValidateBlockError;

    /// Dry-run the enforcer's BIP360+ rules against `block` without mutating any
    /// state (used by `getblocktemplate` proposal mode). `Ok(None)` accepts,
    /// `Ok(Some(reason))` rejects; a block not built on the current tip is
    /// refused as [`NOT_BEST_PREVBLK`].
    ///
    /// The node has not seen a proposed block, so the prevouts the rules need
    /// from it come from its UTXO set (`gettxout`) instead of `getblock`. One
    /// it does not have leaves the spend unverifiable, and the block invalid.
    fn validate_block(&self, block: &Block) -> Result<Option<String>, Self::ValidateBlockError> {
        // A block built on anything but this enforcer's tip (it lags the
        // node, or has no tip yet) cannot be judged: its prevouts may not be
        // indexed here. Answer as the node does for a stale proposal, which
        // callers retry, rather than accept it unchecked.
        let Some(crate::validator::P2qhView {
            height,
            utxos: chain_p2qh,
        }) = self.p2qh_view_on(
            block.header.prev_blockhash,
            super::spent_outpoints(&block.txdata),
        )?
        else {
            return Ok(Some(NOT_BEST_PREVBLK.to_owned()));
        };
        let params = self.rule_params();
        let wanted = task::prevouts::wanted_external_prevouts(block, |outpoint| {
            chain_p2qh.contains_key(outpoint)
        });
        // Called from the template server's async handler; this trait method
        // is synchronous.
        let extra_prevouts = if params.is_active(height) && !wanted.is_empty() {
            tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current().block_on(task::prevouts::fetch_unspent_prevouts(
                    &self.mainchain_client,
                    block.block_hash(),
                    &wanted,
                ))
            })?
        } else {
            HashMap::new()
        };
        match crate::validator::rules::validate_and_diff_block_transactions(
            block,
            height,
            params,
            &chain_p2qh,
            &extra_prevouts,
        ) {
            Ok(_) => Ok(None),
            Err(err) => Ok(Some(format!("{:#}", crate::errors::ErrorChain::new(&err)))),
        }
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::{BlockHash, hashes::Hash as _};
    use cusf_enforcer_mempool::cusf_enforcer::CusfEnforcer as _;

    use super::NOT_BEST_PREVBLK;
    use crate::validator::test_utils::{TestBlockParts, build_test_block, dummy_validator};

    /// A proposal is judged only on this enforcer's tip: without a tip, or
    /// built on another block, it is refused as inconclusive, not accepted.
    #[test]
    fn a_proposal_off_the_tip_is_inconclusive() {
        let dir = temp_dir::TempDir::new().unwrap();
        let validator = dummy_validator(dir.path());
        let genesis = build_test_block(BlockHash::all_zeros(), TestBlockParts::default());
        let on_genesis = build_test_block(genesis.block_hash(), TestBlockParts::default());
        assert_eq!(
            validator.validate_block(&on_genesis).unwrap().as_deref(),
            Some(NOT_BEST_PREVBLK),
            "no tip yet"
        );

        let mut rwtxn = validator.dbs.write_txn().unwrap();
        validator
            .dbs
            .block_hashes
            .put_headers(&mut rwtxn, &[(genesis.header, 0)])
            .unwrap();
        validator
            .dbs
            .current_chain_tip
            .put(&mut rwtxn, &(), &genesis.block_hash())
            .unwrap();
        rwtxn.commit().unwrap();
        assert_eq!(validator.validate_block(&on_genesis).unwrap(), None);

        let elsewhere = build_test_block(on_genesis.block_hash(), TestBlockParts::default());
        assert_eq!(
            validator.validate_block(&elsewhere).unwrap().as_deref(),
            Some(NOT_BEST_PREVBLK),
            "built on a block that is not the tip"
        );
    }
}
