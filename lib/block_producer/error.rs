//! Errors of the block producer.

use bitcoin_jsonrpsee::jsonrpsee::core::client::Error as JsonRpcError;
use connectrpc::ErrorCode;
use cusf_enforcer_mempool::cusf_enforcer::CusfEnforcer;
use miette::Diagnostic;
use thiserror::Error;

use crate::{
    errors::ErrorChain,
    proto::{StatusBuilder, ToStatus},
    validator::Validator,
};

#[derive(Debug, Diagnostic, Error)]
#[error("Bitcoin Core RPC error (`{method}`)")]
#[diagnostic(code(bitcoin_core_rpc_error))]
pub struct BitcoinCoreRPC {
    pub method: String,
    #[source]
    pub error: JsonRpcError,
}

impl BitcoinCoreRPC {
    /// Wraps the error of a failed call to `method`; for `map_err`.
    pub(super) fn of(method: &'static str) -> impl FnOnce(JsonRpcError) -> Self {
        move |error| Self {
            method: method.to_string(),
            error,
        }
    }
}

impl ToStatus for BitcoinCoreRPC {
    fn builder(&self) -> StatusBuilder<'_> {
        const BITCOIN_CORE_RPC_ERROR_H_NOT_FOUND: i32 = -18;
        match &self.error {
            JsonRpcError::Call(err)
                if err.code() == BITCOIN_CORE_RPC_ERROR_H_NOT_FOUND
                    && err.message().contains("No wallet is loaded") =>
            {
                // Try being super precise here. Easy to confuse the /enforcer/ wallet not being
                // loaded with the /bitcoin core/ wallet not being loaded.
                let err_msg = "the underlying Bitcoin Core node has no loaded wallet (fix this: `bitcoin-cli loadwallet WALLET_NAME`)";
                StatusBuilder {
                    code: connectrpc::ErrorCode::FailedPrecondition,
                    fmt_message: Box::new(|f| std::fmt::Display::fmt(err_msg, f)),
                    source: None,
                }
            }
            err => {
                tracing::error!(err_msg = %ErrorChain::new(&err), "unexpected bitcoin core RPC error");
                StatusBuilder::new(err)
            }
        }
    }
}

#[derive(Debug, Diagnostic, Error)]
#[error("failed to consensus encode block")]
#[diagnostic(code(encode_block_error))]
pub struct EncodeBlock(#[from] pub bitcoin::io::Error);

impl ToStatus for EncodeBlock {
    fn builder(&self) -> StatusBuilder<'_> {
        StatusBuilder::new(self)
    }
}

#[derive(Debug, Diagnostic, Error)]
pub enum FetchTransaction {
    #[error(transparent)]
    BitcoinCoreRPC(#[from] BitcoinCoreRPC),
    #[error(transparent)]
    DeserializeHex(#[from] bitcoin::consensus::encode::FromHexError),
}

impl ToStatus for FetchTransaction {
    fn builder(&self) -> StatusBuilder<'_> {
        match self {
            Self::BitcoinCoreRPC(err) => err.builder(),
            Self::DeserializeHex(err) => StatusBuilder::new(err),
        }
    }
}

#[derive(Debug, Diagnostic, Error)]
#[error(
    "failed to fetch block template{}",
    .template_error.as_deref().map(|err| format!(": {err}")).unwrap_or_default()
)]
pub struct GetBlockTemplate {
    #[source]
    pub source: JsonRpcError,
    /// From `BlockProducer::last_gbt_error`
    pub template_error: Option<String>,
}

impl ToStatus for GetBlockTemplate {
    fn builder(&self) -> StatusBuilder<'_> {
        match &self.source {
            // The enforcer's own template server only comes up once the
            // initial mempool sync is done, so a transport error usually
            // means it is still starting.
            JsonRpcError::Transport(_) => {
                StatusBuilder::new(self).code(connectrpc::ErrorCode::Unavailable)
            }
            _ => StatusBuilder::new(self).code(connectrpc::ErrorCode::Internal),
        }
    }
}

#[derive(Debug, Diagnostic, Error)]
pub enum SelectBlockTxs {
    #[error(transparent)]
    GetBlockTemplate(#[from] GetBlockTemplate),
    #[error(
        "generating blocks requires the block template server \
         (`--enable-mempool --enable-block-template-server`)"
    )]
    NoBlockTemplateServer,
    #[error("failed to decode transaction `{txid}` from the block template")]
    DecodeTemplateTransaction {
        txid: bitcoin::Txid,
        source: bitcoin::consensus::encode::Error,
    },
    #[error("negative fee `{fee}` for transaction `{txid}` from the block template")]
    NegativeTemplateTransactionFee {
        txid: bitcoin::Txid,
        fee: bitcoin::SignedAmount,
    },
    /// The block template was built on a different tip than the one the
    /// validator has caught up to. Building on the validator's tip while using
    /// the template's tx set produces a block Core rejects as `inconclusive`,
    /// so bail out and let the caller retry once the two tips agree.
    #[error(
        "block template is built on `{template_tip}`, but the validator tip is `{validator_tip}`"
    )]
    TemplateTipMismatch {
        template_tip: bitcoin::BlockHash,
        validator_tip: bitcoin::BlockHash,
    },
}

impl ToStatus for SelectBlockTxs {
    fn builder(&self) -> StatusBuilder<'_> {
        match self {
            Self::GetBlockTemplate(err) => err.builder(),
            Self::NoBlockTemplateServer => {
                StatusBuilder::new(self).code(connectrpc::ErrorCode::FailedPrecondition)
            }
            Self::DecodeTemplateTransaction { .. }
            | Self::NegativeTemplateTransactionFee { .. } => {
                StatusBuilder::new(self).code(connectrpc::ErrorCode::Internal)
            }
            // Retryable: whichever side is behind just needs to catch up.
            Self::TemplateTipMismatch { .. } => {
                StatusBuilder::new(self).code(connectrpc::ErrorCode::FailedPrecondition)
            }
        }
    }
}

#[derive(Debug, Diagnostic, Error)]
pub enum FinalizeBlock {
    #[error(transparent)]
    GetHeaderInfo(#[from] crate::validator::GetHeaderInfoError),
    #[error(transparent)]
    GetMainchainTip(#[from] crate::validator::GetMainchainTipError),
    #[error(transparent)]
    SystemTime(#[from] std::time::SystemTimeError),
}

impl ToStatus for FinalizeBlock {
    fn builder(&self) -> StatusBuilder<'_> {
        match self {
            Self::GetHeaderInfo(err) => err.builder(),
            Self::GetMainchainTip(err) => err.builder(),
            Self::SystemTime(err) => StatusBuilder::new(err),
        }
    }
}

/// Waiting for the validator's connect-block pipeline to process a block
/// that was just submitted to Bitcoin Core.
#[derive(Debug, Diagnostic, Error)]
pub enum AwaitBlockConnection {
    #[error(
        "timed out waiting for validator to connect block `{block_hash}` after {timeout:?}: \
         the enforcer has fallen behind Bitcoin Core, or rejected the block"
    )]
    Timeout {
        block_hash: bitcoin::BlockHash,
        timeout: std::time::Duration,
    },
    #[error(transparent)]
    TryGetBlockInfos(#[from] crate::validator::TryGetBlockInfosError),
}

impl ToStatus for AwaitBlockConnection {
    fn builder(&self) -> StatusBuilder<'_> {
        match self {
            err @ Self::Timeout { .. } => {
                StatusBuilder::new(err).code(connectrpc::ErrorCode::DeadlineExceeded)
            }
            Self::TryGetBlockInfos(_) => StatusBuilder::new(self),
        }
    }
}

/// Solving a signet block's challenge with the Bitcoin Core node's wallet.
#[derive(Debug, Diagnostic, Error)]
pub enum SignSignetBlock {
    #[error(transparent)]
    BitcoinCoreRPC(#[from] BitcoinCoreRPC),
    #[error("failed to decode the signed signet transaction")]
    DecodeSigned(#[from] bitcoin::consensus::encode::FromHexError),
    #[error(transparent)]
    NoWitnessCommitment(#[from] crate::mining::NoWitnessCommitment),
    #[error("the Bitcoin Core node's wallet cannot solve the signet challenge")]
    Unsolved,
}

impl ToStatus for SignSignetBlock {
    fn builder(&self) -> StatusBuilder<'_> {
        match self {
            Self::BitcoinCoreRPC(err) => err.builder(),
            Self::Unsolved => {
                StatusBuilder::new(self).code(connectrpc::ErrorCode::FailedPrecondition)
            }
            Self::DecodeSigned(_) | Self::NoWitnessCommitment(_) => StatusBuilder::new(self),
        }
    }
}

#[derive(Debug, Diagnostic, Error)]
pub enum Mine {
    #[error(transparent)]
    AwaitBlockConnection(#[from] AwaitBlockConnection),
    #[error(transparent)]
    BitcoinCoreRPC(#[from] BitcoinCoreRPC),
    #[error("block rejected: `{reason}`")]
    BlockRejected { reason: String },
    #[error(transparent)]
    EncodeBlock(#[from] EncodeBlock),
    #[error(transparent)]
    FinalizeBlock(#[from] FinalizeBlock),
    #[error("grinding the block's proof-of-work failed")]
    Grind(#[from] tokio::task::JoinError),
    #[error("no nonce meets the block's target")]
    NonceSpaceExhausted,
    #[error(transparent)]
    SignSignetBlock(#[from] SignSignetBlock),
}

impl ToStatus for Mine {
    fn builder(&self) -> StatusBuilder<'_> {
        match self {
            Self::AwaitBlockConnection(err) => err.builder(),
            Self::BitcoinCoreRPC(err) => err.builder(),
            Self::EncodeBlock(err) => err.builder(),
            Self::FinalizeBlock(err) => err.builder(),
            Self::Grind(_) | Self::NonceSpaceExhausted => StatusBuilder::new(self),
            Self::SignSignetBlock(err) => err.builder(),
            err @ Self::BlockRejected { .. } => {
                StatusBuilder::new(err).message(move |f| write!(f, "{err}"))
            }
        }
    }
}

#[derive(Debug, Diagnostic, Error)]
pub enum VerifyCanMine {
    #[error(transparent)]
    BitcoinCoreRPC(#[from] BitcoinCoreRPC),
    #[error("cannot generate blocks on network (`{0}`)")]
    Network(bitcoin::Network),
    #[error("no signet challenge found")]
    NoSignetChallengeFound,
    #[error("unable to parse signet challenge")]
    ParseSignetChallenge(#[from] bitcoin::address::FromScriptError),
    #[error("signet challenge address (`{0}`) is not in mainchain wallet")]
    SignetChallengeAddressMissing(bitcoin::Address),
}

impl ToStatus for VerifyCanMine {
    fn builder(&self) -> StatusBuilder<'_> {
        match self {
            Self::BitcoinCoreRPC(err) => err.builder(),
            Self::Network(_) | Self::SignetChallengeAddressMissing(_) => {
                StatusBuilder::new(self).code(connectrpc::ErrorCode::FailedPrecondition)
            }
            Self::NoSignetChallengeFound | Self::ParseSignetChallenge(_) => {
                StatusBuilder::new(self)
            }
        }
    }
}

/// Building and mining a single block via the producer.
#[derive(Debug, Diagnostic, Error)]
pub enum GenerateBlock {
    #[error(transparent)]
    Mine(#[from] Mine),
    #[error(transparent)]
    SelectBlockTxs(#[from] SelectBlockTxs),
    #[error(transparent)]
    TryGetMainchainTip(#[from] crate::validator::TryGetMainchainTipError),
    #[error("validator is not synced")]
    ValidatorNotSynced,
}

impl ToStatus for GenerateBlock {
    fn builder(&self) -> StatusBuilder<'_> {
        match self {
            Self::Mine(err) => err.builder(),
            Self::SelectBlockTxs(err) => err.builder(),
            Self::TryGetMainchainTip(err) => err.builder(),
            Self::ValidatorNotSynced => StatusBuilder::new(self),
        }
    }
}

/// `connect_block` for the producer: the validator's error, plus the policy-table
/// maintenance that follows an accepted block. Wallet's `ConnectBlock` wraps this
/// and adds the BDK failures on top.
#[derive(Debug, Diagnostic, Error)]
pub enum ConnectBlock {
    #[error(transparent)]
    Validator(#[from] <Validator as CusfEnforcer>::ConnectBlockError),
}

#[derive(Debug, Diagnostic, Error)]
pub(in crate::block_producer) enum InitialBlockTemplateInner {}

#[derive(Debug, Diagnostic, Error)]
#[error(transparent)]
#[repr(transparent)]
pub struct InitialBlockTemplate(InitialBlockTemplateInner);

impl<Err> From<Err> for InitialBlockTemplate
where
    InitialBlockTemplateInner: From<Err>,
{
    fn from(err: Err) -> Self {
        Self(err.into())
    }
}

#[derive(Debug, Error)]
pub(in crate::block_producer) enum FinalizeBlockTemplateInner {}

#[derive(Debug, Diagnostic, Error)]
#[error(transparent)]
#[repr(transparent)]
pub struct FinalizeBlockTemplate(FinalizeBlockTemplateInner);

impl<Err> From<Err> for FinalizeBlockTemplate
where
    FinalizeBlockTemplateInner: From<Err>,
{
    fn from(err: Err) -> Self {
        Self(err.into())
    }
}

/// Getting a checked spend into the block-template queue.
#[derive(Debug, Diagnostic, Error)]
pub enum QueueSpend {
    #[error(transparent)]
    BitcoinCoreRPC(#[from] BitcoinCoreRPC),
    #[error("input `{outpoint}` is already spent by a queued spend")]
    Conflict { outpoint: bitcoin::OutPoint },
    #[error("feerate {fee_rate} is below the queue's minimum of {min}")]
    FeeTooLow {
        fee_rate: bitcoin::FeeRate,
        min: bitcoin::FeeRate,
    },
    #[error(transparent)]
    FinalizeBlock(#[from] FinalizeBlock),
    #[error("the spend queue is full and feerate {fee_rate} does not outbid enough of it")]
    QueueFull { fee_rate: bitcoin::FeeRate },
    #[error("the node would reject a block with this spend: `{reason}`")]
    RejectedByNode { reason: String },
    #[error("the queue or the chain changed while the spend was being checked; submit it again")]
    TipMoved,
    #[error("the spend would join a queued package of more than {limit} spends")]
    TooManyQueuedRelatives { limit: usize },
}

impl ToStatus for QueueSpend {
    fn builder(&self) -> StatusBuilder<'_> {
        match self {
            Self::BitcoinCoreRPC(err) => err.builder(),
            Self::FinalizeBlock(err) => err.builder(),
            Self::Conflict { .. }
            | Self::FeeTooLow { .. }
            | Self::TooManyQueuedRelatives { .. } => {
                StatusBuilder::new(self).code(ErrorCode::FailedPrecondition)
            }
            Self::QueueFull { .. } => StatusBuilder::new(self).code(ErrorCode::ResourceExhausted),
            Self::RejectedByNode { .. } => {
                StatusBuilder::new(self).code(ErrorCode::InvalidArgument)
            }
            Self::TipMoved => StatusBuilder::new(self).code(ErrorCode::Unavailable),
        }
    }
}

/// Submitting a tapscript spend for block-template injection.
#[derive(Debug, Diagnostic, Error)]
pub enum SubmitTapscriptSpend {
    #[error(transparent)]
    BitcoinCoreRPC(#[from] BitcoinCoreRPC),
    #[error("prevout `{outpoint}` from the node could not be decoded: {reason}")]
    DecodePrevout {
        outpoint: bitcoin::OutPoint,
        reason: String,
    },
    #[error(transparent)]
    GetP2qhUtxos(#[from] crate::validator::GetP2qhUtxosError),
    #[error(
        "input {input_index} prevout `{outpoint}` is an immature coinbase \
         ({confirmations} confirmations)"
    )]
    ImmatureCoinbase {
        input_index: usize,
        outpoint: bitcoin::OutPoint,
        confirmations: u32,
    },
    #[error("the spend breaks a BIP360+ rule")]
    Invalid(#[source] crate::validator::rules::RuleError),
    #[error("outputs ({outputs}) exceed inputs ({inputs})")]
    NegativeFee {
        inputs: bitcoin::Amount,
        outputs: bitcoin::Amount,
    },
    #[error(
        "this enforcer is not serving block templates \
         (`--enable-mempool --enable-block-template-server`); a queued spend would never be mined"
    )]
    NoBlockTemplateServer,
    #[error("BIP360+ rules are not active at height {height} (activation height {activation})")]
    NotActive { height: u32, activation: u32 },
    #[error("the validator is not synced yet")]
    NotSynced,
    #[error(
        "no input reveals a BIP360+ tapscript leaf; P2QH spends use WalletService.SpendP2qh, \
         anything else `sendrawtransaction`"
    )]
    NotTapscriptSpend,
    #[error("input {input_index} prevout `{outpoint}` is unknown to the node or already spent")]
    PrevoutUnavailable {
        input_index: usize,
        outpoint: bitcoin::OutPoint,
    },
    #[error("input {input_index} prevout `{outpoint}` is unconfirmed; confirm it first")]
    PrevoutUnconfirmed {
        input_index: usize,
        outpoint: bitcoin::OutPoint,
    },
    #[error(transparent)]
    QueueSpend(#[from] QueueSpend),
    #[error("transaction has {inputs} inputs; the limit is {max}")]
    TooManyInputs { inputs: usize, max: usize },
    #[error("transaction weight {weight} exceeds the limit of {max}")]
    TooHeavy {
        weight: bitcoin::Weight,
        max: bitcoin::Weight,
    },
    #[error(transparent)]
    TryGetHeight(#[from] crate::validator::TryGetMainchainTipHeightError),
    #[error("input or output values overflow")]
    ValueOverflow,
}

impl ToStatus for SubmitTapscriptSpend {
    fn builder(&self) -> StatusBuilder<'_> {
        match self {
            Self::BitcoinCoreRPC(err) => err.builder(),
            Self::GetP2qhUtxos(err) => err.builder(),
            Self::QueueSpend(err) => err.builder(),
            Self::TryGetHeight(err) => err.builder(),
            Self::ImmatureCoinbase { .. }
            | Self::NoBlockTemplateServer
            | Self::NotActive { .. }
            | Self::NotSynced
            | Self::PrevoutUnavailable { .. }
            | Self::PrevoutUnconfirmed { .. } => {
                StatusBuilder::new(self).code(ErrorCode::FailedPrecondition)
            }
            // The full chain (tx → input → opcode) is what the submitter needs.
            err @ Self::Invalid(_) => StatusBuilder::new(err)
                .code(ErrorCode::InvalidArgument)
                .message(move |f| write!(f, "{}", ErrorChain::new(err))),
            Self::NegativeFee { .. }
            | Self::NotTapscriptSpend
            | Self::TooHeavy { .. }
            | Self::TooManyInputs { .. }
            | Self::ValueOverflow => StatusBuilder::new(self).code(ErrorCode::InvalidArgument),
            Self::DecodePrevout { .. } => StatusBuilder::new(self).code(ErrorCode::Internal),
        }
    }
}
