//! Fail-closed Tapscript interpreter for BIP360+ leaf enforcement.
//!
//! This executes a revealed Taproot v1 (leaf version `0xc0`) leaf that contains
//! a BIP360+ opcode, under BIP342 semantics, and requires it to evaluate to a
//! single truthy element. Because the BIP360+ opcodes are `OP_SUCCESSx`, stock
//! Bitcoin Core deems the entire leaf valid without executing any of it — not
//! its signatures, timelocks or branches — so this interpreter runs all of it:
//! every BIP342 opcode, conditionals with the MINIMALIF rule,
//! `OP_CODESEPARATOR`, the altstack, the 1000-element and 520-byte limits, and
//! the validation-weight budget (50 per signature check, 60 per `OP_VAULT` as
//! BIP345 sets, plus one per byte of the script it rebuilds). Signatures are
//! verified with `libsecp256k1` over a BIP341 sighash built here, its
//! per-transaction hashes computed once, and tested against the `bitcoin`
//! crate's.
//!
//! It is stricter than the BIPs in five places, all fail-closed: numeric
//! arguments must be minimally encoded; a non-empty signature against a
//! non-32-byte public key fails instead of succeeding as an unknown key type;
//! (in [`super`]) an enforced leaf may not carry an annex; an `OP_VAULT`
//! input's revault amount may not exceed its value; and `OP_VAULT` pays budget
//! for every byte of the leaf-update script it hashes.
//!
//! Fail-closed is the guiding rule: any underflow, oversized element, malformed
//! script, invalid opcode, missing prevout, bad signature, unmet timelock,
//! exhausted budget, or non-true final stack is a rejection.

use std::{
    cell::{OnceCell, RefCell},
    collections::HashMap,
};

use bitcoin::{
    Amount, Script, ScriptBuf, Sequence, Transaction, TxOut,
    blockdata::opcodes::{Class, ClassifyContext, Opcode, all as opcodes},
    consensus::{Encodable, encode::serialize as consensus_serialize},
    hashes::{Hash as _, HashEngine as _, hash160, ripemd160, sha1, sha256, sha256d},
    key::TapTweak as _,
    script::{Instruction, read_scriptbool, write_scriptint},
    secp256k1::{Message, Secp256k1, VerifyOnly, XOnlyPublicKey},
    sighash::{TapSighash, TapSighashType},
    taproot::{ControlBlock, LeafVersion, TapLeafHash, TapNodeHash},
};
use thiserror::Error;

use super::{OP_CAT, OP_CTV, OP_VAULT, OP_VAULT_RECOVER, ValidationMode};

/// BIP119 template-hash size, the only `OP_CHECKTEMPLATEVERIFY` argument
/// length that is checked.
const CTV_HASH_LEN: usize = 32;
/// BIP345 `<recovery-sPK-hash>` size.
const RECOVERY_SPK_HASH_LEN: usize = 32;

/// Maximum size (bytes) of a single stack element (BIP347 keeps the 520-byte
/// script-element limit for `OP_CAT`).
const MAX_SCRIPT_ELEMENT_SIZE: usize = 520;

/// Maximum number of elements on the stack at any point (matches Bitcoin's
/// `MAX_STACK_SIZE`).
const MAX_STACK_SIZE: usize = 1000;

/// BIP112 nSequence flags (relative timelock).
const SEQUENCE_LOCKTIME_DISABLE_FLAG: i64 = 1 << 31;
const SEQUENCE_LOCKTIME_TYPE_FLAG: i64 = 1 << 22;
const SEQUENCE_LOCKTIME_MASK: i64 = 0x0000_ffff;

/// BIP65 locktime threshold: below is a block height, at/above is a unix time.
const LOCKTIME_THRESHOLD: i64 = 500_000_000;

/// BIP341 codeseparator position when no `OP_CODESEPARATOR` has executed.
const NO_CODESEPARATOR: u32 = 0xffff_ffff;

/// BIP342 validation-weight budget: it starts at the witness size plus this,
/// and every signature check with a non-empty signature spends the next.
const VALIDATION_WEIGHT_OFFSET: i64 = 50;
const VALIDATION_WEIGHT_PER_SIGOP_PASSED: i64 = 50;
/// What `OP_VAULT` spends from the budget (BIP345), before one more per byte
/// of the leaf-update script it rebuilds and hashes.
const VALIDATION_WEIGHT_PER_OP_VAULT: i64 = 60;

#[derive(Debug, Eq, Error, PartialEq)]
pub enum InterpError {
    #[error("an enforced leaf may not carry an annex")]
    AnnexNotAllowed,
    #[error("non-minimally-encoded or oversized CScriptNum")]
    BadScriptNum,
    #[error("malformed BIP341 taproot signature encoding")]
    BadSignatureEncoding,
    #[error("script left {n} elements; exactly one is required")]
    CleanStackRequired { n: usize },
    #[error(
        "OP_CHECKTEMPLATEVERIFY argument is not {CTV_HASH_LEN} bytes (got {len}): rejected by \
         policy (a NOP in consensus, BIP119)"
    )]
    CtvBadHashLen { len: usize },
    #[error("OP_CHECKTEMPLATEVERIFY template hash mismatch")]
    CtvTemplateMismatch,
    #[error("stack element exceeds {MAX_SCRIPT_ELEMENT_SIZE} bytes (got {size})")]
    ElementTooLarge { size: usize },
    #[error("script evaluated to false")]
    EvalFalse,
    #[error("opcode {opcode} is invalid in an enforced tapscript leaf")]
    InvalidOpcode { opcode: Opcode },
    #[error("leaf script could not be parsed")]
    MalformedScript,
    #[error("OP_IF / OP_NOTIF argument is not empty or 0x01 (BIP342 MINIMALIF)")]
    MinimalIf,
    #[error("required prevout is unavailable (fail-closed)")]
    MissingPrevout,
    #[error("schnorr signature verification failed")]
    SchnorrVerifyFailed,
    #[error("failed to compute BIP341 sighash")]
    SighashError,
    #[error("stack exceeds {MAX_STACK_SIZE} elements")]
    StackOverflow,
    #[error("stack underflow executing opcode {opcode:#04x}")]
    StackUnderflow { opcode: u8 },
    #[error("relative/absolute timelock not satisfied")]
    TimelockNotSatisfied,
    #[error("unbalanced OP_IF / OP_NOTIF / OP_ELSE / OP_ENDIF")]
    UnbalancedConditional,
    #[error("unsupported public key type (len {len}); only 32-byte x-only keys are allowed")]
    UnknownPubkeyType { len: usize },
    #[error("BIP342 validation-weight budget exceeded")]
    ValidationWeightExceeded,
    #[error("OP_VAULT stack is malformed")]
    VaultBadStack,
    #[error("OP_VAULT_RECOVER hash argument is not {RECOVERY_SPK_HASH_LEN} bytes (got {len})")]
    VaultRecoverBadHashLen { len: usize },
    #[error("OP_VAULT_RECOVER recovery output scriptPubKey hash mismatch")]
    VaultRecoverMismatch,
    #[error("OP_VAULT revault output scriptPubKey does not match the input")]
    VaultRevaultMismatch,
    #[error("OP_VAULT trigger output taptree does not match the leaf-update reconstruction")]
    VaultTriggerMismatch,
    #[error("OP_VAULT trigger output is not a v1 witness program")]
    VaultTriggerNotV1,
    #[error("OP_VAULT value-preservation deferred check failed")]
    VaultValueNotPreserved,
    #[error("OP_VERIFY / *VERIFY failed")]
    VerifyFailed,
}

/// A deferred, cross-input value-preservation check (BIP345 "Deferred check
/// evaluation"). Queued during per-input execution, evaluated once after every
/// input's leaf has run, so batched vault spends aggregate into shared outputs.
#[derive(Debug)]
pub(super) enum DeferredCheck {
    /// Queued by `OP_VAULT`: `input_amount - revault_amount` must land in the
    /// trigger output, and `revault_amount` (if non-zero) in the revault output.
    Trigger {
        input_amount: u64,
        revault_amount: u64,
        trigger_idx: usize,
        /// The revault output, present exactly when `revault_amount` is
        /// non-zero.
        revault_idx: Option<usize>,
    },
    /// Queued by `OP_VAULT_RECOVER`: the whole `input_amount` must land in the
    /// recovery output.
    Recovery {
        input_amount: u64,
        recovery_idx: usize,
    },
}

/// Per-transaction caches shared by every enforced leaf in it, so repeating an
/// opcode never re-hashes the whole transaction, or a whole output.
pub(super) struct TxCache {
    /// The BIP341 signature-message hashes over every input or output.
    sighash: OnceCell<SigMsgHashes>,
    /// BIP341 `sha_single_output`, per output index.
    single_output_hashes: RefCell<HashMap<usize, [u8; 32]>>,
    ctv: OnceCell<CtvTxHashes>,
    /// BIP345 recovery-scriptPubKey hash, per output index.
    recovery_spk_hashes: RefCell<HashMap<usize, [u8; 32]>>,
    secp: Secp256k1<VerifyOnly>,
}

impl TxCache {
    pub fn new() -> Self {
        Self {
            sighash: OnceCell::new(),
            single_output_hashes: RefCell::default(),
            ctv: OnceCell::new(),
            recovery_spk_hashes: RefCell::default(),
            secp: Secp256k1::verification_only(),
        }
    }
}

/// The parts of a BIP341 signature message that cover every input or every
/// output, the same for each signature in a transaction.
struct SigMsgHashes {
    prevouts: [u8; 32],
    amounts: [u8; 32],
    script_pubkeys: [u8; 32],
    sequences: [u8; 32],
    outputs: [u8; 32],
}

impl SigMsgHashes {
    fn new(tx: &Transaction, prevouts: &[TxOut]) -> Self {
        Self {
            prevouts: sha256_concat(tx.input.iter().map(|i| &i.previous_output)),
            amounts: sha256_concat(prevouts.iter().map(|p| &p.value)),
            script_pubkeys: sha256_concat(prevouts.iter().map(|p| &p.script_pubkey)),
            sequences: sha256_concat(tx.input.iter().map(|i| &i.sequence)),
            outputs: sha256_concat(&tx.output),
        }
    }
}

/// SHA256 of the concatenated consensus encodings of `items`.
fn sha256_concat<'a, T: Encodable + 'a>(items: impl IntoIterator<Item = &'a T>) -> [u8; 32] {
    let mut engine = sha256::Hash::engine();
    for item in items {
        item.consensus_encode(&mut engine)
            .expect("hash engines don't error");
    }
    sha256::Hash::from_engine(engine).to_byte_array()
}

/// The BIP342 tapscript signature hash for input `ctx.input_index` under
/// `hash_type`, with no annex (enforced leaves carry none): the BIP341
/// signature message with `ext_flag = 1`, then `TaggedHash("TapSighash", 0x00
/// || msg)`. Built here rather than by rust-bitcoin's `SighashCache`, which
/// re-hashes the output on every SIGHASH_SINGLE check; a leaf repeating such a
/// check against one large output would cost quadratic hashing.
fn tapscript_sighash(
    ctx: &LeafContext,
    hash_type: TapSighashType,
    codesep: u32,
) -> Result<[u8; 32], InterpError> {
    let tx = ctx.tx;
    let byte = hash_type as u8;
    let anyone_can_pay = byte & 0x80 != 0;
    let output_type = byte & 0x03;
    let mut msg = Vec::with_capacity(256);
    msg.push(0x00); // sighash epoch
    msg.push(byte);
    msg.extend_from_slice(&tx.version.0.to_le_bytes());
    msg.extend_from_slice(&tx.lock_time.to_consensus_u32().to_le_bytes());
    let hashes = || -> Result<&SigMsgHashes, InterpError> {
        let all = ctx.all_prevouts.ok_or(InterpError::MissingPrevout)?;
        Ok(ctx.cache.sighash.get_or_init(|| SigMsgHashes::new(tx, all)))
    };
    if !anyone_can_pay {
        let hashes = hashes()?;
        msg.extend_from_slice(&hashes.prevouts);
        msg.extend_from_slice(&hashes.amounts);
        msg.extend_from_slice(&hashes.script_pubkeys);
        msg.extend_from_slice(&hashes.sequences);
    }
    // SIGHASH_DEFAULT (0) and SIGHASH_ALL (1) commit to every output.
    if output_type < 2 {
        msg.extend_from_slice(&hashes()?.outputs);
    }
    msg.push(0x02); // spend_type: ext_flag 1, no annex
    let input = &tx.input[ctx.input_index];
    if anyone_can_pay {
        let txout = ctx.input_txout.ok_or(InterpError::MissingPrevout)?;
        msg.extend_from_slice(&consensus_serialize(&input.previous_output));
        msg.extend_from_slice(&consensus_serialize(&txout.value));
        msg.extend_from_slice(&consensus_serialize(&txout.script_pubkey));
        msg.extend_from_slice(&consensus_serialize(&input.sequence));
    } else {
        msg.extend_from_slice(&(ctx.input_index as u32).to_le_bytes());
    }
    if output_type == 3 {
        let output = tx
            .output
            .get(ctx.input_index)
            .ok_or(InterpError::SighashError)?;
        let hash = *ctx
            .cache
            .single_output_hashes
            .borrow_mut()
            .entry(ctx.input_index)
            .or_insert_with(|| sha256::Hash::hash(&consensus_serialize(output)).to_byte_array());
        msg.extend_from_slice(&hash);
    }
    msg.extend_from_slice(ctx.leaf_hash.as_byte_array());
    msg.push(0x00); // key_version
    msg.extend_from_slice(&codesep.to_le_bytes());
    Ok(TapSighash::hash(&msg).to_byte_array())
}

/// Read-only per-input context threaded through leaf execution. Bundles the
/// transaction introspection surface the BIP360+ opcodes need.
pub(super) struct LeafContext<'a> {
    pub tx: &'a Transaction,
    pub input_index: usize,
    /// Every input's prevout in input order, for the committing
    /// (non-ANYONECANPAY) BIP341 sighash; `None` if any is unresolved.
    pub all_prevouts: Option<&'a [TxOut]>,
    /// The transaction's caches, shared by every enforced leaf in it.
    pub cache: &'a TxCache,
    /// The prevout of the input being executed (`None` if unresolved → the
    /// opcodes that need it fail closed).
    pub input_txout: Option<&'a TxOut>,
    /// Decoded control block of this script-path spend — its internal key and
    /// merkle branch drive OP_VAULT taptree reconstruction.
    pub control: &'a ControlBlock,
    /// The revealed leaf script being executed, and its BIP341 leaf hash.
    pub leaf: &'a Script,
    pub leaf_hash: TapLeafHash,
    /// The fork's replay-protection `nLockTime`, which never satisfies
    /// OP_CHECKLOCKTIMEVERIFY. `None` on Bitcoin.
    pub replay_protection_lock_time: Option<u32>,
    /// Consensus (block-connect) or policy (mempool / submission) rules.
    pub mode: ValidationMode,
}

/// A BIP342 execution state: the stack and altstack of byte-vector elements,
/// the validation-weight budget left, the last executed `OP_CODESEPARATOR`
/// position, and the opcode being executed (for underflow errors).
struct Stack {
    items: Vec<Vec<u8>>,
    alt: Vec<Vec<u8>>,
    budget: i64,
    codesep: u32,
    opcode: u8,
}

impl Stack {
    fn new(initial: Vec<Vec<u8>>, budget: i64) -> Result<Self, InterpError> {
        for item in &initial {
            if item.len() > MAX_SCRIPT_ELEMENT_SIZE {
                return Err(InterpError::ElementTooLarge { size: item.len() });
            }
        }
        if initial.len() > MAX_STACK_SIZE {
            return Err(InterpError::StackOverflow);
        }
        Ok(Self {
            items: initial,
            alt: Vec::new(),
            budget,
            codesep: NO_CODESEPARATOR,
            opcode: 0,
        })
    }

    fn underflow(&self) -> InterpError {
        InterpError::StackUnderflow {
            opcode: self.opcode,
        }
    }

    fn push(&mut self, item: Vec<u8>) -> Result<(), InterpError> {
        if item.len() > MAX_SCRIPT_ELEMENT_SIZE {
            return Err(InterpError::ElementTooLarge { size: item.len() });
        }
        self.items.push(item);
        if self.items.len() + self.alt.len() > MAX_STACK_SIZE {
            return Err(InterpError::StackOverflow);
        }
        Ok(())
    }

    fn push_num(&mut self, n: i64) -> Result<(), InterpError> {
        let mut buf = [0u8; 8];
        let len = write_scriptint(&mut buf, n);
        self.push(buf[..len].to_vec())
    }

    fn pop(&mut self) -> Result<Vec<u8>, InterpError> {
        self.items.pop().ok_or_else(|| self.underflow())
    }

    /// Pop a 4-byte `CScriptNum` operand.
    fn num(&mut self) -> Result<i64, InterpError> {
        read_scriptnum(&self.pop()?, 4)
    }

    /// Peek the top element without popping (for verify-in-place opcodes).
    fn top(&self) -> Result<&[u8], InterpError> {
        self.items
            .last()
            .map(Vec::as_slice)
            .ok_or_else(|| self.underflow())
    }

    /// A copy of the element `depth` below the top (0 is the top).
    fn peek(&self, depth: usize) -> Result<Vec<u8>, InterpError> {
        let index = self.items.len().checked_sub(depth + 1);
        index
            .map(|i| self.items[i].clone())
            .ok_or_else(|| self.underflow())
    }

    /// Remove the element `depth` below the top (0 is the top).
    fn take(&mut self, depth: usize) -> Result<Vec<u8>, InterpError> {
        let index = self.items.len().checked_sub(depth + 1);
        index
            .map(|i| self.items.remove(i))
            .ok_or_else(|| self.underflow())
    }

    fn charge(&mut self, cost: i64) -> Result<(), InterpError> {
        self.budget -= cost;
        if self.budget < 0 {
            return Err(InterpError::ValidationWeightExceeded);
        }
        Ok(())
    }
}

/// Decode a minimally-encoded `CScriptNum` (little-endian, sign-magnitude) of at
/// most `max_len` bytes. Rejects non-minimal encodings and over-length inputs
/// fail-closed. Empty is zero.
fn read_scriptnum(bytes: &[u8], max_len: usize) -> Result<i64, InterpError> {
    if bytes.len() > max_len {
        return Err(InterpError::BadScriptNum);
    }
    if bytes.is_empty() {
        return Ok(0);
    }
    // Minimal-encoding: the most-significant byte must not be 0x00/0x80 unless it
    // provides the sign bit for a set high bit in the next-most-significant byte.
    let last = bytes[bytes.len() - 1];
    if last & 0x7f == 0 && (bytes.len() <= 1 || bytes[bytes.len() - 2] & 0x80 == 0) {
        return Err(InterpError::BadScriptNum);
    }
    let mut result: i64 = 0;
    for (i, &b) in bytes.iter().enumerate() {
        result |= (b as i64) << (8 * i);
    }
    if last & 0x80 != 0 {
        // Negative: clear the sign bit of the top byte and negate.
        let sign_bit = 0x80i64 << (8 * (bytes.len() - 1));
        Ok(-(result & !sign_bit))
    } else {
        Ok(result)
    }
}

/// Append the minimal push encoding of `data` to `out`, as the reference
/// OP_VAULT implementation's `PushAll` does. Consensus-critical: the rebuilt
/// leaf-update script must byte-match the one the trigger output commits to,
/// so a wallet builds the withdrawal leaf with this too.
pub(crate) fn push_minimal(out: &mut Vec<u8>, data: &[u8]) {
    match data {
        [] => out.push(0x00),               // OP_0
        [b @ 1..=16] => out.push(0x50 + b), // OP_1 (0x51) ..= OP_16 (0x60)
        [0x81] => out.push(0x4f),           // OP_1NEGATE
        _ => {
            let len = data.len();
            if len < 0x4c {
                out.push(len as u8);
            } else if len <= 0xff {
                out.push(opcodes::OP_PUSHDATA1.to_u8());
                out.push(len as u8);
            } else {
                // BIP347 caps elements at 520 bytes, so PUSHDATA2 is widest.
                out.push(opcodes::OP_PUSHDATA2.to_u8());
                out.extend_from_slice(&(len as u16).to_le_bytes());
            }
            out.extend_from_slice(data);
        }
    }
}

/// BIP340 tagged hash: `SHA256(SHA256(tag) || SHA256(tag) || msg)`.
pub(crate) fn tagged_hash(tag: &[u8], msg: &[u8]) -> [u8; 32] {
    let tag_hash = sha256::Hash::hash(tag);
    let mut eng = sha256::Hash::engine();
    eng.input(tag_hash.as_ref());
    eng.input(tag_hash.as_ref());
    eng.input(msg);
    sha256::Hash::from_engine(eng).to_byte_array()
}

/// BIP345 `tagged_hash("VaultRecoverySPK", CompactSize(len(spk)) || spk)`.
pub(crate) fn vault_recovery_spk_hash(spk: &Script) -> [u8; 32] {
    tagged_hash(b"VaultRecoverySPK", &consensus_serialize(spk))
}

/// The variable-length parts of a transaction's BIP119
/// `DefaultCheckTemplateVerifyHash`: its scriptSigs hash (only if any input has
/// a non-empty scriptSig), sequences hash and outputs hash. BIP119 requires
/// computing these once per transaction, not per `OP_CHECKTEMPLATEVERIFY`, or a
/// leaf repeating the opcode costs quadratic hashing.
struct CtvTxHashes {
    scriptsigs: Option<[u8; 32]>,
    sequences: [u8; 32],
    outputs: [u8; 32],
}

impl CtvTxHashes {
    fn new(tx: &Transaction) -> Self {
        let scriptsigs = tx
            .input
            .iter()
            .any(|i| !i.script_sig.is_empty())
            .then(|| sha256_concat(tx.input.iter().map(|i| &i.script_sig)));
        Self {
            scriptsigs,
            sequences: sha256_concat(tx.input.iter().map(|i| &i.sequence)),
            outputs: sha256_concat(&tx.output),
        }
    }

    /// Single-SHA256 over: nVersion (4 LE signed), nLockTime (4 LE), the
    /// scriptSigs hash (if any), input count (4 LE), the sequences hash, output
    /// count (4 LE), the outputs hash, and the input index (4 LE).
    fn hash(&self, tx: &Transaction, input_index: usize) -> [u8; 32] {
        let mut r = Vec::with_capacity(4 + 4 + 32 + 4 + 32 + 4 + 32 + 4);
        r.extend_from_slice(&tx.version.0.to_le_bytes());
        r.extend_from_slice(&tx.lock_time.to_consensus_u32().to_le_bytes());
        if let Some(scriptsigs) = &self.scriptsigs {
            r.extend_from_slice(scriptsigs);
        }
        r.extend_from_slice(&(tx.input.len() as u32).to_le_bytes());
        r.extend_from_slice(&self.sequences);
        r.extend_from_slice(&(tx.output.len() as u32).to_le_bytes());
        r.extend_from_slice(&self.outputs);
        r.extend_from_slice(&(input_index as u32).to_le_bytes());
        sha256::Hash::hash(&r).to_byte_array()
    }
}

/// BIP119 `DefaultCheckTemplateVerifyHash` of `tx` at `input_index`.
pub fn default_check_template_verify_hash(tx: &Transaction, input_index: usize) -> [u8; 32] {
    CtvTxHashes::new(tx).hash(tx, input_index)
}

/// Reconstruct the expected *triggerOut* v1 witness program for an `OP_VAULT`
/// tapleaf-update: substitute the executing leaf with `leaf_update` and fold the
/// (unchanged) merkle branch back to an output key. Mirrors
/// [`bitcoin::taproot::ControlBlock::verify_taproot_commitment`] with the leaf
/// hash swapped. The witness program is the x-only output key, so a single
/// byte-compare covers both output-key parities.
fn reconstruct_trigger_spk(
    secp: &Secp256k1<VerifyOnly>,
    control: &ControlBlock,
    leaf_update: &Script,
) -> ScriptBuf {
    let mut node = TapNodeHash::from_script(leaf_update, LeafVersion::TapScript);
    for elem in control.merkle_branch.as_slice() {
        node = TapNodeHash::from_node_hashes(node, *elem);
    }
    let (output_key, _parity) = control.internal_key.tap_tweak(secp, Some(node));
    ScriptBuf::new_p2tr_tweaked(output_key)
}

/// BIP342 signature check for `OP_CHECKSIG*`: a non-empty signature spends
/// budget and must verify, an empty one is a false result, and an empty public
/// key always fails.
fn check_sig(
    stack: &mut Stack,
    sig: &[u8],
    pubkey: &[u8],
    ctx: &LeafContext,
) -> Result<bool, InterpError> {
    if !sig.is_empty() {
        stack.charge(VALIDATION_WEIGHT_PER_SIGOP_PASSED)?;
    }
    if pubkey.is_empty() {
        return Err(InterpError::UnknownPubkeyType { len: 0 });
    }
    if sig.is_empty() {
        return Ok(false);
    }
    verify_schnorr(sig, pubkey, stack.codesep, ctx)?;
    Ok(true)
}

/// Verify a BIP342 taproot script-path Schnorr signature for the current input,
/// committing to `codesep`. Anything but a valid signature is an error: bad
/// encoding, unknown pubkey type, missing prevout, sighash failure, or a
/// signature that does not verify.
fn verify_schnorr(
    sig_bytes: &[u8],
    pubkey_bytes: &[u8],
    codesep: u32,
    ctx: &LeafContext,
) -> Result<(), InterpError> {
    if pubkey_bytes.len() != 32 {
        // BIP342 treats other lengths as "unknown pubkey type" (upgradeable). We
        // fail closed instead: vault auth keys are 32-byte x-only, and honoring
        // the always-succeed upgrade path here would be a bypass vector.
        return Err(InterpError::UnknownPubkeyType {
            len: pubkey_bytes.len(),
        });
    }
    let xonly =
        XOnlyPublicKey::from_slice(pubkey_bytes).map_err(|_| InterpError::UnknownPubkeyType {
            len: pubkey_bytes.len(),
        })?;
    let sig = bitcoin::taproot::Signature::from_slice(sig_bytes)
        .map_err(|_| InterpError::BadSignatureEncoding)?;
    // BIP341: an explicit 0x00 hash type is invalid; rust-bitcoin accepts it.
    if sig_bytes.len() == 65 && sig.sighash_type == TapSighashType::Default {
        return Err(InterpError::BadSignatureEncoding);
    }

    let sighash = tapscript_sighash(ctx, sig.sighash_type, codesep)?;
    // The free `schnorr::verify` needs secp256k1's `global-context` feature
    // (not enabled); the context method is the non-global path.
    let msg = Message::from_digest(sighash);
    ctx.cache
        .secp
        .verify_schnorr(&sig.signature, &msg, &xonly)
        .map_err(|_| InterpError::SchnorrVerifyFailed)
}

/// BIP112 `CheckSequence` for `OP_CHECKSEQUENCEVERIFY` (relative timelock).
fn check_sequence(n: i64, tx: &Transaction, input_index: usize) -> Result<(), InterpError> {
    // A stack argument with the disable bit set makes OP_CSV a no-op (BIP112).
    if n & SEQUENCE_LOCKTIME_DISABLE_FLAG != 0 {
        return Ok(());
    }
    if (tx.version.0 as u32) < 2 {
        return Err(InterpError::TimelockNotSatisfied);
    }
    let tx_seq = tx.input[input_index].sequence.to_consensus_u32() as i64;
    if tx_seq & SEQUENCE_LOCKTIME_DISABLE_FLAG != 0 {
        return Err(InterpError::TimelockNotSatisfied);
    }
    let mask = SEQUENCE_LOCKTIME_TYPE_FLAG | SEQUENCE_LOCKTIME_MASK;
    let tx_masked = tx_seq & mask;
    let n_masked = n & mask;
    let same_type =
        (tx_masked < SEQUENCE_LOCKTIME_TYPE_FLAG) == (n_masked < SEQUENCE_LOCKTIME_TYPE_FLAG);
    if !same_type || tx_masked < n_masked {
        return Err(InterpError::TimelockNotSatisfied);
    }
    Ok(())
}

/// BIP65 `CheckLockTime` for `OP_CHECKLOCKTIMEVERIFY` (absolute timelock).
///
/// On a fork with replay protection, a transaction whose `nLockTime` is the
/// fork's replay-protection value never satisfies it, as on the fork's own
/// nodes: that value sits just below the height/time threshold, so it would
/// otherwise satisfy every height lock.
fn check_locktime(
    n: i64,
    tx: &Transaction,
    input_index: usize,
    replay_protection_lock_time: Option<u32>,
) -> Result<(), InterpError> {
    let tx_lock_u32 = tx.lock_time.to_consensus_u32();
    if replay_protection_lock_time == Some(tx_lock_u32) {
        return Err(InterpError::TimelockNotSatisfied);
    }
    let tx_lock = i64::from(tx_lock_u32);
    let same_type = (tx_lock < LOCKTIME_THRESHOLD) == (n < LOCKTIME_THRESHOLD);
    if !same_type || n > tx_lock {
        return Err(InterpError::TimelockNotSatisfied);
    }
    if tx.input[input_index].sequence == Sequence::MAX {
        return Err(InterpError::TimelockNotSatisfied);
    }
    Ok(())
}

/// Execute a revealed BIP360+ leaf against the initial witness stack, queuing any
/// cross-input deferred value checks into `deferred`. Returns `Ok(())` iff
/// execution leaves exactly one truthy element.
pub(super) fn execute_leaf(
    ctx: &LeafContext,
    initial_stack: Vec<Vec<u8>>,
    deferred: &mut Vec<DeferredCheck>,
) -> Result<(), InterpError> {
    let witness_size = ctx.tx.input[ctx.input_index].witness.size() as i64;
    let mut stack = Stack::new(initial_stack, VALIDATION_WEIGHT_OFFSET + witness_size)?;
    // One entry per open OP_IF / OP_NOTIF, and how many of them are false; an
    // opcode executes only when none is.
    let mut branches: Vec<bool> = Vec::new();
    let mut false_branches = 0usize;

    for (position, instruction) in ctx.leaf.instructions().enumerate() {
        let op = match instruction.map_err(|_| InterpError::MalformedScript)? {
            Instruction::PushBytes(bytes) => {
                // An oversized push fails even in an unexecuted branch.
                if bytes.len() > MAX_SCRIPT_ELEMENT_SIZE {
                    return Err(InterpError::ElementTooLarge { size: bytes.len() });
                }
                if false_branches == 0 {
                    stack.push(bytes.as_bytes().to_vec())?;
                }
                continue;
            }
            Instruction::Op(op) => op,
        };
        stack.opcode = op.to_u8();
        match op {
            opcodes::OP_IF | opcodes::OP_NOTIF => {
                let mut taken = false;
                if false_branches == 0 {
                    let arg = stack
                        .items
                        .pop()
                        .ok_or(InterpError::UnbalancedConditional)?;
                    if arg.len() > 1 || arg.first().is_some_and(|b| *b != 1) {
                        return Err(InterpError::MinimalIf);
                    }
                    taken = read_scriptbool(&arg) == (op == opcodes::OP_IF);
                }
                false_branches += usize::from(!taken);
                branches.push(taken);
            }
            opcodes::OP_ELSE => {
                let taken = branches
                    .last_mut()
                    .ok_or(InterpError::UnbalancedConditional)?;
                if *taken {
                    false_branches += 1;
                } else {
                    false_branches -= 1;
                }
                *taken = !*taken;
            }
            opcodes::OP_ENDIF => {
                let taken = branches.pop().ok_or(InterpError::UnbalancedConditional)?;
                false_branches -= usize::from(!taken);
            }
            // Invalid even in an unexecuted branch.
            opcodes::OP_VERIF | opcodes::OP_VERNOTIF => {
                return Err(InterpError::InvalidOpcode { opcode: op });
            }
            _ if false_branches > 0 => {}
            opcodes::OP_CODESEPARATOR => stack.codesep = position as u32,
            _ => exec_op(op, &mut stack, ctx, deferred)?,
        }
    }
    if !branches.is_empty() {
        return Err(InterpError::UnbalancedConditional);
    }

    match stack.items.len() {
        1 if read_scriptbool(&stack.items[0]) => Ok(()),
        1 => Err(InterpError::EvalFalse),
        n => Err(InterpError::CleanStackRequired { n }),
    }
}

/// Evaluate the queued deferred checks once all inputs' leaves have executed
/// (BIP345 "Deferred check evaluation"): aggregate expected per-output values and
/// require each designated output to carry at least its accumulated amount.
pub(super) fn evaluate_deferred_checks(
    checks: &[DeferredCheck],
    tx: &Transaction,
) -> Result<(), InterpError> {
    let mut out_map: HashMap<usize, u64> = HashMap::new();
    let mut add = |idx: usize, amount: u64| -> Result<(), InterpError> {
        let entry = out_map.entry(idx).or_insert(0);
        *entry = entry
            .checked_add(amount)
            .ok_or(InterpError::VaultValueNotPreserved)?;
        Ok(())
    };
    for check in checks {
        match *check {
            DeferredCheck::Trigger {
                input_amount,
                revault_amount,
                trigger_idx,
                revault_idx,
            } => {
                let carry = input_amount
                    .checked_sub(revault_amount)
                    .ok_or(InterpError::VaultValueNotPreserved)?;
                add(trigger_idx, carry)?;
                if let Some(revault_idx) = revault_idx {
                    add(revault_idx, revault_amount)?;
                }
            }
            DeferredCheck::Recovery {
                input_amount,
                recovery_idx,
            } => add(recovery_idx, input_amount)?,
        }
    }
    for (idx, amount) in out_map {
        if tx.output[idx].value.to_sat() < amount {
            return Err(InterpError::VaultValueNotPreserved);
        }
    }
    Ok(())
}

fn exec_op(
    op: Opcode,
    stack: &mut Stack,
    ctx: &LeafContext,
    deferred: &mut Vec<DeferredCheck>,
) -> Result<(), InterpError> {
    let byte = op.to_u8();

    // BIP360+ opcodes are dispatched by raw byte: they occupy the high
    // OP_SUCCESSx range (0xfb–0xfe), which the `bitcoin` crate does not give
    // dedicated names — and note our OP_CAT is byte 0xfe, NOT the crate's
    // historical `OP_CAT` (0x7e).
    if byte == OP_CAT {
        let x2 = stack.pop()?;
        let mut cat = stack.pop()?;
        cat.extend_from_slice(&x2);
        // BIP347: the result is held to the 520-byte element limit, which
        // `push` applies to every element.
        return stack.push(cat);
    }
    if byte == OP_CTV {
        // OP_CHECKTEMPLATEVERIFY (0xfd) — BIP119. Verify-in-place: the top
        // element must be the 32-byte DefaultCheckTemplateVerifyHash of the
        // spending tx at this input; the element is NOT popped. Per BIP119 a
        // non-32-byte argument is a NOP in consensus (an upgrade hook) and is
        // rejected by policy.
        let arg = stack.top()?;
        if arg.len() != CTV_HASH_LEN {
            return match ctx.mode {
                ValidationMode::Consensus => Ok(()),
                ValidationMode::Policy => Err(InterpError::CtvBadHashLen { len: arg.len() }),
            };
        }
        let hashes = ctx.cache.ctv.get_or_init(|| CtvTxHashes::new(ctx.tx));
        if arg != hashes.hash(ctx.tx, ctx.input_index) {
            return Err(InterpError::CtvTemplateMismatch);
        }
        return Ok(());
    }
    if byte == OP_VAULT {
        return exec_op_vault(stack, ctx, deferred);
    }
    if byte == OP_VAULT_RECOVER {
        return exec_op_vault_recover(stack, ctx, deferred);
    }

    match op {
        // Stack ops.
        opcodes::OP_TOALTSTACK => {
            let top = stack.pop()?;
            stack.alt.push(top);
            Ok(())
        }
        opcodes::OP_FROMALTSTACK => {
            let top = stack.alt.pop().ok_or_else(|| stack.underflow())?;
            stack.push(top)
        }
        opcodes::OP_2DROP => {
            stack.take(1)?;
            stack.pop().map(drop)
        }
        opcodes::OP_2DUP | opcodes::OP_3DUP | opcodes::OP_2OVER => {
            // Copy `count` elements starting `from` below the top.
            let (count, from) = match op {
                opcodes::OP_2DUP => (2, 1),
                opcodes::OP_3DUP => (3, 2),
                _ => (2, 3),
            };
            for _ in 0..count {
                let item = stack.peek(from)?;
                stack.push(item)?;
            }
            Ok(())
        }
        opcodes::OP_2ROT => {
            let x1 = stack.take(5)?;
            let x2 = stack.take(4)?;
            stack.push(x1)?;
            stack.push(x2)
        }
        opcodes::OP_2SWAP => {
            let x1 = stack.take(3)?;
            let x2 = stack.take(2)?;
            stack.push(x1)?;
            stack.push(x2)
        }
        opcodes::OP_IFDUP => {
            let top = stack.peek(0)?;
            if read_scriptbool(&top) {
                stack.push(top)?;
            }
            Ok(())
        }
        opcodes::OP_DEPTH => stack.push_num(stack.items.len() as i64),
        opcodes::OP_DROP => stack.pop().map(drop),
        opcodes::OP_DUP => {
            let top = stack.peek(0)?;
            stack.push(top)
        }
        opcodes::OP_NIP => stack.take(1).map(drop),
        opcodes::OP_OVER => {
            let item = stack.peek(1)?;
            stack.push(item)
        }
        opcodes::OP_PICK | opcodes::OP_ROLL => {
            let depth = usize::try_from(stack.num()?).map_err(|_| stack.underflow())?;
            let item = if op == opcodes::OP_ROLL {
                stack.take(depth)?
            } else {
                stack.peek(depth)?
            };
            stack.push(item)
        }
        opcodes::OP_ROT => {
            let x1 = stack.take(2)?;
            stack.push(x1)
        }
        opcodes::OP_SWAP => {
            let x1 = stack.take(1)?;
            stack.push(x1)
        }
        opcodes::OP_TUCK => {
            let x1 = stack.take(1)?;
            let x2 = stack.peek(0)?;
            stack.push(x1)?;
            stack.push(x2)
        }
        opcodes::OP_SIZE => {
            let size = stack.top()?.len();
            stack.push_num(size as i64)
        }

        // Equality / verification.
        opcodes::OP_EQUAL | opcodes::OP_EQUALVERIFY => {
            let equal = stack.pop()? == stack.pop()?;
            if op == opcodes::OP_EQUAL {
                stack.push_num(i64::from(equal))
            } else if equal {
                Ok(())
            } else {
                Err(InterpError::VerifyFailed)
            }
        }
        opcodes::OP_VERIFY => {
            if read_scriptbool(&stack.pop()?) {
                Ok(())
            } else {
                Err(InterpError::VerifyFailed)
            }
        }

        // Arithmetic on 4-byte CScriptNum operands.
        opcodes::OP_1ADD
        | opcodes::OP_1SUB
        | opcodes::OP_NEGATE
        | opcodes::OP_ABS
        | opcodes::OP_NOT
        | opcodes::OP_0NOTEQUAL => {
            let n = stack.num()?;
            stack.push_num(match op {
                opcodes::OP_1ADD => n + 1,
                opcodes::OP_1SUB => n - 1,
                opcodes::OP_NEGATE => -n,
                opcodes::OP_ABS => n.abs(),
                opcodes::OP_NOT => i64::from(n == 0),
                _ => i64::from(n != 0),
            })
        }
        opcodes::OP_ADD
        | opcodes::OP_SUB
        | opcodes::OP_BOOLAND
        | opcodes::OP_BOOLOR
        | opcodes::OP_NUMEQUAL
        | opcodes::OP_NUMEQUALVERIFY
        | opcodes::OP_NUMNOTEQUAL
        | opcodes::OP_LESSTHAN
        | opcodes::OP_GREATERTHAN
        | opcodes::OP_LESSTHANOREQUAL
        | opcodes::OP_GREATERTHANOREQUAL
        | opcodes::OP_MIN
        | opcodes::OP_MAX => {
            let b = stack.num()?;
            let a = stack.num()?;
            let n = match op {
                opcodes::OP_ADD => a + b,
                opcodes::OP_SUB => a - b,
                opcodes::OP_BOOLAND => i64::from(a != 0 && b != 0),
                opcodes::OP_BOOLOR => i64::from(a != 0 || b != 0),
                opcodes::OP_NUMEQUAL | opcodes::OP_NUMEQUALVERIFY => i64::from(a == b),
                opcodes::OP_NUMNOTEQUAL => i64::from(a != b),
                opcodes::OP_LESSTHAN => i64::from(a < b),
                opcodes::OP_GREATERTHAN => i64::from(a > b),
                opcodes::OP_LESSTHANOREQUAL => i64::from(a <= b),
                opcodes::OP_GREATERTHANOREQUAL => i64::from(a >= b),
                opcodes::OP_MIN => a.min(b),
                _ => a.max(b),
            };
            match op {
                opcodes::OP_NUMEQUALVERIFY if n == 1 => Ok(()),
                opcodes::OP_NUMEQUALVERIFY => Err(InterpError::VerifyFailed),
                _ => stack.push_num(n),
            }
        }
        opcodes::OP_WITHIN => {
            let max = stack.num()?;
            let min = stack.num()?;
            let x = stack.num()?;
            stack.push_num(i64::from(min <= x && x < max))
        }

        // Hash functions.
        opcodes::OP_RIPEMD160 => {
            let top = stack.pop()?;
            stack.push(ripemd160::Hash::hash(&top).to_byte_array().to_vec())
        }
        opcodes::OP_SHA1 => {
            let top = stack.pop()?;
            stack.push(sha1::Hash::hash(&top).to_byte_array().to_vec())
        }
        opcodes::OP_SHA256 => {
            let top = stack.pop()?;
            stack.push(sha256::Hash::hash(&top).to_byte_array().to_vec())
        }
        opcodes::OP_HASH160 => {
            let top = stack.pop()?;
            stack.push(hash160::Hash::hash(&top).to_byte_array().to_vec())
        }
        opcodes::OP_HASH256 => {
            let top = stack.pop()?;
            stack.push(sha256d::Hash::hash(&top).to_byte_array().to_vec())
        }

        // Relative/absolute timelocks (verify-in-place; do not pop).
        opcodes::OP_CSV => {
            let n = read_scriptnum(stack.top()?, 5)?;
            if n < 0 {
                return Err(InterpError::TimelockNotSatisfied);
            }
            check_sequence(n, ctx.tx, ctx.input_index)
        }
        opcodes::OP_CLTV => {
            let n = read_scriptnum(stack.top()?, 5)?;
            if n < 0 {
                return Err(InterpError::TimelockNotSatisfied);
            }
            check_locktime(n, ctx.tx, ctx.input_index, ctx.replay_protection_lock_time)
        }

        // BIP342 Schnorr signature checks.
        opcodes::OP_CHECKSIG | opcodes::OP_CHECKSIGVERIFY => {
            let pubkey = stack.pop()?;
            let sig = stack.pop()?;
            let valid = check_sig(stack, &sig, &pubkey, ctx)?;
            if op == opcodes::OP_CHECKSIG {
                stack.push_num(i64::from(valid))
            } else if valid {
                Ok(())
            } else {
                Err(InterpError::VerifyFailed)
            }
        }
        opcodes::OP_CHECKSIGADD => {
            let pubkey = stack.pop()?;
            let n = stack.num()?;
            let sig = stack.pop()?;
            let valid = check_sig(stack, &sig, &pubkey, ctx)?;
            stack.push_num(n + i64::from(valid))
        }

        // Small-number pushes and NOPs; everything else (OP_RETURN,
        // OP_CHECKMULTISIG*, reserved and invalid opcodes) fails.
        other => match other.classify(ClassifyContext::TapScript) {
            Class::PushNum(n) => stack.push_num(n.into()),
            Class::NoOp => Ok(()),
            _ => Err(InterpError::InvalidOpcode { opcode: other }),
        },
    }
}

/// OP_VAULT (0xfc) — BIP345. Parse the tapleaf-update parameters, reconstruct and
/// verify the trigger output taptree, verify the optional revault output, and
/// queue the value-preservation deferred check. Leaves a single `0x01`.
fn exec_op_vault(
    stack: &mut Stack,
    ctx: &LeafContext,
    deferred: &mut Vec<DeferredCheck>,
) -> Result<(), InterpError> {
    stack.charge(VALIDATION_WEIGHT_PER_OP_VAULT)?;
    let input_txout = ctx.input_txout.ok_or(InterpError::MissingPrevout)?;
    let num_outputs = ctx.tx.output.len() as i64;

    // <leaf-update-script-body>
    let body = stack.pop()?;
    // <push-count>
    let push_count = read_scriptnum(&stack.pop()?, 4)?;
    if push_count < 0 {
        return Err(InterpError::VaultBadStack);
    }
    let push_count = push_count as usize;
    // After popping the body + push-count, at least 3 + push-count items remain
    // (the data items plus trigger/revault indices and revault amount).
    if stack.items.len() < 3 + push_count {
        return Err(InterpError::VaultBadStack);
    }

    // Pop the leaf-update data items and prepend each (first-popped innermost) to
    // the body as a minimal push: yields `<item_{n-1}> .. <item_0> <body>`.
    let mut items = Vec::with_capacity(push_count);
    for _ in 0..push_count {
        items.push(stack.pop()?);
    }
    // Rebuilding and hashing the script costs one unit per byte, so a leaf
    // that refills the stack cannot make OP_VAULT hash more than the witness
    // pays for. Stricter than BIP345, which charges only the flat 60.
    let mut script_bytes = Vec::new();
    for item in items.iter().rev() {
        push_minimal(&mut script_bytes, item);
    }
    script_bytes.extend_from_slice(&body);
    stack.charge(script_bytes.len() as i64)?;
    let leaf_update_script = ScriptBuf::from_bytes(script_bytes);

    // <trigger-vout-idx>
    let trigger_idx = read_scriptnum(&stack.pop()?, 4)?;
    if trigger_idx < 0 || trigger_idx >= num_outputs {
        return Err(InterpError::VaultBadStack);
    }
    let trigger_idx = trigger_idx as usize;
    // <revault-vout-idx> (>= num_outputs invalid; negative only allowed as -1)
    let revault_idx = read_scriptnum(&stack.pop()?, 4)?;
    if revault_idx >= num_outputs || (revault_idx < 0 && revault_idx != -1) {
        return Err(InterpError::VaultBadStack);
    }
    // <revault-amount> (up to 7 bytes, >= 0)
    let revault_amount = read_scriptnum(&stack.pop()?, 7)?;
    if revault_amount < 0
        || (revault_amount > 0 && revault_idx < 0)
        || (revault_amount == 0 && revault_idx != -1)
    {
        return Err(InterpError::VaultBadStack);
    }
    let revault_amount = revault_amount as u64;
    // `None` for -1: there is a revault output exactly when the amount is
    // non-zero.
    let revault_idx = usize::try_from(revault_idx).ok();

    let trigger_out = &ctx.tx.output[trigger_idx];
    if !trigger_out.script_pubkey.is_p2tr() {
        return Err(InterpError::VaultTriggerNotV1);
    }
    // Taptree reconstruction: expected triggerOut sPK with the executing leaf
    // replaced by the leaf-update script.
    let expected = reconstruct_trigger_spk(&ctx.cache.secp, ctx.control, &leaf_update_script);
    if trigger_out.script_pubkey != expected {
        return Err(InterpError::VaultTriggerMismatch);
    }

    // revaultOut (if any) must reuse the input's scriptPubKey exactly.
    let revault_out = revault_idx.map(|idx| &ctx.tx.output[idx]);
    if revault_out.is_some_and(|out| out.script_pubkey != input_txout.script_pubkey) {
        return Err(InterpError::VaultRevaultMismatch);
    }

    let input_amount = input_txout.value.to_sat();
    // SHOULD short-circuit: trigger (+ revault) value must at least carry the
    // input; the authoritative check is the deferred aggregation below.
    let revault_value = revault_out.map_or(Amount::ZERO, |out| out.value);
    if trigger_out
        .value
        .checked_add(revault_value)
        .ok_or(InterpError::VaultValueNotPreserved)?
        .to_sat()
        < input_amount
    {
        return Err(InterpError::VaultValueNotPreserved);
    }

    deferred.push(DeferredCheck::Trigger {
        input_amount,
        revault_amount,
        trigger_idx,
        revault_idx,
    });
    stack.push(vec![1])
}

/// OP_VAULT_RECOVER (0xfb) — BIP345. Verify the recovery output's scriptPubKey
/// tagged hash matches the pushed hash, and queue the value-preservation check.
fn exec_op_vault_recover(
    stack: &mut Stack,
    ctx: &LeafContext,
    deferred: &mut Vec<DeferredCheck>,
) -> Result<(), InterpError> {
    let input_txout = ctx.input_txout.ok_or(InterpError::MissingPrevout)?;
    let num_outputs = ctx.tx.output.len() as i64;

    // <recovery-sPK-hash> (exactly 32 bytes)
    let hash_arg = stack.pop()?;
    if hash_arg.len() != RECOVERY_SPK_HASH_LEN {
        return Err(InterpError::VaultRecoverBadHashLen {
            len: hash_arg.len(),
        });
    }
    // <recovery-vout-idx>
    let recovery_idx = read_scriptnum(&stack.pop()?, 4)?;
    if recovery_idx < 0 || recovery_idx >= num_outputs {
        return Err(InterpError::VaultBadStack);
    }
    let recovery_idx = recovery_idx as usize;

    let recovery_spk_hash = *ctx
        .cache
        .recovery_spk_hashes
        .borrow_mut()
        .entry(recovery_idx)
        .or_insert_with(|| vault_recovery_spk_hash(&ctx.tx.output[recovery_idx].script_pubkey));
    if recovery_spk_hash[..] != hash_arg[..] {
        return Err(InterpError::VaultRecoverMismatch);
    }

    deferred.push(DeferredCheck::Recovery {
        input_amount: input_txout.value.to_sat(),
        recovery_idx,
    });
    stack.push(vec![1])
}

#[cfg(test)]
mod tests {
    use bitcoin::{
        OutPoint, ScriptBuf, Sequence, TxIn, Witness,
        locktime::absolute::LockTime,
        script::Builder,
        secp256k1::{Secp256k1, SecretKey},
        transaction::Version,
    };

    use super::{
        super::test_helpers::{cat_hash_leaf, ctv_leaf, tx_with_witness},
        *,
    };

    /// The hand-built signature hash matches rust-bitcoin's for every hash
    /// type, input, and code-separator position, and fails where it fails.
    #[test]
    fn tapscript_sighash_matches_rust_bitcoin() {
        use bitcoin::sighash::{Prevouts, SighashCache};
        let spk = |len: usize, byte: u8| ScriptBuf::from_bytes(vec![byte; len]);
        let tx = Transaction {
            version: Version(2),
            lock_time: LockTime::from_consensus(1_234),
            input: (0..3u8)
                .map(|i| TxIn {
                    previous_output: OutPoint {
                        txid: bitcoin::Txid::from_byte_array([i + 1; 32]),
                        vout: u32::from(i) * 7,
                    },
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence(0xffff_fff0 - u32::from(i)),
                    witness: Witness::new(),
                })
                .collect(),
            output: vec![
                TxOut {
                    value: Amount::from_sat(5_000),
                    script_pubkey: spk(34, 0x51),
                },
                TxOut {
                    value: Amount::from_sat(7),
                    script_pubkey: spk(300, 0x6a),
                },
            ],
        };
        let prevouts: Vec<TxOut> = (0..3u8)
            .map(|i| TxOut {
                value: Amount::from_sat(10_000 * u64::from(i + 1)),
                script_pubkey: spk(22 + usize::from(i), 0x20 + i),
            })
            .collect();
        let leaf = Builder::new()
            .push_opcode(opcodes::OP_PUSHNUM_1)
            .into_script();
        let leaf_hash = TapLeafHash::from_script(&leaf, LeafVersion::TapScript);
        let control = dummy_control();
        let cache = TxCache::new();
        let hash_types = [
            TapSighashType::Default,
            TapSighashType::All,
            TapSighashType::None,
            TapSighashType::Single,
            TapSighashType::AllPlusAnyoneCanPay,
            TapSighashType::NonePlusAnyoneCanPay,
            TapSighashType::SinglePlusAnyoneCanPay,
        ];
        for input_index in 0..3 {
            let ctx = LeafContext {
                tx: &tx,
                input_index,
                all_prevouts: Some(&prevouts),
                cache: &cache,
                input_txout: Some(&prevouts[input_index]),
                control: &control,
                leaf: &leaf,
                leaf_hash,
                replay_protection_lock_time: None,
                mode: ValidationMode::Consensus,
            };
            for hash_type in hash_types {
                for codesep in [NO_CODESEPARATOR, 0, 7] {
                    let ours = tapscript_sighash(&ctx, hash_type, codesep).ok();
                    let prevouts_arg = if hash_type as u8 & 0x80 != 0 {
                        Prevouts::One(input_index, prevouts[input_index].clone())
                    } else {
                        Prevouts::All(&prevouts)
                    };
                    let theirs = SighashCache::new(&tx)
                        .taproot_signature_hash(
                            input_index,
                            &prevouts_arg,
                            None,
                            Some((leaf_hash, codesep)),
                            hash_type,
                        )
                        .ok()
                        .map(|hash| hash.to_byte_array());
                    assert_eq!(ours, theirs, "input {input_index} {hash_type:?} {codesep}");
                }
            }
        }
    }

    /// A minimal single-input spending tx for opcodes that don't introspect it.
    fn dummy_tx() -> Transaction {
        tx_with_witness(Witness::new())
    }

    /// A control block with an empty merkle branch — sufficient for opcodes that
    /// don't reconstruct the taptree (CAT/CTV/timelock/sig tests).
    fn dummy_control() -> ControlBlock {
        let secp = Secp256k1::new();
        let kp = SecretKey::from_slice(&[0x11; 32]).unwrap().keypair(&secp);
        let (xonly, _) = kp.x_only_public_key();
        let mut bytes = vec![0xc0];
        bytes.extend_from_slice(&xonly.serialize());
        ControlBlock::decode(&bytes).unwrap()
    }

    /// Execute a leaf under consensus rules against [`dummy_tx`].
    fn run(leaf: &Script, stack: Vec<Vec<u8>>) -> Result<(), InterpError> {
        run_on(&dummy_tx(), leaf, stack, ValidationMode::Consensus, None)
    }

    /// Execute a leaf as input 0 of `tx` with an empty prevout set and dummy
    /// control block, for the opcodes that don't need them.
    fn run_on(
        tx: &Transaction,
        leaf: &Script,
        stack: Vec<Vec<u8>>,
        mode: ValidationMode,
        replay_protection_lock_time: Option<u32>,
    ) -> Result<(), InterpError> {
        let control = dummy_control();
        let cache = TxCache::new();
        let ctx = LeafContext {
            tx,
            input_index: 0,
            all_prevouts: None,
            cache: &cache,
            input_txout: None,
            control: &control,
            leaf,
            leaf_hash: TapLeafHash::from_script(leaf, LeafVersion::TapScript),
            replay_protection_lock_time,
            mode,
        };
        let mut deferred = Vec::new();
        execute_leaf(&ctx, stack, &mut deferred)?;
        evaluate_deferred_checks(&deferred, tx)
    }

    #[test]
    fn op_cat_concatenates_and_checks_hash() {
        let leaf = cat_hash_leaf();
        run(&leaf, vec![b"ab".to_vec(), b"cd".to_vec()]).expect("valid CAT spend");
        assert!(run(&leaf, vec![b"ax".to_vec(), b"cd".to_vec()]).is_err());
    }

    #[test]
    fn op_cat_underflow_rejected() {
        let leaf = Builder::new()
            .push_opcode(Opcode::from(super::OP_CAT))
            .into_script();
        assert_eq!(
            run(&leaf, vec![b"only-one".to_vec()]),
            Err(InterpError::StackUnderflow { opcode: OP_CAT })
        );
    }

    #[test]
    fn op_cat_oversize_rejected() {
        let leaf = Builder::new()
            .push_opcode(Opcode::from(super::OP_CAT))
            .into_script();
        let big = vec![0u8; 300];
        let err = run(&leaf, vec![big.clone(), big]).unwrap_err();
        assert!(matches!(err, InterpError::ElementTooLarge { size: 600 }));
    }

    /// A leaf `<hash> OP_CTV` where <hash> is the correct template hash of the
    /// spending tx must accept and a wrong hash must reject. A non-32-byte
    /// argument is a NOP in consensus (BIP119's upgrade hook: the element stays
    /// on the stack and the leaf's own result decides) and rejected by policy.
    #[test]
    fn op_ctv_matches_template() {
        let tx = dummy_tx();
        let good = default_check_template_verify_hash(&tx, 0);
        let run = |hash: &[u8], mode| run_on(&tx, &ctv_leaf(hash), vec![], mode, None);
        run(&good, ValidationMode::Consensus).expect("matching CTV template");
        let mut bad = good;
        bad[0] ^= 0x01;
        assert_eq!(
            run(&bad, ValidationMode::Consensus),
            Err(InterpError::CtvTemplateMismatch)
        );
        run(&[1u8; 16], ValidationMode::Consensus)
            .expect("short CTV argument is a NOP in consensus");
        assert_eq!(
            run(&[1u8; 16], ValidationMode::Policy),
            Err(InterpError::CtvBadHashLen { len: 16 })
        );
    }

    /// The template hash is computed once per transaction, so a leaf repeating
    /// OP_CTV over a transaction with many outputs is linear, not quadratic.
    #[test]
    fn repeated_op_ctv_hashes_the_transaction_once() {
        let mut tx = dummy_tx();
        let output = TxOut {
            value: Amount::from_sat(1),
            script_pubkey: ScriptBuf::from_bytes(vec![0x6a; 100]),
        };
        tx.output = vec![output; 2_000];
        let hash = default_check_template_verify_hash(&tx, 0);
        let mut leaf = Builder::new().push_slice(hash).into_script().into_bytes();
        leaf.extend(std::iter::repeat_n(OP_CTV, 10_000));
        run_on(
            &tx,
            Script::from_bytes(&leaf),
            vec![],
            ValidationMode::Consensus,
            None,
        )
        .expect("every OP_CTV matches");
    }

    /// Proof of BIP119 compliance against BIP119's authoritative vectors.
    #[test]
    fn bip119_ctvhash_golden_vectors() {
        let json = include_str!("vectors/ctvhash.json");
        let entries: Vec<serde_json::Value> = serde_json::from_str(json).unwrap();
        let mut checked = 0usize;
        for entry in &entries {
            let Some(hex_tx) = entry.get("hex_tx").and_then(|v| v.as_str()) else {
                continue;
            };
            let tx: Transaction =
                bitcoin::consensus::encode::deserialize(&hex::decode(hex_tx).unwrap()).unwrap();
            let indices = entry["spend_index"].as_array().unwrap();
            let results = entry["result"].as_array().unwrap();
            for (idx, res) in indices.iter().zip(results) {
                let input_index = idx.as_u64().unwrap() as usize;
                let expected = hex::decode(res.as_str().unwrap()).unwrap();
                assert_eq!(
                    default_check_template_verify_hash(&tx, input_index).as_slice(),
                    expected.as_slice(),
                    "CTV hash mismatch at spend_index {input_index} for tx {hex_tx}"
                );
                checked += 1;
            }
        }
        assert!(
            checked > 20,
            "expected the representative BIP119 vector set"
        );
    }

    #[test]
    fn invalid_opcodes_fail_closed() {
        for op in [
            opcodes::OP_CHECKMULTISIG,
            opcodes::OP_RETURN,
            opcodes::OP_INVALIDOPCODE,
        ] {
            let leaf = Builder::new().push_opcode(op).into_script();
            assert_eq!(
                run(&leaf, vec![vec![1], vec![1], vec![1]]),
                Err(InterpError::InvalidOpcode { opcode: op })
            );
        }
    }

    /// Run `script` (raw bytes) on an empty initial stack.
    fn run_bytes(script: &[u8]) -> Result<(), InterpError> {
        run(Script::from_bytes(script), vec![])
    }

    /// Each script leaves exactly OP_1 when the opcodes under test behave as
    /// BIP342 says.
    #[test]
    fn bip342_opcodes() {
        let cases = [
            // 2 3 ADD 5 NUMEQUAL
            ("add", "525393559c"),
            // 5 3 SUB 2 NUMEQUAL
            ("sub", "555394529c"),
            // 1 1ADD 2 NUMEQUAL
            ("1add", "518b529c"),
            // 1 1SUB NOT
            ("1sub not", "518c91"),
            // 3 NEGATE ABS 3 NUMEQUAL
            ("negate abs", "538f90539c"),
            // PUSHNUM_NEG1 1ADD 0NOTEQUAL NOT
            ("1negate", "4f8b9291"),
            // 1 2 BOOLAND
            ("booland", "51529a"),
            // 1 1 1SUB BOOLOR
            ("boolor", "51518c9b"),
            // 1 2 NUMNOTEQUAL
            ("numnotequal", "51529e"),
            // 2 2 NUMEQUALVERIFY 1
            ("numequalverify", "52529d51"),
            // 1 2 LESSTHAN
            ("lessthan", "51529f"),
            // 2 1 GREATERTHAN
            ("greaterthan", "5251a0"),
            // 2 2 LESSTHANOREQUAL
            ("lessthanorequal", "5252a1"),
            // 2 2 GREATERTHANOREQUAL
            ("greaterthanorequal", "5252a2"),
            // 2 3 MIN 4 MAX 4 NUMEQUAL
            ("min max", "5253a354a4549c"),
            // 2 2 3 WITHIN
            ("within", "525253a5"),
            // 3 2 3 WITHIN NOT
            ("not within", "535253a591"),
            // 1 TOALTSTACK FROMALTSTACK
            ("altstack", "516b6c"),
            // 1 2 3 2DROP
            ("2drop", "5152536d"),
            // 1 2 2DUP 2 EQUALVERIFY 1 EQUALVERIFY 2 EQUALVERIFY
            ("2dup", "51526e528851885288"),
            // 1 2 3 3DUP DEPTH 6 EQUALVERIFY 3 EQUALVERIFY 2DROP 2DROP
            ("3dup", "5152536f74568853886d6d"),
            // 1 2 3 4 2OVER 2 EQUALVERIFY 1 EQUALVERIFY 2DROP DROP
            ("2over", "5152535470528851886d75"),
            // 1 2 3 4 5 6 2ROT 2 EQUALVERIFY 1 EQUALVERIFY 6 EQUALVERIFY 2DROP
            ("2rot", "515253545556715288518856886d"),
            // 1 2 3 4 2SWAP 2 EQUALVERIFY 1 EQUALVERIFY 4 EQUALVERIFY
            ("2swap", "5152535472528851885488"),
            // 1 IFDUP EQUAL
            ("ifdup", "517387"),
            // 1 1 1SUB IFDUP DROP
            ("ifdup false", "51518c7375"),
            // 2 1 NIP
            ("nip", "525177"),
            // 2 1 OVER 2 EQUALVERIFY DROP
            ("over", "525178528875"),
            // 3 4 5 2 PICK 3 EQUALVERIFY 2DROP DROP 1
            ("pick", "535455527953886d7551"),
            // 3 4 5 2 ROLL 3 EQUALVERIFY DEPTH 2 EQUALVERIFY 2DROP 1
            ("roll", "535455527a53887452886d51"),
            // 1 2 3 ROT 1 EQUALVERIFY 3 EQUALVERIFY 1SUB
            ("rot", "5152537b518853888c"),
            // 1 2 SWAP 1 EQUALVERIFY 1SUB
            ("swap", "51527c51888c"),
            // 1 2 TUCK 2 EQUALVERIFY 1 EQUALVERIFY 1SUB
            ("tuck", "51527d528851888c"),
            // 1 DUP EQUAL
            ("dup", "517687"),
            // 16 SIZE NIP
            ("size", "608277"),
            // NOP NOP1 NOP4 NOP10 1
            ("nops", "61b0b3b951"),
            // 1 SHA1 SIZE 16 4 ADD NUMEQUALVERIFY DROP 1
            ("sha1", "51a7826054939d7551"),
            // 1 IF 1 ELSE RETURN ENDIF
            ("if", "516351676a68"),
            // 1 NOTIF RETURN ELSE 1 ENDIF
            ("notif", "51646a675168"),
            // 1 1 1SUB IF 1 IF RETURN ENDIF ELSE IF 1 ENDIF ENDIF
            ("nested", "51518c6351636a686763516868"),
            // 1 1 1SUB IF INVALIDOPCODE CHECKMULTISIG RETURN ENDIF
            ("skip invalid", "51518c63ffae6a68"),
        ];
        for (name, script) in cases {
            assert_eq!(run_bytes(&hex::decode(script).unwrap()), Ok(()), "{name}");
        }
    }

    #[test]
    fn bip342_conditional_rules() {
        use opcodes::*;
        let bytes = |ops: &[Opcode]| ops.iter().map(|op| op.to_u8()).collect::<Vec<_>>();
        // MINIMALIF: an OP_IF argument must be empty or exactly 0x01.
        assert_eq!(
            run(
                &Builder::new()
                    .push_opcode(OP_IF)
                    .push_opcode(OP_PUSHNUM_1)
                    .push_opcode(OP_ENDIF)
                    .into_script(),
                vec![vec![2]],
            ),
            Err(InterpError::MinimalIf)
        );
        for ops in [
            &[OP_PUSHNUM_1, OP_IF, OP_PUSHNUM_1][..],
            &[OP_PUSHNUM_1, OP_ENDIF],
            &[OP_PUSHNUM_1, OP_ELSE],
            &[OP_IF, OP_ENDIF, OP_PUSHNUM_1],
        ] {
            assert_eq!(
                run_bytes(&bytes(ops)),
                Err(InterpError::UnbalancedConditional),
                "{ops:?}"
            );
        }
        // OP_VERIF is invalid even unexecuted.
        assert_eq!(
            run_bytes(&bytes(&[
                OP_PUSHNUM_1,
                OP_PUSHNUM_1,
                OP_1SUB,
                OP_IF,
                OP_VERIF,
                OP_ENDIF
            ])),
            Err(InterpError::InvalidOpcode { opcode: OP_VERIF })
        );
        // An oversized push fails even unexecuted.
        let mut script = bytes(&[OP_PUSHNUM_1, OP_PUSHNUM_1, OP_1SUB, OP_IF]);
        script.extend([OP_PUSHDATA2.to_u8(), 0x09, 0x02]);
        script.extend([0u8; 521]);
        script.extend(bytes(&[OP_ENDIF]));
        assert_eq!(
            run_bytes(&script),
            Err(InterpError::ElementTooLarge { size: 521 })
        );
    }

    #[test]
    fn altstack_counts_toward_the_stack_limit() {
        let mut leaf = Builder::new();
        for _ in 0..MAX_STACK_SIZE {
            leaf = leaf.push_opcode(opcodes::OP_PUSHNUM_1);
        }
        let leaf = leaf
            .push_opcode(opcodes::OP_TOALTSTACK)
            .push_opcode(opcodes::OP_PUSHNUM_1)
            .push_opcode(opcodes::OP_PUSHNUM_1)
            .into_script();
        assert_eq!(run(&leaf, vec![]), Err(InterpError::StackOverflow));
    }

    #[test]
    fn non_clean_or_false_stack_rejected() {
        let leaf = Builder::new()
            .push_opcode(opcodes::OP_PUSHNUM_1)
            .push_opcode(opcodes::OP_PUSHNUM_1)
            .into_script();
        assert_eq!(
            run(&leaf, vec![]),
            Err(InterpError::CleanStackRequired { n: 2 })
        );
        let leaf_false = Builder::new().into_script();
        assert_eq!(run(&leaf_false, vec![vec![]]), Err(InterpError::EvalFalse));
    }

    /// eCash's replay-protection `nLockTime`.
    const ECASH_REPLAY_LOCK_TIME: u32 = 499_999_998;

    /// A single non-final input, so `nLockTime` applies.
    fn locked_tx(lock_time: u32) -> Transaction {
        let mut tx = dummy_tx();
        tx.lock_time = LockTime::from_consensus(lock_time);
        tx.input[0].sequence = Sequence::ENABLE_RBF_NO_LOCKTIME;
        tx
    }

    #[test]
    fn cltv_rejects_the_replay_protection_lock_time() {
        let tx = locked_tx(ECASH_REPLAY_LOCK_TIME);
        assert_eq!(
            check_locktime(100, &tx, 0, Some(ECASH_REPLAY_LOCK_TIME)),
            Err(InterpError::TimelockNotSatisfied)
        );
        // On Bitcoin the same lock time is an ordinary height lock.
        assert_eq!(check_locktime(100, &tx, 0, None), Ok(()));
    }

    #[test]
    fn cltv_accepts_other_lock_times_on_a_replay_protected_fork() {
        let tx = locked_tx(200);
        assert_eq!(
            check_locktime(100, &tx, 0, Some(ECASH_REPLAY_LOCK_TIME)),
            Ok(())
        );
        assert_eq!(
            check_locktime(300, &tx, 0, Some(ECASH_REPLAY_LOCK_TIME)),
            Err(InterpError::TimelockNotSatisfied)
        );
    }

    #[test]
    fn cltv_leaf_fails_under_the_replay_protection_lock_time() {
        let leaf = Builder::new()
            .push_int(100)
            .push_opcode(opcodes::OP_CLTV)
            .into_script();
        let tx = locked_tx(ECASH_REPLAY_LOCK_TIME);
        let run = |replay_protection_lock_time| {
            run_on(
                &tx,
                &leaf,
                vec![],
                ValidationMode::Consensus,
                replay_protection_lock_time,
            )
        };
        assert_eq!(
            run(Some(ECASH_REPLAY_LOCK_TIME)),
            Err(InterpError::TimelockNotSatisfied)
        );
        assert_eq!(run(None), Ok(()));
    }

    /// Cross-check our BIP340 `tagged_hash` against the `bitcoin` crate's
    /// BIP341-vector-tested `TapLeafHash`, which is itself
    /// `tagged_hash("TapLeaf", leaf_version || CompactSize(len(script)) ||
    /// script)`. A match proves the primitive underlying the BIP345
    /// `VaultRecoverySPK` hash (there are no standalone BIP345 vectors).
    #[test]
    fn tagged_hash_matches_bip341_tapleaf() {
        for script_bytes in [b"\x51".as_slice(), b"\xb2\x75\xfd", &[0xab; 40]] {
            // A length below 0xfd is its own CompactSize.
            let mut preimage = vec![
                LeafVersion::TapScript.to_consensus(),
                script_bytes.len() as u8,
            ];
            preimage.extend_from_slice(script_bytes);
            let ours = tagged_hash(b"TapLeaf", &preimage);

            let theirs =
                TapLeafHash::from_script(Script::from_bytes(script_bytes), LeafVersion::TapScript)
                    .to_byte_array();
            assert_eq!(ours, theirs, "tagged_hash vs BIP341 TapLeaf");
        }
    }

    /// Lock `push_minimal` to the reference OP_VAULT `PushAll` minimal encoding —
    /// the consensus-critical rule for reconstructing the leaf-update script.
    #[test]
    fn push_minimal_matches_reference() {
        let enc = |d: &[u8]| {
            let mut o = Vec::new();
            push_minimal(&mut o, d);
            o
        };
        assert_eq!(enc(&[]), vec![0x00], "empty -> OP_0");
        assert_eq!(enc(&[1]), vec![0x51], "1 -> OP_1");
        assert_eq!(enc(&[6]), vec![0x56], "6 -> OP_6");
        assert_eq!(enc(&[16]), vec![0x60], "16 -> OP_16");
        assert_eq!(enc(&[0x81]), vec![0x4f], "0x81 -> OP_1NEGATE");
        assert_eq!(
            enc(&[0]),
            vec![0x01, 0x00],
            "1-byte 0x00 -> length-prefixed"
        );
        assert_eq!(enc(&[17]), vec![0x01, 17], "17 -> length-prefixed");
        assert_eq!(
            enc(&[0xab, 0xcd]),
            vec![0x02, 0xab, 0xcd],
            "2-byte -> len-prefixed"
        );
        let big = vec![0x11u8; 80];
        let mut expect = vec![0x4c, 80];
        expect.extend_from_slice(&big);
        assert_eq!(enc(&big), expect, "80 bytes -> PUSHDATA1");
    }

    #[test]
    fn scriptnum_roundtrip_and_minimality() {
        for n in [
            0i64, 1, -1, 16, 127, 128, -128, 255, 256, -256, 65535, 500_000,
        ] {
            let mut buf = [0u8; 8];
            let len = write_scriptint(&mut buf, n);
            assert_eq!(read_scriptnum(&buf[..len], 7).unwrap(), n, "roundtrip {n}");
        }
        // Non-minimal encodings rejected.
        assert_eq!(read_scriptnum(&[0x00], 4), Err(InterpError::BadScriptNum));
        assert_eq!(
            read_scriptnum(&[0x01, 0x00], 4),
            Err(InterpError::BadScriptNum)
        );
        // Over-length rejected.
        assert_eq!(
            read_scriptnum(&[1, 2, 3, 4, 5], 4),
            Err(InterpError::BadScriptNum)
        );
    }
}
