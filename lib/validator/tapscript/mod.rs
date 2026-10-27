//! BIP360+ Tapscript opcode enforcement (Taproot v1 script-path).
//!
//! Enforces the four BIP360+ opcodes — OP_CAT (`0xfe`), OP_CHECKTEMPLATEVERIFY
//! (`0xfd`), OP_VAULT (`0xfc`), OP_VAULT_RECOVER (`0xfb`) — inside **standard
//! Taproot v1** leaves (leaf version `0xc0`). These bytes are OP_SUCCESSx to
//! stock Bitcoin Core (anyone-can-spend no-ops), so this enforcer gives them
//! real, fail-closed meaning: at/after activation, any v1 script-path spend
//! whose revealed leaf contains one of these opcodes must EXECUTE to a single
//! truthy element under [`interp`], else the spend — and its block — is
//! rejected (`invalidateblock`).
//!
//! Only a spend of a P2TR output (a 32-byte witness v1 program) is enforced,
//! so every enforced spend's prevout is fetched; Core verifies the taproot
//! commitment before its OP_SUCCESS short-circuit, so a revealed leaf is
//! guaranteed committed. Signature opcodes and OP_VAULT / OP_VAULT_RECOVER
//! also use the inputs' prevouts (BIP341 sighash, amount checks) and fail
//! closed without them.
//!
//! Scope: these opcodes are enforced in Tapscript only, under these bytes. The
//! BIPs assign others (OP_CAT `0x7e`, OP_CHECKTEMPLATEVERIFY `0xb3`, OP_VAULT
//! `0xbb`, OP_VAULT_RECOVER `0xbc`); those are not enforced here.

pub mod interp;

use std::{cell::OnceCell, collections::HashMap};

use bitcoin::{
    OutPoint, Script, Transaction, TxOut, Witness,
    opcodes::{Class, ClassifyContext},
    script::Instruction,
    taproot::{ControlBlock, LeafVersion, TapLeafHash},
};
use thiserror::Error;

pub use self::interp::{InterpError, default_check_template_verify_hash};

/// OP_CAT — BIP347 (byte `0xfe`, top of the OP_SUCCESSx range).
pub const OP_CAT: u8 = 0xfe;
/// OP_CHECKTEMPLATEVERIFY / CTV — BIP119 (byte `0xfd`).
pub const OP_CTV: u8 = 0xfd;
/// OP_VAULT — BIP345 (byte `0xfc`).
pub const OP_VAULT: u8 = 0xfc;
/// OP_VAULT_RECOVER — BIP345 (byte `0xfb`).
pub const OP_VAULT_RECOVER: u8 = 0xfb;

/// The BIP360+ opcode bytes whose presence in a v1 leaf triggers enforcement.
const ENFORCED_OPCODES: [u8; 4] = [OP_CAT, OP_CTV, OP_VAULT, OP_VAULT_RECOVER];

/// Which rule set a leaf is executed under. BIP119 makes OP_CHECKTEMPLATEVERIFY
/// with a non-32-byte argument a NOP in consensus (an upgrade hook) while
/// recommending that relay and mempool policy reject it; block-connect runs
/// under `Consensus`, mempool admission and spend submission under `Policy`.
/// Every other opcode behaves identically in both.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ValidationMode {
    Consensus,
    Policy,
}

/// Taproot annex prefix (BIP341).
const ANNEX_PREFIX: u8 = 0x50;

#[derive(Debug, Error)]
pub enum TapscriptError {
    #[error("BIP360+ opcode validation failed at input {input_index}: {source}")]
    Interp {
        input_index: usize,
        #[source]
        source: InterpError,
    },
    #[error("BIP360+ deferred value-preservation check failed: {source}")]
    Deferred {
        #[source]
        source: InterpError,
    },
}

/// Enforce BIP360+ opcodes for every input of `tx`. For each Taproot v1
/// script-path input whose revealed leaf uses an enforced opcode, execute the
/// leaf and require a truthy result; queued cross-input value-preservation
/// checks (OP_VAULT / OP_VAULT_RECOVER) are evaluated once after every input.
/// Inputs that are not v1 script-path, or whose leaf uses none of the enforced
/// opcodes, are left to Core (ignored).
///
/// `prevouts` supplies each input's resolved `TxOut` (amount + scriptPubKey) —
/// needed for the BIP341 sighash of signature opcodes and OP_VAULT amount
/// checks. When a required prevout is absent, the opcode that needs it fails
/// closed (`InterpError::MissingPrevout`); CAT/CTV/timelock opcodes need none.
///
/// An enforced leaf may not carry an annex: the sighash would re-hash it on
/// every signature check, so a large one is a denial-of-service lever, and no
/// spend needs one today.
///
/// The caller must gate this on the activation height — below activation the
/// opcodes stay OP_SUCCESS no-ops (Core-compatible). A transaction whose
/// `nLockTime` is `replay_protection_lock_time` never satisfies
/// OP_CHECKLOCKTIMEVERIFY. `mode` selects the BIP119 consensus/policy
/// treatment of a malformed CTV argument.
pub fn enforce_transaction(
    tx: &Transaction,
    prevouts: &HashMap<OutPoint, TxOut>,
    replay_protection_lock_time: Option<u32>,
    mode: ValidationMode,
) -> Result<(), TapscriptError> {
    let mut deferred = Vec::new();
    // Built once per transaction, on the first enforced leaf.
    let all_prevouts: OnceCell<Option<Vec<TxOut>>> = OnceCell::new();
    let cache = interp::TxCache::new();
    for (input_index, input) in tx.input.iter().enumerate() {
        // Only a spend of a P2TR output is a Taproot script path. Any other
        // witness program, P2QH among them, keeps its own rules. An unresolved
        // prevout (mempool policy) is still checked.
        if prevouts
            .get(&input.previous_output)
            .is_some_and(|prevout| !prevout.script_pubkey.is_p2tr())
        {
            continue;
        }
        if let Some((leaf, stack, control, has_annex)) = detect_enforced_leaf(&input.witness) {
            if has_annex {
                return Err(TapscriptError::Interp {
                    input_index,
                    source: InterpError::AnnexNotAllowed,
                });
            }
            let all_prevouts = all_prevouts.get_or_init(|| {
                tx.input
                    .iter()
                    .map(|input| prevouts.get(&input.previous_output).cloned())
                    .collect()
            });
            let ctx = interp::LeafContext {
                tx,
                input_index,
                all_prevouts: all_prevouts.as_deref(),
                cache: &cache,
                input_txout: prevouts.get(&input.previous_output),
                control: &control,
                leaf,
                leaf_hash: TapLeafHash::from_script(leaf, LeafVersion::TapScript),
                replay_protection_lock_time,
                mode,
            };
            let stack = stack.into_iter().map(<[u8]>::to_vec).collect();
            interp::execute_leaf(&ctx, stack, &mut deferred).map_err(|source| {
                TapscriptError::Interp {
                    input_index,
                    source,
                }
            })?;
        }
    }
    interp::evaluate_deferred_checks(&deferred, tx)
        .map_err(|source| TapscriptError::Deferred { source })?;
    Ok(())
}

/// Whether `witness` is a Taproot v1 script-path spend whose revealed leaf
/// uses one of the enforced opcodes, i.e. a spend this module executes.
pub fn input_reveals_enforced_leaf(witness: &Witness) -> bool {
    detect_enforced_leaf(witness).is_some()
}

/// Whether any input of `tx` reveals an enforced leaf.
pub fn tx_reveals_enforced_leaf(tx: &Transaction) -> bool {
    tx.input
        .iter()
        .any(|input| input_reveals_enforced_leaf(&input.witness))
}

/// The decoded pieces of a revealed enforced leaf: the leaf script, the initial
/// execution stack, the control block (internal key + merkle branch, for
/// OP_VAULT taptree reconstruction), and whether an annex is present.
type EnforcedLeaf<'a> = (&'a Script, Vec<&'a [u8]>, ControlBlock, bool);

/// If `witness` is a Taproot v1 script-path spend whose revealed 0xc0 leaf uses
/// an enforced opcode, return its [`EnforcedLeaf`] pieces.
fn detect_enforced_leaf(witness: &Witness) -> Option<EnforcedLeaf<'_>> {
    let mut elems: Vec<&[u8]> = witness.iter().collect();
    if elems.len() < 2 {
        return None; // key-path spend or non-script-path
    }
    // Strip the optional annex (last element beginning with 0x50, only when there
    // are >=2 elements — a lone element is a key-path signature, not an annex).
    let has_annex = elems
        .last()
        .is_some_and(|e| e.first() == Some(&ANNEX_PREFIX));
    if has_annex {
        elems.pop();
    }
    if elems.len() < 2 {
        return None;
    }
    let control_block = elems.pop().expect("len checked");
    let leaf_bytes = elems.pop().expect("len checked");

    // Cheap checks first: most inputs with two or more witness elements are
    // P2WPKH or P2WSH, and decoding a control block parses a curve point. It
    // must be one byte plus 32 per merkle node, for a v1 tapscript (0xc0)
    // leaf, and the leaf must use an enforced opcode.
    if control_block.len() % 32 != 1
        || control_block[0] & 0xfe != LeafVersion::TapScript.to_consensus()
    {
        return None;
    }
    let leaf = Script::from_bytes(leaf_bytes);
    if !leaf_uses_enforced_opcode(leaf) {
        return None;
    }
    let control = ControlBlock::decode(control_block).ok()?;

    // Remaining elements are the initial execution stack, in bottom-to-top order.
    Some((leaf, elems, control, has_annex))
}

/// Whether `leaf` contains any [`ENFORCED_OPCODES`] byte as an opcode (not push
/// data) and no other OP_SUCCESSx. If the script fails to parse before any
/// enforced opcode is seen, it is not our concern (a malformed non-OP_SUCCESS
/// script Core rejects anyway). Any other OP_SUCCESSx leaves the leaf to Core,
/// which succeeds on it as BIP342 says, so a future soft fork can give that
/// opcode meaning alongside these.
fn leaf_uses_enforced_opcode(leaf: &Script) -> bool {
    let mut enforced = false;
    for instruction in leaf.instructions() {
        match instruction {
            Ok(Instruction::Op(op)) if ENFORCED_OPCODES.contains(&op.to_u8()) => enforced = true,
            Ok(Instruction::Op(op))
                if op.classify(ClassifyContext::TapScript) == Class::SuccessOp =>
            {
                return false;
            }
            Ok(_) => continue,
            Err(_) => break,
        }
    }
    enforced
}

/// An opcode that makes `leaf` check less than it reads as: an OP_SUCCESSx
/// other than [`ENFORCED_OPCODES`], with which the whole leaf succeeds for
/// anyone (BIP342) — the standard bytes BIPs give OP_CAT (`0x7e`) or OP_VAULT
/// (`0xbb`) are such — or an upgradable no-op (`OP_NOP1`, `OP_NOP4` to
/// `OP_NOP10`; `OP_NOP4` is BIP119's OP_CHECKTEMPLATEVERIFY byte), which
/// checks nothing. A wallet refuses to pay such a leaf. Parsing stops at the
/// first malformed instruction.
pub fn leaf_unsafe_opcode(leaf: &Script) -> Option<bitcoin::Opcode> {
    leaf.instructions()
        .map_while(Result::ok)
        .find_map(|instruction| match instruction {
            Instruction::Op(op)
                if (op.classify(ClassifyContext::TapScript) == Class::SuccessOp
                    && !ENFORCED_OPCODES.contains(&op.to_u8()))
                    || matches!(op.to_u8(), 0xb0 | 0xb3..=0xb9) =>
            {
                Some(op)
            }
            _ => None,
        })
}

/// [`enforce_transaction`] under consensus rules, for tests of the leaves
/// themselves.
#[cfg(test)]
pub(crate) fn enforce_consensus(
    tx: &Transaction,
    prevouts: &HashMap<OutPoint, TxOut>,
) -> Result<(), TapscriptError> {
    enforce_transaction(tx, prevouts, None, ValidationMode::Consensus)
}

/// Builders shared by the tapscript, block-producer and wallet tests: a real
/// Taproot v1 script-path witness over a single leaf under a fixed internal
/// key, the demo OP_CAT leaf, and a one-input transaction carrying a witness.
#[cfg(test)]
pub(crate) mod test_helpers {
    use bitcoin::{
        Opcode, ScriptBuf, Sequence, TxIn, Witness,
        hashes::{Hash as _, sha256},
        opcodes::all::OP_SHA256,
        script::Builder,
        secp256k1::{Secp256k1, SecretKey},
        taproot::{LeafVersion, TaprootBuilder, TaprootSpendInfo},
    };

    use super::{OP_CAT, OP_CTV, Transaction};

    /// The taptree of `leaf` alone under the fixed internal key.
    fn single_leaf_spend_info(leaf: &ScriptBuf) -> TaprootSpendInfo {
        let secp = Secp256k1::new();
        let internal = SecretKey::from_slice(&[0x11; 32]).unwrap().keypair(&secp);
        let (internal_xonly, _) = internal.x_only_public_key();
        TaprootBuilder::new()
            .add_leaf(0, leaf.clone())
            .unwrap()
            .finalize(&secp, internal_xonly)
            .unwrap()
    }

    /// Build a real Taproot v1 script-path witness [<stack...>, leaf, control].
    pub(crate) fn taproot_script_path_witness(leaf: &ScriptBuf, stack: Vec<Vec<u8>>) -> Witness {
        let control = single_leaf_spend_info(leaf)
            .control_block(&(leaf.clone(), LeafVersion::TapScript))
            .unwrap();
        let mut w = Witness::new();
        for elem in stack {
            w.push(elem);
        }
        w.push(leaf.as_bytes());
        w.push(control.serialize());
        w
    }

    pub(crate) fn cat_hash_leaf() -> ScriptBuf {
        let expected = sha256::Hash::hash(b"abcd").to_byte_array().to_vec();
        Builder::new()
            .push_opcode(Opcode::from(OP_CAT))
            .push_opcode(OP_SHA256)
            .push_slice(<&bitcoin::script::PushBytes>::try_from(expected.as_slice()).unwrap())
            .push_opcode(bitcoin::opcodes::all::OP_EQUAL)
            .into_script()
    }

    pub(crate) fn tx_with_witness(w: Witness) -> Transaction {
        Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::locktime::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: bitcoin::OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: w,
            }],
            output: vec![],
        }
    }

    /// The P2TR scriptPubKey committing to `leaf` alone, matching
    /// [`taproot_script_path_witness`].
    pub(crate) fn p2tr_script_pubkey(leaf: &ScriptBuf) -> ScriptBuf {
        ScriptBuf::new_p2tr_tweaked(single_leaf_spend_info(leaf).output_key())
    }

    /// `<hash> OP_CHECKTEMPLATEVERIFY`.
    pub(crate) fn ctv_leaf(hash: &[u8]) -> ScriptBuf {
        Builder::new()
            .push_slice(<&bitcoin::script::PushBytes>::try_from(hash).unwrap())
            .push_opcode(Opcode::from(OP_CTV))
            .into_script()
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::{
        Amount, Opcode, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
        absolute::LockTime,
        hashes::{Hash as _, HashEngine as _, sha256},
        opcodes::all::{
            OP_2DROP, OP_2DUP, OP_CHECKSIGVERIFY, OP_CODESEPARATOR, OP_CSV, OP_DROP, OP_PUSHNUM_2,
        },
        script::Builder,
        secp256k1::{Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey},
        sighash::{Prevouts, SighashCache, TapSighashType},
        taproot::{LeafVersion, TapLeafHash, TaprootBuilder, TaprootSpendInfo},
        transaction::Version,
    };

    use super::{test_helpers::*, *};

    #[test]
    fn valid_cat_spend_accepted() {
        let leaf = cat_hash_leaf();
        let w = taproot_script_path_witness(&leaf, vec![b"ab".to_vec(), b"cd".to_vec()]);
        enforce_consensus(&tx_with_witness(w), &HashMap::new()).expect("valid CAT spend accepted");
    }

    #[test]
    fn invalid_cat_spend_rejected() {
        let leaf = cat_hash_leaf();
        let w = taproot_script_path_witness(&leaf, vec![b"ax".to_vec(), b"cd".to_vec()]);
        assert!(enforce_consensus(&tx_with_witness(w), &HashMap::new()).is_err());
    }

    #[test]
    fn keypath_spend_ignored() {
        // A single-element (key-path) witness is not our concern.
        let mut w = Witness::new();
        w.push(vec![0u8; 64]);
        enforce_consensus(&tx_with_witness(w), &HashMap::new()).expect("key-path ignored");
    }

    /// Only a spend of a P2TR output is enforced, whatever the witness looks
    /// like. A depth-one P2QH control block is 33 bytes, the same length as a
    /// Taproot one, and other witness programs are anyone-can-spend to Core.
    #[test]
    fn only_p2tr_spends_are_enforced() {
        let leaf = cat_hash_leaf();
        let mut w = Witness::new();
        w.push(b"ax"); // an invalid CAT stack
        w.push(b"cd");
        w.push(leaf.as_bytes());
        let mut control = vec![0xc1];
        control.extend_from_slice(&[0xab; 32]);
        w.push(control);
        let tx = tx_with_witness(w);

        let program = |version: u8, len: usize| {
            let mut spk = vec![version, len as u8];
            spk.extend(std::iter::repeat_n(0x33, len));
            ScriptBuf::from_bytes(spk)
        };
        let others = [
            program(0x52, 32), // P2QH
            program(0x53, 32), // witness v3
            program(0x51, 2),  // P2A-shaped v1
            program(0x51, 20), // v1, not 32 bytes
        ];
        for script_pubkey in others {
            let prevouts = HashMap::from([(
                tx.input[0].previous_output,
                TxOut {
                    value: bitcoin::Amount::from_sat(1),
                    script_pubkey: script_pubkey.clone(),
                },
            )]);
            enforce_consensus(&tx, &prevouts)
                .unwrap_or_else(|err| panic!("{script_pubkey} is left alone: {err}"));
        }
        let prevouts = HashMap::from([(
            tx.input[0].previous_output,
            TxOut {
                value: bitcoin::Amount::from_sat(1),
                script_pubkey: program(0x51, 32),
            },
        )]);
        assert!(
            enforce_consensus(&tx, &prevouts).is_err(),
            "a P2TR spend is enforced"
        );
        assert!(
            enforce_consensus(&tx, &HashMap::new()).is_err(),
            "an unresolved prevout is enforced"
        );
    }

    #[test]
    fn script_path_without_enforced_opcode_ignored() {
        // A pure OP_TRUE leaf (no BIP360+ opcode) is left to Core.
        let leaf = Builder::new()
            .push_opcode(bitcoin::opcodes::all::OP_PUSHNUM_1)
            .into_script();
        let w = taproot_script_path_witness(&leaf, vec![]);
        enforce_consensus(&tx_with_witness(w), &HashMap::new()).expect("non-enforced leaf ignored");
    }

    // End-to-end OP_VAULT / OP_VAULT_RECOVER tests over real Taproot vaults
    // built with `TaprootBuilder` and real Schnorr signatures. The
    // trigger-output taptree is built *independently* of the interpreter's
    // reconstruction, so a match proves the reconstruction; forged signatures,
    // tampered outputs, and value-not-preserved must each reject.

    const INPUT_AMOUNT: u64 = 100_000;
    const SPEND_DELAY: u8 = 6;

    fn secp() -> Secp256k1<bitcoin::secp256k1::All> {
        Secp256k1::new()
    }

    fn internal_key() -> XOnlyPublicKey {
        let kp = SecretKey::from_slice(&[0x22; 32]).unwrap().keypair(&secp());
        kp.x_only_public_key().0
    }

    fn trigger_keypair() -> Keypair {
        SecretKey::from_slice(&[0x33; 32]).unwrap().keypair(&secp())
    }

    /// The withdrawal leaf-update body: `OP_CSV OP_DROP OP_CTV`.
    fn body_script() -> ScriptBuf {
        Builder::new()
            .push_opcode(OP_CSV)
            .push_opcode(OP_DROP)
            .push_opcode(Opcode::from(OP_CTV))
            .into_script()
    }

    fn recover_leaf(recovery_spk_hash: &[u8; 32]) -> ScriptBuf {
        Builder::new()
            .push_slice(recovery_spk_hash)
            .push_opcode(Opcode::from(OP_VAULT_RECOVER))
            .into_script()
    }

    /// The canonical trigger leaf:
    /// `<trigger-pubkey> OP_CHECKSIGVERIFY <spend-delay> 2 <body> OP_VAULT`.
    fn trigger_leaf(trigger_xonly: &XOnlyPublicKey) -> ScriptBuf {
        let body = body_script();
        Builder::new()
            .push_slice(trigger_xonly.serialize())
            .push_opcode(OP_CHECKSIGVERIFY)
            .push_slice([SPEND_DELAY])
            .push_opcode(OP_PUSHNUM_2)
            .push_slice(<&bitcoin::script::PushBytes>::try_from(body.as_bytes()).unwrap())
            .push_opcode(Opcode::from(OP_VAULT))
            .into_script()
    }

    /// The leaf-update (withdrawal) leaf built the way a wallet would —
    /// independently of the interpreter's reconstruction:
    /// `<target-CTV-hash> <spend-delay> OP_CSV OP_DROP OP_CTV`. The spend-delay is
    /// pushed minimally (`push_int` → OP_6 for delay 6), matching the reference
    /// `PushAll` encoding the interpreter reconstructs with.
    fn leaf_update(ctv_hash: &[u8; 32]) -> ScriptBuf {
        Builder::new()
            .push_slice(ctv_hash)
            .push_int(SPEND_DELAY as i64)
            .push_opcode(OP_CSV)
            .push_opcode(OP_DROP)
            .push_opcode(Opcode::from(OP_CTV))
            .into_script()
    }

    fn taptree(leaf_a: &ScriptBuf, leaf_b: &ScriptBuf) -> TaprootSpendInfo {
        TaprootBuilder::new()
            .add_leaf(1, leaf_a.clone())
            .unwrap()
            .add_leaf(1, leaf_b.clone())
            .unwrap()
            .finalize(&secp(), internal_key())
            .unwrap()
    }

    fn p2tr_spk(info: &TaprootSpendInfo) -> ScriptBuf {
        ScriptBuf::new_p2tr_tweaked(info.output_key())
    }

    fn control_bytes(info: &TaprootSpendInfo, leaf: &ScriptBuf) -> Vec<u8> {
        info.control_block(&(leaf.clone(), LeafVersion::TapScript))
            .unwrap()
            .serialize()
    }

    fn vault_outpoint(n: u32) -> OutPoint {
        OutPoint {
            txid: OutPoint::null().txid,
            vout: n,
        }
    }

    /// Build a fully-signed single-input trigger spend of a vault, returning the
    /// tx and its prevout map. A non-zero `revault_amount` goes to a revault
    /// output (index 1) reusing the vault scriptPubKey, the rest to the trigger
    /// output (index 0). `mutate_outputs` can tamper with the outputs before
    /// signing (they are committed by the sighash).
    fn signed_trigger(
        revault_amount: u64,
        mutate_outputs: impl FnOnce(&mut Vec<TxOut>),
    ) -> (Transaction, HashMap<OutPoint, TxOut>) {
        let trigger_kp = trigger_keypair();
        let recover = recover_leaf(&interp_recovery_hash(&ScriptBuf::from_bytes(vec![0x51])));
        let trigger = trigger_leaf(&trigger_kp.x_only_public_key().0);
        let vault_info = taptree(&recover, &trigger);
        let vault_txout = TxOut {
            value: Amount::from_sat(INPUT_AMOUNT),
            script_pubkey: p2tr_spk(&vault_info),
        };

        let ctv_hash = [0x77u8; 32];
        let mut output = vec![TxOut {
            value: Amount::from_sat(INPUT_AMOUNT - revault_amount),
            script_pubkey: p2tr_spk(&taptree(&recover, &leaf_update(&ctv_hash))),
        }];
        if revault_amount > 0 {
            output.push(TxOut {
                value: Amount::from_sat(revault_amount),
                script_pubkey: vault_txout.script_pubkey.clone(),
            });
        }
        mutate_outputs(&mut output);

        let outpoint = vault_outpoint(0);
        let mut tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: outpoint,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output,
        };

        let leaf_hash = TapLeafHash::from_script(&trigger, LeafVersion::TapScript);
        let sighash = SighashCache::new(&tx)
            .taproot_script_spend_signature_hash(
                0,
                &Prevouts::All(std::slice::from_ref(&vault_txout)),
                leaf_hash,
                TapSighashType::Default,
            )
            .unwrap();
        let sig = secp()
            .sign_schnorr_no_aux_rand(&Message::from_digest(sighash.to_byte_array()), &trigger_kp);
        let tap_sig = bitcoin::taproot::Signature {
            signature: sig,
            sighash_type: TapSighashType::Default,
        };

        // Witness stack (bottom→top): revault-amount, revault-idx (-1 for
        // none), trigger-idx, target-CTV-hash, signature; then leaf + control.
        let mut w = Witness::new();
        w.push(scriptnum(revault_amount as i64));
        w.push(scriptnum(if revault_amount > 0 { 1 } else { -1 }));
        w.push(scriptnum(0));
        w.push(ctv_hash);
        w.push(tap_sig.to_vec());
        w.push(trigger.as_bytes());
        w.push(control_bytes(&vault_info, &trigger));
        tx.input[0].witness = w;

        (tx, HashMap::from([(outpoint, vault_txout)]))
    }

    /// A minimally-encoded `CScriptNum` witness stack item.
    fn scriptnum(n: i64) -> Vec<u8> {
        let mut buf = [0u8; 8];
        let len = bitcoin::script::write_scriptint(&mut buf, n);
        buf[..len].to_vec()
    }

    /// Compute the VaultRecoverySPK tagged hash the same way the interpreter
    /// does — used to build the recover leaf's committed hash.
    fn interp_recovery_hash(spk: &ScriptBuf) -> [u8; 32] {
        let tag = sha256::Hash::hash(b"VaultRecoverySPK");
        let mut msg = Vec::new();
        // CompactSize(len) — spk lengths in tests are < 0xfd.
        msg.push(spk.len() as u8);
        msg.extend_from_slice(spk.as_bytes());
        let mut eng = sha256::Hash::engine();
        eng.input(tag.as_ref());
        eng.input(tag.as_ref());
        eng.input(&msg);
        sha256::Hash::from_engine(eng).to_byte_array()
    }

    #[test]
    fn valid_trigger_accepts_and_reconstructs_taptree() {
        let (tx, prevouts) = signed_trigger(0, |_| {});
        enforce_consensus(&tx, &prevouts).expect("valid signed trigger accepts");
    }

    #[test]
    fn forged_signature_rejected() {
        let (mut tx, prevouts) = signed_trigger(0, |_| {});
        // The signature is element 4 of the witness stack.
        edit_witness(&mut tx, |elems| elems[4][10] ^= 0x01);
        assert_eq!(interp_err(&tx, &prevouts), InterpError::SchnorrVerifyFailed);
    }

    /// Rebuild `tx`'s first witness after `edit` changes its elements.
    fn edit_witness(tx: &mut Transaction, edit: impl FnOnce(&mut Vec<Vec<u8>>)) {
        let mut elems = tx.input[0].witness.to_vec();
        edit(&mut elems);
        tx.input[0].witness = Witness::from_slice(&elems);
    }

    fn interp_err(tx: &Transaction, prevouts: &HashMap<OutPoint, TxOut>) -> InterpError {
        match enforce_consensus(tx, prevouts) {
            Err(TapscriptError::Interp { source, .. }) => source,
            other => panic!("expected an interpreter error, got {other:?}"),
        }
    }

    /// BIP341: an explicit 0x00 sighash byte is invalid, though it would
    /// verify as SIGHASH_DEFAULT.
    #[test]
    fn explicit_default_sighash_byte_rejected() {
        let (mut tx, prevouts) = signed_trigger(0, |_| {});
        edit_witness(&mut tx, |elems| elems[4].push(0x00));
        assert_eq!(
            interp_err(&tx, &prevouts),
            InterpError::BadSignatureEncoding
        );
    }

    #[test]
    fn annex_rejected() {
        let (mut tx, prevouts) = signed_trigger(0, |_| {});
        edit_witness(&mut tx, |elems| elems.push(vec![0x50]));
        assert_eq!(interp_err(&tx, &prevouts), InterpError::AnnexNotAllowed);
    }

    /// A leaf with a foreign OP_SUCCESSx or an upgradable no-op is flagged;
    /// one using only the BIP360+ bytes, or such a byte as push data, is not.
    #[test]
    fn unsafe_leaf_opcodes_are_flagged() {
        use bitcoin::{opcodes::all::OP_EQUAL, script::Builder};
        let flagged = |op: u8| {
            leaf_unsafe_opcode(
                &Builder::new()
                    .push_slice([1, 2])
                    .push_opcode(Opcode::from(op))
                    .push_opcode(OP_EQUAL)
                    .into_script(),
            )
            .map(|op| op.to_u8())
        };
        for op in [0x7e, 0xbb, 0xbc, 0xb0, 0xb3, 0xb9, 0x50] {
            assert_eq!(flagged(op), Some(op), "{op:#x}");
        }
        for op in ENFORCED_OPCODES.into_iter().chain([0xb1, 0xb2, 0x61]) {
            assert_eq!(flagged(op), None, "{op:#x}");
        }
        let in_push = Builder::new().push_slice([0x7e, 0xb3]).into_script();
        assert_eq!(leaf_unsafe_opcode(&in_push), None);
    }

    /// A leaf with another OP_SUCCESSx is Core's, which succeeds on it.
    #[test]
    fn other_op_success_leaves_the_leaf_to_core() {
        let mut leaf = cat_hash_leaf().into_bytes();
        leaf.push(0xbb);
        let w = taproot_script_path_witness(
            &ScriptBuf::from_bytes(leaf),
            vec![b"ax".to_vec(), b"cd".to_vec()],
        );
        assert!(!input_reveals_enforced_leaf(&w));
        enforce_consensus(&tx_with_witness(w), &HashMap::new()).expect("left to Core");
    }

    /// A spend of the single-leaf output committing to `leaf`, with `stack`
    /// below a SIGHASH_DEFAULT signature by the trigger key at `codesep`.
    fn signed_leaf_spend(
        leaf: &ScriptBuf,
        stack: Vec<Vec<u8>>,
        codesep: u32,
    ) -> (Transaction, HashMap<OutPoint, TxOut>) {
        // The commitment is Core's check, not the interpreter's: any P2TR
        // scriptPubKey signs and verifies alike.
        let prevout = TxOut {
            value: Amount::from_sat(INPUT_AMOUNT),
            script_pubkey: ScriptBuf::from_bytes([&[0x51, 0x20][..], &[0x33; 32]].concat()),
        };
        let mut tx = tx_with_witness(Witness::new());
        let leaf_hash = TapLeafHash::from_script(leaf, LeafVersion::TapScript);
        let sighash = SighashCache::new(&tx)
            .taproot_signature_hash(
                0,
                &Prevouts::All(std::slice::from_ref(&prevout)),
                None,
                Some((leaf_hash, codesep)),
                TapSighashType::Default,
            )
            .unwrap();
        let sig = secp().sign_schnorr_no_aux_rand(
            &Message::from_digest(sighash.to_byte_array()),
            &trigger_keypair(),
        );
        let mut stack = stack;
        stack.push(sig.serialize().to_vec());
        tx.input[0].witness = taproot_script_path_witness(leaf, stack);
        (tx, HashMap::from([(OutPoint::null(), prevout)]))
    }

    /// BIP342: the sighash commits to the last executed OP_CODESEPARATOR.
    #[test]
    fn codeseparator_position_is_signed() {
        let leaf = Builder::new()
            .push_opcode(OP_CODESEPARATOR)
            .push_slice(trigger_keypair().x_only_public_key().0.serialize())
            .push_opcode(OP_CHECKSIGVERIFY)
            .push_opcode(Opcode::from(OP_CAT))
            .into_script();
        let stack = || vec![b"ab".to_vec(), b"cd".to_vec()];
        let (tx, prevouts) = signed_leaf_spend(&leaf, stack(), 0);
        enforce_consensus(&tx, &prevouts).expect("signed at the codeseparator");
        let (tx, prevouts) = signed_leaf_spend(&leaf, stack(), u32::MAX);
        assert_eq!(interp_err(&tx, &prevouts), InterpError::SchnorrVerifyFailed);
    }

    /// BIP342: each signature check spends 50 of a budget of 50 plus the
    /// witness size, so a short leaf cannot repeat checks without bound.
    #[test]
    fn validation_weight_budget_enforced() {
        let leaf = |checks: usize| {
            let mut builder =
                Builder::new().push_slice(trigger_keypair().x_only_public_key().0.serialize());
            for _ in 0..checks {
                builder = builder.push_opcode(OP_2DUP).push_opcode(OP_CHECKSIGVERIFY);
            }
            builder
                .push_opcode(OP_2DROP)
                .push_opcode(Opcode::from(OP_CAT))
                .into_script()
        };
        let stack = || vec![b"ab".to_vec(), b"cd".to_vec()];
        // Four checks: a 150-byte witness gives 200, spent exactly to zero.
        let (tx, prevouts) = signed_leaf_spend(&leaf(4), stack(), u32::MAX);
        assert_eq!(tx.input[0].witness.size(), 150);
        enforce_consensus(&tx, &prevouts).expect("four checks fit the budget");
        let (tx, prevouts) = signed_leaf_spend(&leaf(5), stack(), u32::MAX);
        assert_eq!(
            interp_err(&tx, &prevouts),
            InterpError::ValidationWeightExceeded
        );
    }

    /// OP_VAULT pays one budget unit per byte of the leaf-update script it
    /// rebuilds, so duplicating a big item on the stack cannot make it hash
    /// more than the witness pays for.
    #[test]
    fn op_vault_hashing_is_budgeted() {
        let mut builder = Builder::new().push_opcode(OP_DROP); // the signature
        for _ in 0..9 {
            builder = builder.push_opcode(bitcoin::opcodes::all::OP_DUP);
        }
        let leaf = builder
            .push_int(10)
            .push_slice([0x51])
            .push_opcode(Opcode::from(OP_VAULT))
            .into_script();
        // revault amount 0, revault index -1, trigger index 0, one 520-byte item.
        let stack = vec![vec![], vec![0x81], vec![], vec![0xab; 520]];
        let (mut tx, prevouts) = signed_leaf_spend(&leaf, stack, u32::MAX);
        // A P2TR trigger output, so without the charge the leaf would go on
        // to rebuild and hash the 5 KB script. The leaf drops its signature
        // unchecked, so adding the output after signing changes nothing.
        tx.output.push(TxOut {
            value: Amount::from_sat(INPUT_AMOUNT),
            script_pubkey: p2tr_spk(&taptree(&body_script(), &body_script())),
        });
        assert_eq!(
            interp_err(&tx, &prevouts),
            InterpError::ValidationWeightExceeded
        );
    }

    #[test]
    fn tampered_trigger_output_rejected() {
        // A trigger output whose taptree does not match the leaf-update
        // reconstruction must reject. Point it at a bare p2tr instead.
        let (tx, prevouts) = signed_trigger(0, |outputs| {
            outputs[0].script_pubkey = p2tr_spk(&taptree(&body_script(), &body_script()));
        });
        assert_eq!(
            interp_err(&tx, &prevouts),
            InterpError::VaultTriggerMismatch
        );
    }

    #[test]
    fn value_not_preserved_rejected() {
        // Trigger output carries less than the input value (no revault): the
        // OP_VAULT short-circuit value check must reject.
        let (tx, prevouts) = signed_trigger(0, |outputs| {
            outputs[0].value = Amount::from_sat(INPUT_AMOUNT - 1);
        });
        assert_eq!(
            interp_err(&tx, &prevouts),
            InterpError::VaultValueNotPreserved
        );
    }

    #[test]
    fn missing_prevout_fails_closed() {
        // Without the vault input's prevout, OP_VAULT cannot resolve the amount.
        let (tx, _prevouts) = signed_trigger(0, |_| {});
        // The trigger-auth sighash needs the prevout first → MissingPrevout.
        assert_eq!(
            interp_err(&tx, &HashMap::new()),
            InterpError::MissingPrevout
        );
    }

    /// Build a signed (unauthorized) recovery spending `n_inputs` vault inputs
    /// into a single recovery output — exercising deferred value aggregation.
    fn recovery_spend(
        n_inputs: usize,
        recovery_value: u64,
    ) -> (Transaction, HashMap<OutPoint, TxOut>) {
        let trigger_xonly = trigger_keypair().x_only_public_key().0;
        let recovery_spk = ScriptBuf::from_bytes(vec![0x51]);
        let recovery_hash = interp_recovery_hash(&recovery_spk);
        let recover = recover_leaf(&recovery_hash);
        let trigger = trigger_leaf(&trigger_xonly);
        let vault_info = taptree(&recover, &trigger);
        let vault_spk = p2tr_spk(&vault_info);
        let control = control_bytes(&vault_info, &recover);

        let mut inputs = Vec::new();
        let mut prevouts = HashMap::new();
        for i in 0..n_inputs {
            let outpoint = vault_outpoint(i as u32);
            prevouts.insert(
                outpoint,
                TxOut {
                    value: Amount::from_sat(INPUT_AMOUNT),
                    script_pubkey: vault_spk.clone(),
                },
            );
            // Witness (bottom→top): recovery-vout-idx(0); then recover leaf +
            // control. The recovery-sPK-hash is pushed by the leaf.
            let mut w = Witness::new();
            w.push::<&[u8]>(&[]); // recovery-vout-idx = 0
            w.push(recover.as_bytes());
            w.push(control.clone());
            inputs.push(TxIn {
                previous_output: outpoint,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: w,
            });
        }
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: inputs,
            output: vec![TxOut {
                value: Amount::from_sat(recovery_value),
                script_pubkey: recovery_spk,
            }],
        };
        (tx, prevouts)
    }

    #[test]
    fn valid_recovery_accepts() {
        let (tx, prevouts) = recovery_spend(1, INPUT_AMOUNT);
        enforce_consensus(&tx, &prevouts).expect("valid recovery accepts");
    }

    #[test]
    fn batched_recovery_aggregates_value() {
        // Two vault inputs recovered into one output: the output must carry the
        // sum. Exactly the sum accepts; one sat short rejects.
        let (tx_ok, prevouts_ok) = recovery_spend(2, INPUT_AMOUNT * 2);
        enforce_consensus(&tx_ok, &prevouts_ok).expect("batched recovery accepts at full sum");

        let (tx_bad, prevouts_bad) = recovery_spend(2, INPUT_AMOUNT * 2 - 1);
        let err = enforce_consensus(&tx_bad, &prevouts_bad).unwrap_err();
        assert!(
            matches!(
                err,
                TapscriptError::Deferred {
                    source: InterpError::VaultValueNotPreserved,
                }
            ),
            "expected deferred VaultValueNotPreserved, got {err:?}"
        );
    }

    #[test]
    fn recovery_wrong_output_spk_rejected() {
        // Recovery output whose sPK does not hash to the committed value rejects.
        let (mut tx, prevouts) = recovery_spend(1, INPUT_AMOUNT);
        tx.output[0].script_pubkey = ScriptBuf::from_bytes(vec![0x52]); // different sPK
        assert_eq!(
            interp_err(&tx, &prevouts),
            InterpError::VaultRecoverMismatch
        );
    }

    /// Build a withdrawal spend of a *triggered* vault output: the leaf-update
    /// leaf `<CTV-hash> <spend-delay> OP_CSV OP_DROP OP_CTV`. `seq` is the input's
    /// nSequence (the relative timelock the enforcer checks against the delay).
    /// The CTV hash is bound to this exact tx so OP_CTV always matches — only the
    /// timelock varies.
    fn withdrawal_spend(seq: u32) -> Transaction {
        let recovery_spk = ScriptBuf::from_bytes(vec![0x51]);
        let recover = recover_leaf(&interp_recovery_hash(&recovery_spk));

        let mut wtx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: vault_outpoint(0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::from_consensus(seq),
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(INPUT_AMOUNT),
                script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
            }],
        };
        // CTV commits to the tx template (not the prevout), so compute it now.
        let ctv_hash = default_check_template_verify_hash(&wtx, 0);
        let lu = leaf_update(&ctv_hash);
        let trig_info = taptree(&recover, &lu);
        let control = control_bytes(&trig_info, &lu);
        let mut w = Witness::new();
        w.push(lu.as_bytes());
        w.push(control);
        wtx.input[0].witness = w;
        wtx
    }

    #[test]
    fn withdrawal_after_delay_accepts() {
        // Sequence == delay satisfies the lock.
        let tx = withdrawal_spend(SPEND_DELAY as u32);
        enforce_consensus(&tx, &HashMap::new()).expect("withdrawal at delay accepts");
    }

    #[test]
    fn early_withdrawal_rejected() {
        // Sequence below the spend-delay must reject — the delay is real, so a
        // triggered withdrawal cannot complete before the recovery window.
        let tx = withdrawal_spend((SPEND_DELAY - 1) as u32);
        assert_eq!(
            interp_err(&tx, &HashMap::new()),
            InterpError::TimelockNotSatisfied
        );
    }

    #[test]
    fn valid_revault_accepts() {
        let (tx, prevouts) = signed_trigger(40_000, |_| {});
        enforce_consensus(&tx, &prevouts).expect("valid revault accepts");
    }

    #[test]
    fn revault_wrong_spk_rejected() {
        // Revault output must reuse the input's scriptPubKey exactly.
        let (tx, prevouts) = signed_trigger(40_000, |outputs| {
            outputs[1].script_pubkey = ScriptBuf::from_bytes(vec![0x52]);
        });
        assert_eq!(
            interp_err(&tx, &prevouts),
            InterpError::VaultRevaultMismatch
        );
    }
}
