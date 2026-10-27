//! BIP 345 (OP_VAULT) wallet support: the vault taptree, the store of vault
//! parameters and tracked outputs (the `vault_*` tables of `tapscript.mdb`),
//! and the nonstandard spends (trigger, complete, recover)
//! that leave the vault.
//!
//! The vault is a P2TR output with two leaves:
//!
//! ```text
//! recover: <recovery-sPK-hash> OP_VAULT_RECOVER
//! trigger: <trigger-pubkey> OP_CHECKSIGVERIFY <spend-delay> 2 <body> OP_VAULT
//! body:    OP_CSV OP_DROP OP_CTV
//! ```
//!
//! A trigger spend replaces the trigger leaf with the withdrawal leaf
//! `<target-CTV-hash> <spend-delay> OP_CSV OP_DROP OP_CTV`; the recover leaf
//! survives so Key #2 can still cancel until the withdrawal completes.
//!
//! Key #1 is never stored: it derives from the seed root at the parameters'
//! `key_index` whenever a trigger is signed, so it is protected exactly as
//! the seed is.

use bitcoin::{
    Amount, OutPoint, Psbt, ScriptBuf, Sequence, TapSighashType, Transaction, TxIn, TxOut, Txid,
    Weight, Witness,
    absolute::LockTime,
    key::Secp256k1,
    opcodes::all::{OP_CHECKSIGVERIFY, OP_CSV, OP_DROP, OP_PUSHNUM_2},
    psbt::PsbtSighashType,
    script::{Builder, PushBytes},
    secp256k1::{Keypair, XOnlyPublicKey},
    taproot::TaprootSpendInfo,
    transaction::Version,
};
use fallible_iterator::FallibleIterator as _;
use serde::{Deserialize, Serialize};
use sneed::RwTxn;

use crate::{
    validator::tapscript::{OP_CTV, OP_VAULT, OP_VAULT_RECOVER, interp},
    wallet::{
        error,
        p2qh_derive::{Root, derive_vault_secret},
        taproot::{self, scriptnum},
        tapscript_dbs::{self, TapscriptDbs, Tracked},
    },
};

/// The parameters a vault address is built from. Holds no secret.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct VaultParams {
    /// Key #1, x-only.
    pub trigger_pubkey: Vec<u8>,
    /// Index under the seed root Key #1 derives at: [`vault_key_index`] of
    /// the recovery scriptPubKey and spend delay.
    pub key_index: u32,
    /// Key #2 as the user supplied it.
    pub recovery_key: String,
    pub recovery_spk: Vec<u8>,
    pub spend_delay: u32,
}

/// The index Key #1 of the vault with these parameters derives at. The same
/// parameters always give the same vault, so restoring one needs nothing but
/// its parameters; the index is public, the key still needs the seed.
#[must_use]
pub fn vault_key_index(recovery_spk: &[u8], spend_delay: u32) -> u32 {
    let mut msg = recovery_spk.to_vec();
    msg.extend_from_slice(&spend_delay.to_le_bytes());
    let hash = interp::tagged_hash(b"bip360p/vault-index", &msg);
    u32::from_le_bytes([hash[0], hash[1], hash[2], hash[3]]) & 0x7fff_ffff
}

fn keypair_at(root: &Root, index: u32) -> Result<Keypair, error::Vault> {
    Keypair::from_seckey_slice(&Secp256k1::new(), &derive_vault_secret(root, index))
        .map_err(|_| error::Vault::BuildScript("bad derived trigger secret".into()))
}

impl VaultParams {
    /// Parameters whose Key #1 is the seed root's vault key at
    /// [`vault_key_index`] of `recovery_spk` and `spend_delay`.
    pub fn from_root(
        root: &Root,
        recovery_key: String,
        recovery_spk: ScriptBuf,
        spend_delay: u32,
    ) -> Result<Self, error::Vault> {
        let key_index = vault_key_index(recovery_spk.as_bytes(), spend_delay);
        let key = keypair_at(root, key_index)?;
        Ok(Self {
            trigger_pubkey: key.x_only_public_key().0.serialize().to_vec(),
            key_index,
            recovery_key,
            recovery_spk: recovery_spk.into_bytes(),
            spend_delay,
        })
    }

    /// Key #1, re-derived from `root` at `key_index`; the stored pubkey must
    /// match, or the root is not the seed this vault was made from.
    pub fn trigger_keypair(&self, root: &Root) -> Result<Keypair, error::Vault> {
        let key = keypair_at(root, self.key_index)?;
        if key.x_only_public_key().0.serialize() == *self.trigger_pubkey {
            return Ok(key);
        }
        Err(error::Vault::KeyMismatch {
            index: self.key_index,
        })
    }

    pub fn trigger_xonly(&self) -> Result<XOnlyPublicKey, error::Vault> {
        XOnlyPublicKey::from_slice(&self.trigger_pubkey)
            .map_err(|_| error::Vault::BuildScript("bad trigger pubkey".into()))
    }

    pub fn recovery_script_pubkey(&self) -> ScriptBuf {
        ScriptBuf::from_bytes(self.recovery_spk.clone())
    }

    /// `<recovery-sPK-hash> OP_VAULT_RECOVER`
    pub fn recover_leaf(&self) -> ScriptBuf {
        Builder::new()
            .push_slice(interp::vault_recovery_spk_hash(
                &self.recovery_script_pubkey(),
            ))
            .push_opcode(bitcoin::Opcode::from(OP_VAULT_RECOVER))
            .into_script()
    }

    /// `<trigger-pubkey> OP_CHECKSIGVERIFY <spend-delay> 2 <body> OP_VAULT`
    pub fn trigger_leaf(&self) -> Result<ScriptBuf, error::Vault> {
        let body = body_script();
        let body_push = <&PushBytes>::try_from(body.as_bytes())
            .map_err(|_| error::Vault::BuildScript("body script too long".into()))?;
        Ok(Builder::new()
            .push_slice(self.trigger_xonly()?.serialize())
            .push_opcode(OP_CHECKSIGVERIFY)
            .push_int(i64::from(self.spend_delay))
            .push_opcode(OP_PUSHNUM_2)
            .push_slice(body_push)
            .push_opcode(bitcoin::Opcode::from(OP_VAULT))
            .into_script())
    }

    /// `<target> <spend-delay> OP_CSV OP_DROP OP_CTV`, `<target>` pushed
    /// minimally as OP_VAULT rebuilds the leaf. The trigger's witness picks
    /// it: this wallet's are 32-byte CTV hashes, a thief's may be anything.
    pub fn withdrawal_leaf(&self, target: &[u8]) -> ScriptBuf {
        let mut script = Vec::new();
        interp::push_minimal(&mut script, target);
        Builder::from(script)
            .push_int(i64::from(self.spend_delay))
            .push_opcode(OP_CSV)
            .push_opcode(OP_DROP)
            .push_opcode(bitcoin::Opcode::from(OP_CTV))
            .into_script()
    }

    pub fn vault_spend_info(&self) -> Result<TaprootSpendInfo, error::Vault> {
        two_leaf_tree(&self.recover_leaf(), &self.trigger_leaf()?)
    }

    pub fn vault_script_pubkey(&self) -> Result<ScriptBuf, error::Vault> {
        Ok(taproot::script_pubkey(&self.vault_spend_info()?))
    }

    pub fn trigger_spend_info(&self, target: &[u8]) -> Result<TaprootSpendInfo, error::Vault> {
        two_leaf_tree(&self.recover_leaf(), &self.withdrawal_leaf(target))
    }

    pub fn trigger_script_pubkey(&self, target: &[u8]) -> Result<ScriptBuf, error::Vault> {
        Ok(taproot::script_pubkey(&self.trigger_spend_info(target)?))
    }

    /// The withdrawal transaction a trigger commits to: one input (the trigger
    /// output, after `spend_delay` blocks) paying `target` in full, with
    /// nLockTime `lock_time`.
    pub fn withdrawal_template(
        &self,
        prevout: OutPoint,
        target: TxOut,
        lock_time: LockTime,
    ) -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time,
            input: vec![TxIn {
                previous_output: prevout,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::from_height(self.spend_delay as u16),
                witness: Witness::new(),
            }],
            output: vec![target],
        }
    }

    pub fn target_hash(&self, target: TxOut, lock_time: LockTime) -> [u8; 32] {
        let template = self.withdrawal_template(OutPoint::null(), target, lock_time);
        interp::default_check_template_verify_hash(&template, 0)
    }

    /// The weight of the withdrawal paying `target`, the one
    /// [`complete_tx`] builds.
    pub fn withdrawal_weight(
        &self,
        target: TxOut,
        lock_time: LockTime,
    ) -> Result<Weight, error::Vault> {
        let target_hash = self.target_hash(target.clone(), lock_time);
        let mut tx = self.withdrawal_template(OutPoint::null(), target, lock_time);
        tx.input[0].witness = self.withdrawal_witness(&target_hash)?;
        Ok(tx.weight())
    }

    fn withdrawal_witness(&self, target_hash: &[u8]) -> Result<Witness, error::Vault> {
        let leaf = self.withdrawal_leaf(target_hash);
        let control = control_bytes(&self.trigger_spend_info(target_hash)?, &leaf)?;
        Ok(Witness::from_slice(&[leaf.as_bytes(), &control[..]]))
    }
}

/// What a tracked output is.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum OutputKind {
    Vault,
    Trigger {
        target_hash: Vec<u8>,
        target_spk: Vec<u8>,
        target_sats: u64,
    },
}

/// A vault or trigger output the wallet watches.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TrackedOutput {
    pub txid: Txid,
    pub vout: u32,
    pub value_sats: u64,
    pub kind: OutputKind,
    /// The parameters the output was built with; kept per output so a later
    /// `ConfigureVault` does not strand older coins.
    pub params: VaultParams,
    pub confirmed_height: Option<u32>,
    pub spent_by: Option<Txid>,
    /// Height of the block that confirmed `spent_by`. Both are set only from
    /// a connected block: a queued spend may never be mined.
    pub spent_height: Option<u32>,
}

impl TrackedOutput {
    pub fn outpoint(&self) -> OutPoint {
        OutPoint {
            txid: self.txid,
            vout: self.vout,
        }
    }

    pub fn txout(&self) -> Result<TxOut, error::Vault> {
        let script_pubkey = match &self.kind {
            OutputKind::Vault => self.params.vault_script_pubkey()?,
            OutputKind::Trigger { target_hash, .. } => {
                self.params.trigger_script_pubkey(target_hash)?
            }
        };
        Ok(TxOut {
            value: Amount::from_sat(self.value_sats),
            script_pubkey,
        })
    }

    pub fn is_unspent(&self) -> bool {
        self.spent_by.is_none()
    }
}

impl Tracked for TrackedOutput {
    fn outpoint(&self) -> OutPoint {
        self.outpoint()
    }

    fn chain_state(&mut self) -> (&mut Option<u32>, &mut Option<Txid>, &mut Option<u32>) {
        (
            &mut self.confirmed_height,
            &mut self.spent_by,
            &mut self.spent_height,
        )
    }
}

/// The wallet's vault store, over the `vault_*` tables.
#[derive(Clone)]
pub(crate) struct VaultStore {
    dbs: TapscriptDbs,
}

impl VaultStore {
    pub(crate) fn new(dbs: TapscriptDbs) -> Self {
        Self { dbs }
    }

    pub(crate) fn config(&self) -> Result<Option<VaultParams>, error::Vault> {
        let rotxn = self.dbs.read_txn().map_err(error::Lmdb::from)?;
        Ok(self
            .dbs
            .vault
            .config
            .try_get(&rotxn, &())
            .map_err(error::Lmdb::db)?)
    }

    /// Every vault configured.
    pub(crate) fn configs(&self) -> Result<Vec<VaultParams>, error::Vault> {
        let rotxn = self.dbs.read_txn().map_err(error::Lmdb::from)?;
        self.configs_in(&rotxn)
    }

    fn configs_in(
        &self,
        rotxn: &sneed::RoTxn<'_, heed::AnyTls>,
    ) -> Result<Vec<VaultParams>, error::Vault> {
        let configs = self
            .dbs
            .vault
            .configs
            .iter(rotxn)
            .map_err(error::Lmdb::db)?
            .map(|(_, params)| Ok(params))
            .collect()
            .map_err(error::Lmdb::db)?;
        Ok(configs)
    }

    /// Watch `params`' vault from now on, without making it the current
    /// config yet.
    pub(crate) fn add_config(&self, params: &VaultParams) -> Result<(), error::Vault> {
        let vault_spk = params.vault_script_pubkey()?;
        let mut rwtxn = self.dbs.write_txn().map_err(error::Lmdb::from)?;
        self.dbs
            .vault
            .configs
            .put(&mut rwtxn, vault_spk.as_bytes(), params)
            .map_err(error::Lmdb::db)?;
        rwtxn.commit().map_err(error::Lmdb::from)?;
        Ok(())
    }

    /// Persist `params` as the current config and keep it among the
    /// configured vaults.
    pub(crate) fn set_config(&self, params: VaultParams) -> Result<(), error::Vault> {
        let vault_spk = params.vault_script_pubkey()?;
        let mut rwtxn = self.dbs.write_txn().map_err(error::Lmdb::from)?;
        self.dbs
            .vault
            .configs
            .put(&mut rwtxn, vault_spk.as_bytes(), &params)
            .map_err(error::Lmdb::db)?;
        self.dbs
            .vault
            .config
            .put(&mut rwtxn, &(), &params)
            .map_err(error::Lmdb::db)?;
        rwtxn.commit().map_err(error::Lmdb::from)?;
        Ok(())
    }

    /// Whether a vault is configured or any output is tracked, i.e. whether a
    /// block can change anything here.
    pub(crate) fn has_state(&self) -> Result<bool, error::Vault> {
        let rotxn = self.dbs.read_txn().map_err(error::Lmdb::from)?;
        let configured = self
            .dbs
            .vault
            .configs
            .len(&rotxn)
            .map_err(error::Lmdb::db)?
            > 0;
        let tracked = self
            .dbs
            .vault
            .outputs
            .len(&rotxn)
            .map_err(error::Lmdb::db)?
            > 0;
        Ok(configured || tracked)
    }

    pub(crate) fn outputs(&self) -> Result<Vec<TrackedOutput>, error::Vault> {
        let rotxn = self.dbs.read_txn().map_err(error::Lmdb::from)?;
        Ok(tapscript_dbs::outputs_in(&self.dbs.vault.outputs, &rotxn)?)
    }

    pub(crate) fn get(&self, outpoint: OutPoint) -> Result<Option<TrackedOutput>, error::Vault> {
        let rotxn = self.dbs.read_txn().map_err(error::Lmdb::from)?;
        Ok(self
            .dbs
            .vault
            .outputs
            .try_get(&rotxn, &outpoint)
            .map_err(error::Lmdb::db)?)
    }

    /// Record the withdrawal of a trigger about to be queued: its target
    /// scriptPubKey and value, which the chain does not reveal. On disk, so a
    /// trigger mined after a restart is still completable. The row stays once
    /// the trigger confirms: a reorg may apply its block again.
    pub(crate) fn note_pending_trigger(
        &self,
        txid: Txid,
        target_spk: Vec<u8>,
        target_sats: u64,
    ) -> Result<(), error::Vault> {
        let mut rwtxn = self.dbs.write_txn().map_err(error::Lmdb::from)?;
        self.dbs
            .vault
            .pending_triggers
            .put(&mut rwtxn, &txid, &(target_spk, target_sats))
            .map_err(error::Lmdb::db)?;
        rwtxn.commit().map_err(error::Lmdb::from)?;
        Ok(())
    }

    /// Forget a trigger that was never queued.
    pub(crate) fn forget_pending_trigger(&self, txid: Txid) -> Result<(), error::Vault> {
        let mut rwtxn = self.dbs.write_txn().map_err(error::Lmdb::from)?;
        self.dbs
            .vault
            .pending_triggers
            .delete(&mut rwtxn, &txid)
            .map_err(error::Lmdb::db)?;
        rwtxn.commit().map_err(error::Lmdb::from)?;
        Ok(())
    }

    /// Start watching `output`; a no-op if it is already tracked.
    pub(crate) fn track(&self, output: TrackedOutput) -> Result<(), error::Vault> {
        Ok(self.dbs.track(&self.dbs.vault.outputs, &output)?)
    }

    /// Learn from a connected block: confirm tracked outputs, mark spends, and
    /// pick up deposits to the vault address made by other wallets, plus the
    /// trigger and revault outputs of any spend of a tracked vault output,
    /// whoever made it, so a stolen trigger key's withdrawal can be recovered.
    /// A trigger recorded by [`Self::note_pending_trigger`] was queued here
    /// and is completable.
    /// Runs inside the caller's per-block transaction.
    pub(crate) fn apply_block(
        &self,
        rwtxn: &mut RwTxn<'_>,
        block: &bitcoin::Block,
        height: u32,
    ) -> Result<(), error::Vault> {
        let configs = self.configs_in(rwtxn)?;
        let mut outputs = tapscript_dbs::outputs_in(&self.dbs.vault.outputs, rwtxn)?;
        if configs.is_empty() && outputs.is_empty() {
            return Ok(());
        }
        let vaults = configs
            .into_iter()
            .map(|params| Ok((params.vault_script_pubkey()?, OutputKind::Vault, params)))
            .collect::<Result<Vec<_>, error::Vault>>()?;
        let trigger_leaves = vaults
            .iter()
            .map(|(_, _, params)| Ok((params.trigger_leaf()?, params)))
            .collect::<Result<Vec<_>, error::Vault>>()?;
        let mut changed: Vec<TrackedOutput> = Vec::new();
        for tx in &block.txdata {
            let txid = tx.compute_txid();
            // The scriptPubKeys this tx's new outputs are tracked under, after
            // every vault's own.
            let mut spent: Vec<(ScriptBuf, OutputKind, VaultParams)> = Vec::new();
            for input in &tx.input {
                // A trigger's witness is [revault-amount, revault-idx,
                // trigger-idx, target-hash, signature, leaf, control]; the
                // leaf's clean-stack rule fixes it at element 5.
                let revealed = input.witness.nth(5);
                let params = match outputs
                    .iter_mut()
                    .find(|o| o.outpoint() == input.previous_output)
                {
                    Some(o) => {
                        if o.spent_by != Some(txid) || o.spent_height != Some(height) {
                            o.spent_by = Some(txid);
                            o.spent_height = Some(height);
                            changed.push(o.clone());
                        }
                        if o.kind != OutputKind::Vault {
                            continue;
                        }
                        o.params.clone()
                    }
                    // A vault output this store never tracked, such as one a
                    // restored wallet's scan could not see because it was
                    // already triggered: known by the trigger leaf it reveals.
                    // Signing that leaf takes this wallet's Key #1, and the
                    // trigger output is tracked only if it pays the trigger
                    // tree of these params.
                    None => match trigger_leaves
                        .iter()
                        .find(|(leaf, _)| revealed == Some(leaf.as_bytes()))
                    {
                        Some((_, params)) => (*params).clone(),
                        None => continue,
                    },
                };
                // A revault reuses the vault's own scriptPubKey.
                spent.push((
                    params.vault_script_pubkey()?,
                    OutputKind::Vault,
                    params.clone(),
                ));
                let trigger_leaf = params.trigger_leaf()?;
                // The target need not be a 32-byte hash: consensus takes any
                // item, and a thief holding Key #1 may pick one so the trigger
                // goes unwatched. Every trigger is tracked, so it can be
                // recovered.
                if revealed == Some(trigger_leaf.as_bytes())
                    && let Some(target_hash) = input.witness.nth(3)
                {
                    // The chain shows only the hash. Without the target the
                    // trigger is recoverable but not completable.
                    let (target_spk, target_sats) = self
                        .dbs
                        .vault
                        .pending_triggers
                        .try_get(rwtxn, &txid)
                        .map_err(error::Lmdb::db)?
                        .unwrap_or_default();
                    let kind = OutputKind::Trigger {
                        target_hash: target_hash.to_vec(),
                        target_spk,
                        target_sats,
                    };
                    let spk = params.trigger_script_pubkey(target_hash)?;
                    spent.push((spk, kind, params));
                }
            }
            for (vout, txout) in tx.output.iter().enumerate() {
                let outpoint = OutPoint {
                    txid,
                    vout: vout as u32,
                };
                if let Some(o) = outputs.iter_mut().find(|o| o.outpoint() == outpoint) {
                    if o.confirmed_height != Some(height) {
                        o.confirmed_height = Some(height);
                        changed.push(o.clone());
                    }
                    continue;
                }
                if let Some((_, kind, params)) = vaults
                    .iter()
                    .chain(&spent)
                    .find(|(spk, ..)| *spk == txout.script_pubkey)
                {
                    let output = TrackedOutput {
                        txid,
                        vout: vout as u32,
                        value_sats: txout.value.to_sat(),
                        kind: kind.clone(),
                        params: params.clone(),
                        confirmed_height: Some(height),
                        spent_by: None,
                        spent_height: None,
                    };
                    outputs.push(output.clone());
                    changed.push(output);
                }
            }
        }
        for output in &changed {
            tapscript_dbs::put_output(&self.dbs.vault.outputs, rwtxn, output)?;
        }
        Ok(())
    }

    /// Undo block `height` and everything above it after a reorg (see
    /// [`tapscript_dbs::disconnect_block`]).
    pub(crate) fn disconnect_block(
        &self,
        rwtxn: &mut RwTxn<'_>,
        height: u32,
    ) -> Result<(), error::Vault> {
        Ok(tapscript_dbs::disconnect_block(
            &self.dbs.vault.outputs,
            rwtxn,
            height,
        )?)
    }
}

fn body_script() -> ScriptBuf {
    Builder::new()
        .push_opcode(OP_CSV)
        .push_opcode(OP_DROP)
        .push_opcode(bitcoin::Opcode::from(OP_CTV))
        .into_script()
}

fn two_leaf_tree(leaf_a: &ScriptBuf, leaf_b: &ScriptBuf) -> Result<TaprootSpendInfo, error::Vault> {
    taproot::leaf_tree(&[leaf_a.clone(), leaf_b.clone()]).map_err(error::Vault::BuildScript)
}

fn control_bytes(info: &TaprootSpendInfo, leaf: &ScriptBuf) -> Result<Vec<u8>, error::Vault> {
    taproot::control_bytes(info, leaf).map_err(error::Vault::BuildScript)
}

/// Where a trigger spend puts the coins: the trigger output index, the CTV
/// target it commits to, and for a partial withdrawal the revault output
/// index and amount.
#[derive(Clone, Copy, Debug)]
pub struct TriggerSpend {
    pub target_hash: [u8; 32],
    pub trigger_idx: usize,
    pub revault: Option<(usize, u64)>,
}

/// Witness for a trigger spend of a vault output at input `input_index` of
/// `tx`, whose outputs already match `spend`.
pub fn trigger_witness(
    params: &VaultParams,
    key: &Keypair,
    tx: &Transaction,
    input_index: usize,
    prevouts: &[TxOut],
    spend: TriggerSpend,
) -> Result<Witness, error::Vault> {
    let leaf = params.trigger_leaf()?;
    let sig_bytes = taproot::script_path_signature(tx, input_index, prevouts, &leaf, key)
        .map_err(error::Vault::BuildScript)?;
    trigger_witness_with(params, &leaf, spend, sig_bytes)
}

/// The size of a trigger spend's witness, for fee estimation: the same items
/// with a placeholder for the 64-byte SIGHASH_DEFAULT signature.
pub fn trigger_witness_size(
    params: &VaultParams,
    spend: TriggerSpend,
) -> Result<usize, error::Vault> {
    let leaf = params.trigger_leaf()?;
    Ok(trigger_witness_with(params, &leaf, spend, vec![0; 64])?.size())
}

fn trigger_witness_with(
    params: &VaultParams,
    leaf: &ScriptBuf,
    spend: TriggerSpend,
    sig_bytes: Vec<u8>,
) -> Result<Witness, error::Vault> {
    let TriggerSpend {
        target_hash,
        trigger_idx,
        revault,
    } = spend;
    let (revault_idx, revault_amount) = match revault {
        Some((idx, amount)) => (idx as i64, amount as i64),
        None => (-1, 0),
    };
    let control = control_bytes(&params.vault_spend_info()?, leaf)?;
    let mut witness = Witness::new();
    witness.push(scriptnum(revault_amount));
    witness.push(scriptnum(revault_idx));
    witness.push(scriptnum(trigger_idx as i64));
    witness.push(target_hash);
    witness.push(sig_bytes);
    witness.push(leaf.as_bytes());
    witness.push(control);
    Ok(witness)
}

/// Witness for a recovery spend of `output`, paying the recovery output at
/// `recovery_idx`.
pub fn recover_witness(
    output: &TrackedOutput,
    recovery_idx: usize,
) -> Result<Witness, error::Vault> {
    let params = &output.params;
    let leaf = params.recover_leaf();
    let info = match &output.kind {
        OutputKind::Vault => params.vault_spend_info()?,
        OutputKind::Trigger { target_hash, .. } => params.trigger_spend_info(target_hash)?,
    };
    let control = control_bytes(&info, &leaf)?;
    let mut witness = Witness::new();
    witness.push(scriptnum(recovery_idx as i64));
    witness.push(leaf.as_bytes());
    witness.push(control);
    Ok(witness)
}

/// The outputs of a trigger spend of vault output `output`: `amount` into a
/// trigger output committing to `target`, any remainder revaulting. The value
/// rules require the input to land in those outputs in full, so the fee comes
/// from another input. Returns them with the [`TriggerSpend`] they make.
pub fn trigger_outputs(
    output: &TrackedOutput,
    target: &TxOut,
    amount: Amount,
    lock_time: LockTime,
) -> Result<(Vec<TxOut>, TriggerSpend), error::Vault> {
    let params = &output.params;
    // The withdrawal will carry the same lock time, and the CTV hash covers it.
    let target_hash = params.target_hash(target.clone(), lock_time);
    let available = Amount::from_sat(output.value_sats);
    let remainder = available
        .checked_sub(amount)
        .ok_or(error::Vault::BadAmount { amount, available })?;
    let mut outputs = vec![TxOut {
        value: amount,
        script_pubkey: params.trigger_script_pubkey(&target_hash)?,
    }];
    let mut revault = None;
    if remainder > Amount::ZERO {
        revault = Some((outputs.len(), remainder.to_sat()));
        outputs.push(TxOut {
            value: remainder,
            script_pubkey: params.vault_script_pubkey()?,
        });
    }
    let spend = TriggerSpend {
        target_hash,
        trigger_idx: 0,
        revault,
    };
    Ok((outputs, spend))
}

/// The output of a recovery spend of `output`: all of it to the recovery
/// address. As with a trigger, the fee comes from another input.
pub fn recover_outputs(output: &TrackedOutput) -> Vec<TxOut> {
    vec![TxOut {
        value: Amount::from_sat(output.value_sats),
        script_pubkey: output.params.recovery_script_pubkey(),
    }]
}

/// A recovery of `output` paid for by `funding`: a PSBT whose inputs are all
/// finalized and signed `ALL|ANYONECANPAY`, carrying `lock_time`, whose
/// output 0 pays the recovery address at least `output`'s value. Any further
/// outputs are the funder's change. The vault input is appended last with its
/// recovery witness, which holds no signature: an `ANYONECANPAY` signature
/// commits to neither the other inputs nor its own index, so appending it
/// leaves the funder's signatures valid.
pub fn recover_tx_funded(
    output: &TrackedOutput,
    funding: Psbt,
    lock_time: LockTime,
) -> Result<Transaction, error::Vault> {
    let bad = |reason: String| Err(error::Vault::BadFundingPsbt(reason));
    let unsigned = &funding.unsigned_tx;
    if unsigned.lock_time != lock_time {
        return bad(format!("its nLockTime must be {lock_time}"));
    }
    if funding.inputs.is_empty() {
        return bad("it has no inputs".into());
    }
    let acp = PsbtSighashType::from(TapSighashType::AllPlusAnyoneCanPay);
    for (index, input) in funding.inputs.iter().enumerate() {
        if input.final_script_witness.is_none() && input.final_script_sig.is_none() {
            return bad(format!("input {index} is not finalized"));
        }
        if input.sighash_type.is_some_and(|hash_type| hash_type != acp) {
            return bad(format!("input {index} is not signed ALL|ANYONECANPAY"));
        }
    }
    if unsigned
        .input
        .iter()
        .any(|input| input.previous_output == output.outpoint())
    {
        return bad("it already spends the vault output".into());
    }
    let recovery = recover_outputs(output).remove(0);
    match unsigned.output.first() {
        Some(out) if out.script_pubkey == recovery.script_pubkey && out.value >= recovery.value => {
        }
        _ => {
            return bad(format!(
                "output 0 must pay the recovery address at least {}",
                recovery.value
            ));
        }
    }
    let mut tx = funding.extract_tx_unchecked_fee_rate();
    tx.input.push(TxIn {
        previous_output: output.outpoint(),
        script_sig: ScriptBuf::new(),
        sequence: crate::types::input_sequence(lock_time),
        witness: recover_witness(output, 0)?,
    });
    Ok(tx)
}

/// The fully-witnessed withdrawal of a matured trigger output. `lock_time`
/// must be the one the trigger committed to.
pub fn complete_tx(
    output: &TrackedOutput,
    lock_time: LockTime,
) -> Result<Transaction, error::Vault> {
    let OutputKind::Trigger {
        target_hash,
        target_spk,
        target_sats,
    } = &output.kind
    else {
        return Err(error::Vault::NotATrigger {
            outpoint: output.outpoint(),
        });
    };
    if target_spk.is_empty() {
        return Err(error::Vault::ForeignTrigger {
            outpoint: output.outpoint(),
        });
    }
    let params = &output.params;
    let mut tx = params.withdrawal_template(
        output.outpoint(),
        TxOut {
            value: Amount::from_sat(*target_sats),
            script_pubkey: ScriptBuf::from_bytes(target_spk.clone()),
        },
        lock_time,
    );
    tx.input[0].witness = params.withdrawal_witness(target_hash)?;
    Ok(tx)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use bitcoin::hashes::Hash as _;

    use super::*;
    use crate::validator::tapscript::enforce_consensus as enforce_transaction;

    const ROOT: Root = [0x24; 32];

    fn single_input_tx(prevout: OutPoint, outputs: Vec<TxOut>, lock_time: LockTime) -> Transaction {
        taproot::single_input_tx(
            prevout,
            outputs,
            lock_time,
            crate::types::input_sequence(lock_time),
        )
    }

    /// A trigger spend of `output` alone, paying no fee. Returns the tx and
    /// the CTV target hash the trigger output commits to.
    fn trigger_tx(
        output: &TrackedOutput,
        key: &Keypair,
        target: &TxOut,
        amount: Amount,
        lock_time: LockTime,
    ) -> Result<(Transaction, [u8; 32]), error::Vault> {
        let (outputs, spend) = trigger_outputs(output, target, amount, lock_time)?;
        let mut tx = single_input_tx(output.outpoint(), outputs, lock_time);
        let prevouts = [output.txout()?];
        tx.input[0].witness = trigger_witness(&output.params, key, &tx, 0, &prevouts, spend)?;
        Ok((tx, spend.target_hash))
    }

    /// A recovery spend of `output` alone, paying no fee.
    fn recover_tx(
        output: &TrackedOutput,
        lock_time: LockTime,
    ) -> Result<Transaction, error::Vault> {
        let mut tx = single_input_tx(output.outpoint(), recover_outputs(output), lock_time);
        tx.input[0].witness = recover_witness(output, 0)?;
        Ok(tx)
    }

    fn params() -> VaultParams {
        VaultParams::from_root(
            &ROOT,
            "test".into(),
            ScriptBuf::from_bytes(vec![0x51]),
            2016,
        )
        .unwrap()
    }

    fn key() -> Keypair {
        params().trigger_keypair(&ROOT).unwrap()
    }

    fn vault_output(params: &VaultParams, value: u64) -> TrackedOutput {
        TrackedOutput {
            txid: Txid::all_zeros(),
            vout: 0,
            value_sats: value,
            kind: OutputKind::Vault,
            params: params.clone(),
            confirmed_height: Some(1),
            spent_by: None,
            spent_height: None,
        }
    }

    fn prevouts(output: &TrackedOutput) -> HashMap<OutPoint, TxOut> {
        HashMap::from([(output.outpoint(), output.txout().unwrap())])
    }

    fn trigger_output(
        tx: &Transaction,
        params: &VaultParams,
        target: &TxOut,
        target_hash: [u8; 32],
    ) -> TrackedOutput {
        TrackedOutput {
            txid: tx.compute_txid(),
            vout: 0,
            value_sats: tx.output[0].value.to_sat(),
            kind: OutputKind::Trigger {
                target_hash: target_hash.to_vec(),
                target_spk: target.script_pubkey.to_bytes(),
                target_sats: target.value.to_sat(),
            },
            params: params.clone(),
            confirmed_height: Some(10),
            spent_by: None,
            spent_height: None,
        }
    }

    #[test]
    fn trigger_complete_roundtrip() {
        let params = params();
        let vault = vault_output(&params, 100_000);
        let target = TxOut {
            value: Amount::from_sat(99_000),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
        };
        let (tx, target_hash) = trigger_tx(
            &vault,
            &key(),
            &target,
            Amount::from_sat(100_000),
            LockTime::ZERO,
        )
        .unwrap();
        assert_eq!(tx.output.len(), 1);
        enforce_transaction(&tx, &prevouts(&vault)).expect("valid trigger");

        let trigger = trigger_output(&tx, &params, &target, target_hash);
        let complete = complete_tx(&trigger, LockTime::ZERO).unwrap();
        assert_eq!(complete.input[0].sequence, Sequence::from_height(2016));
        enforce_transaction(&complete, &prevouts(&trigger)).expect("valid completion");
    }

    /// On a fork with replay protection the trigger and the withdrawal carry
    /// its lock time, and the trigger's CTV hash commits to it: a withdrawal
    /// without it does not complete.
    #[test]
    fn replay_protected_trigger_completes() {
        let lock_time = LockTime::from_consensus(499_999_998);
        let params = params();
        let vault = vault_output(&params, 100_000);
        let target = TxOut {
            value: Amount::from_sat(99_000),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
        };
        let (tx, target_hash) = trigger_tx(
            &vault,
            &key(),
            &target,
            Amount::from_sat(100_000),
            lock_time,
        )
        .unwrap();
        assert_eq!(tx.lock_time, lock_time);
        assert_eq!(tx.input[0].sequence, Sequence::ENABLE_RBF_NO_LOCKTIME);
        enforce_transaction(&tx, &prevouts(&vault)).expect("valid trigger");

        let trigger = trigger_output(&tx, &params, &target, target_hash);
        let complete = complete_tx(&trigger, lock_time).unwrap();
        assert_eq!(complete.lock_time, lock_time);
        assert_eq!(complete.input[0].sequence, Sequence::from_height(2016));
        enforce_transaction(&complete, &prevouts(&trigger)).expect("valid completion");

        let unprotected = complete_tx(&trigger, LockTime::ZERO).unwrap();
        assert!(enforce_transaction(&unprotected, &prevouts(&trigger)).is_err());
    }

    #[test]
    fn partial_trigger_revaults_remainder() {
        let params = params();
        let vault = vault_output(&params, 100_000);
        let target = TxOut {
            value: Amount::from_sat(39_000),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
        };
        let (tx, _) = trigger_tx(
            &vault,
            &key(),
            &target,
            Amount::from_sat(40_000),
            LockTime::ZERO,
        )
        .unwrap();
        assert_eq!(
            tx.output[1].script_pubkey,
            params.vault_script_pubkey().unwrap()
        );
        assert_eq!(tx.output[1].value, Amount::from_sat(60_000));
        enforce_transaction(&tx, &prevouts(&vault)).expect("valid partial trigger");
    }

    #[test]
    fn recover_from_vault_and_trigger() {
        let params = params();
        let vault = vault_output(&params, 100_000);
        let recover = recover_tx(&vault, LockTime::ZERO).unwrap();
        assert_eq!(
            recover.output[0].script_pubkey,
            params.recovery_script_pubkey()
        );
        enforce_transaction(&recover, &prevouts(&vault)).expect("recover from vault");

        let target = TxOut {
            value: Amount::from_sat(99_000),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
        };
        let (tx, target_hash) = trigger_tx(
            &vault,
            &key(),
            &target,
            Amount::from_sat(100_000),
            LockTime::ZERO,
        )
        .unwrap();
        let trigger = trigger_output(&tx, &params, &target, target_hash);
        let recover = recover_tx(&trigger, LockTime::ZERO).unwrap();
        enforce_transaction(&recover, &prevouts(&trigger)).expect("recover from trigger");
    }

    /// A funder's coin signed `ALL|ANYONECANPAY` pays for a recovery: its
    /// signature survives the vault input being appended, and the recovery
    /// is valid. A PSBT that underpays the recovery address is refused.
    #[test]
    fn recovery_funded_by_an_anyonecanpay_psbt() {
        use bitcoin::{
            CompressedPublicKey, EcdsaSighashType,
            secp256k1::{Message, SecretKey},
            sighash::SighashCache,
        };

        let secp = Secp256k1::new();
        let funder = SecretKey::from_slice(&[0x07; 32]).unwrap();
        let funder_pk = CompressedPublicKey(funder.public_key(&secp));
        let funding_prevout = TxOut {
            value: Amount::from_sat(50_000),
            script_pubkey: ScriptBuf::new_p2wpkh(&funder_pk.wpubkey_hash()),
        };
        let vault = vault_output(&params(), 100_000);
        let build = |recovery_sats: u64| {
            let unsigned = Transaction {
                version: Version::TWO,
                lock_time: LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: OutPoint::new(Txid::from_byte_array([0x11; 32]), 1),
                    sequence: Sequence::MAX,
                    ..Default::default()
                }],
                output: vec![
                    TxOut {
                        value: Amount::from_sat(recovery_sats),
                        script_pubkey: vault.params.recovery_script_pubkey(),
                    },
                    TxOut {
                        value: Amount::from_sat(49_000),
                        script_pubkey: funding_prevout.script_pubkey.clone(),
                    },
                ],
            };
            let hash_type = EcdsaSighashType::AllPlusAnyoneCanPay;
            let sighash = SighashCache::new(&unsigned)
                .p2wpkh_signature_hash(
                    0,
                    &funding_prevout.script_pubkey,
                    funding_prevout.value,
                    hash_type,
                )
                .unwrap();
            let sig = bitcoin::ecdsa::Signature {
                signature: secp.sign_ecdsa(&Message::from(sighash), &funder),
                sighash_type: hash_type,
            };
            let mut psbt = Psbt::from_unsigned_tx(unsigned).unwrap();
            psbt.inputs[0].witness_utxo = Some(funding_prevout.clone());
            psbt.inputs[0].final_script_witness = Some(Witness::p2wpkh(&sig, &funder_pk.0));
            psbt
        };

        let tx = recover_tx_funded(&vault, build(100_000), LockTime::ZERO).unwrap();
        assert_eq!(tx.input.len(), 2);
        assert_eq!(tx.input[1].previous_output, vault.outpoint());
        enforce_transaction(&tx, &prevouts(&vault)).expect("valid recovery");

        let witness = &tx.input[0].witness;
        let sig = bitcoin::ecdsa::Signature::from_slice(&witness[0]).unwrap();
        let sighash = SighashCache::new(&tx)
            .p2wpkh_signature_hash(
                0,
                &funding_prevout.script_pubkey,
                funding_prevout.value,
                sig.sighash_type,
            )
            .unwrap();
        secp.verify_ecdsa(&Message::from(sighash), &sig.signature, &funder_pk.0)
            .expect("the funder's signature still holds");

        assert!(matches!(
            recover_tx_funded(&vault, build(99_999), LockTime::ZERO),
            Err(error::Vault::BadFundingPsbt(_))
        ));
        let mut unfinalized = build(100_000);
        unfinalized.inputs[0].final_script_witness = None;
        assert!(matches!(
            recover_tx_funded(&vault, unfinalized, LockTime::ZERO),
            Err(error::Vault::BadFundingPsbt(_))
        ));
        assert!(matches!(
            recover_tx_funded(
                &vault,
                build(100_000),
                LockTime::from_consensus(499_999_998)
            ),
            Err(error::Vault::BadFundingPsbt(_))
        ));
    }

    #[test]
    fn wrong_key_is_rejected() {
        let params = params();
        let other = keypair_at(&ROOT, 1).unwrap();
        let vault = vault_output(&params, 100_000);
        let target = TxOut {
            value: Amount::from_sat(99_000),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
        };
        let (tx, _) = trigger_tx(
            &vault,
            &other,
            &target,
            Amount::from_sat(100_000),
            LockTime::ZERO,
        )
        .unwrap();
        assert!(enforce_transaction(&tx, &prevouts(&vault)).is_err());
    }

    /// Key #1 derives at the recorded index from the right root only.
    #[test]
    fn trigger_keypair_checks_the_pubkey() {
        let params = VaultParams::from_root(&ROOT, "test".into(), ScriptBuf::new(), 6).unwrap();
        let key = params.trigger_keypair(&ROOT).unwrap();
        assert_eq!(
            key.x_only_public_key().0.serialize().to_vec(),
            params.trigger_pubkey
        );
        assert!(matches!(
            params.trigger_keypair(&[0x99; 32]),
            Err(error::Vault::KeyMismatch { index }) if index == params.key_index
        ));
        let mut wrong_index = params.clone();
        wrong_index.key_index ^= 1;
        assert!(matches!(
            wrong_index.trigger_keypair(&ROOT),
            Err(error::Vault::KeyMismatch { .. })
        ));
    }

    /// Key #1's index follows from the parameters alone, so a restored wallet
    /// finds the same vault whatever it configured before.
    #[test]
    fn key_index_follows_from_the_params() {
        let spk = ScriptBuf::from_bytes(vec![0x51]);
        let params = |spk: &ScriptBuf, delay| {
            VaultParams::from_root(&ROOT, "k".into(), spk.clone(), delay).unwrap()
        };
        let a = params(&spk, 144);
        assert_eq!(a, params(&spk, 144));
        assert_eq!(a.key_index, vault_key_index(spk.as_bytes(), 144));
        assert!(a.key_index < 1 << 31);
        assert_ne!(a.key_index, params(&spk, 145).key_index);
        assert_ne!(
            a.key_index,
            params(&ScriptBuf::from_bytes(vec![0x52]), 144).key_index
        );
    }

    #[test]
    fn overdraw_is_rejected() {
        let vault = vault_output(&params(), 100_000);
        let target = TxOut {
            value: Amount::from_sat(1),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
        };
        assert!(
            trigger_tx(
                &vault,
                &key(),
                &target,
                Amount::from_sat(100_001),
                LockTime::ZERO
            )
            .is_err()
        );
    }

    /// A trigger is tracked once it confirms, its revault under the vault's
    /// own parameters rather than the current config's. One this wallet
    /// queued can be completed, even if the enforcer restarted before it
    /// confirmed; one it did not make (Key #1 stolen, say) shows only its
    /// hash on chain, so it can only be recovered.
    #[test]
    fn store_tracks_mined_triggers_and_revaults() {
        for queued_here in [true, false] {
            let dir = temp_dir::TempDir::new().unwrap();
            let dbs = TapscriptDbs::new(dir.path()).unwrap();
            let store = VaultStore::new(dbs.clone());
            let old = params();
            let vault = vault_output(&old, 100_000);
            store.track(vault.clone()).unwrap();
            let current =
                VaultParams::from_root(&ROOT, "new".into(), ScriptBuf::from_bytes(vec![0x52]), 144)
                    .unwrap();
            store.set_config(current).unwrap();

            let target = TxOut {
                value: Amount::from_sat(39_000),
                script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
            };
            let (tx, _) = trigger_tx(
                &vault,
                &key(),
                &target,
                Amount::from_sat(40_000),
                LockTime::ZERO,
            )
            .unwrap();
            let txid = tx.compute_txid();
            if queued_here {
                store
                    .note_pending_trigger(
                        txid,
                        target.script_pubkey.to_bytes(),
                        target.value.to_sat(),
                    )
                    .unwrap();
            }
            // The trigger confirms after a restart: the target must have
            // reached the disk.
            drop((store, dbs));
            let dbs = TapscriptDbs::new(dir.path()).unwrap();
            let store = VaultStore::new(dbs.clone());
            let block = taproot::test_block(vec![tx]);
            let mut rwtxn = dbs.write_txn().unwrap();
            store.apply_block(&mut rwtxn, &block, 7).unwrap();
            rwtxn.commit().unwrap();

            let get = |vout| store.get(OutPoint { txid, vout }).unwrap().unwrap();
            assert_eq!(
                store.get(vault.outpoint()).unwrap().unwrap().spent_by,
                Some(txid)
            );
            let trigger = get(0);
            assert!(
                matches!(&trigger.kind, OutputKind::Trigger { target_spk, .. } if target_spk.is_empty() != queued_here)
            );
            assert_eq!(
                (trigger.params.clone(), trigger.confirmed_height),
                (old.clone(), Some(7))
            );
            let revault = get(1);
            assert_eq!((revault.kind, revault.params), (OutputKind::Vault, old));

            let mut trigger = trigger;
            trigger.confirmed_height = Some(10);
            match complete_tx(&trigger, LockTime::ZERO) {
                Ok(complete) => {
                    assert!(queued_here);
                    enforce_transaction(&complete, &prevouts(&trigger))
                        .expect("own trigger completes");
                }
                Err(error::Vault::ForeignTrigger { .. }) => assert!(!queued_here),
                Err(err) => panic!("{err}"),
            }
            let recover = recover_tx(&trigger, LockTime::ZERO).unwrap();
            enforce_transaction(&recover, &prevouts(&trigger)).expect("trigger recovers");
        }
    }

    /// A trigger whose target is not a 32-byte hash is valid to consensus
    /// (its withdrawal then has no CTV check), so a thief holding Key #1 may
    /// use one. The wallet still tracks it, and can recover it.
    #[test]
    fn a_trigger_with_any_target_is_tracked_and_recoverable() {
        let dir = temp_dir::TempDir::new().unwrap();
        let dbs = TapscriptDbs::new(dir.path()).unwrap();
        let store = VaultStore::new(dbs.clone());
        let params = params();
        store.set_config(params.clone()).unwrap();
        let vault = vault_output(&params, 100_000);
        store.track(vault.clone()).unwrap();

        let target = [0x01];
        let mut tx = single_input_tx(
            vault.outpoint(),
            vec![TxOut {
                value: Amount::from_sat(100_000),
                script_pubkey: params.trigger_script_pubkey(&target).unwrap(),
            }],
            LockTime::ZERO,
        );
        let spend = TriggerSpend {
            target_hash: [0; 32],
            trigger_idx: 0,
            revault: None,
        };
        let witness =
            trigger_witness(&params, &key(), &tx, 0, &[vault.txout().unwrap()], spend).unwrap();
        let mut elements = witness.to_vec();
        elements[3] = target.to_vec();
        tx.input[0].witness = Witness::from_slice(&elements);
        enforce_transaction(&tx, &prevouts(&vault)).expect("consensus takes any target");

        let mut rwtxn = dbs.write_txn().unwrap();
        store
            .apply_block(&mut rwtxn, &taproot::test_block(vec![tx.clone()]), 7)
            .unwrap();
        rwtxn.commit().unwrap();
        let trigger = store
            .get(OutPoint {
                txid: tx.compute_txid(),
                vout: 0,
            })
            .unwrap()
            .expect("the trigger is tracked");
        let recover = recover_tx(&trigger, LockTime::ZERO).unwrap();
        enforce_transaction(&recover, &prevouts(&trigger)).expect("and recoverable");
    }

    /// A restored wallet's scan finds no output a trigger already spent, so
    /// the trigger is recognised by the leaf it reveals: tracked under the
    /// configured vault, recoverable, and its revault tracked too.
    #[test]
    fn a_trigger_of_an_untracked_vault_output_is_tracked() {
        let dir = temp_dir::TempDir::new().unwrap();
        let dbs = TapscriptDbs::new(dir.path()).unwrap();
        let store = VaultStore::new(dbs.clone());
        let params = params();
        store.set_config(params.clone()).unwrap();
        let vault = vault_output(&params, 100_000);
        let target = TxOut {
            value: Amount::from_sat(39_000),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
        };
        let (tx, _) = trigger_tx(
            &vault,
            &key(),
            &target,
            Amount::from_sat(40_000),
            LockTime::ZERO,
        )
        .unwrap();
        let txid = tx.compute_txid();
        let mut rwtxn = dbs.write_txn().unwrap();
        store
            .apply_block(&mut rwtxn, &taproot::test_block(vec![tx]), 7)
            .unwrap();
        rwtxn.commit().unwrap();
        let trigger = store
            .get(OutPoint { txid, vout: 0 })
            .unwrap()
            .expect("the trigger is tracked");
        assert!(matches!(trigger.kind, OutputKind::Trigger { .. }));
        assert_eq!(trigger.params, params);
        let revault = store.get(OutPoint { txid, vout: 1 }).unwrap().unwrap();
        assert_eq!(revault.kind, OutputKind::Vault);
        let recover = recover_tx(&trigger, LockTime::ZERO).unwrap();
        enforce_transaction(&recover, &prevouts(&trigger)).expect("recoverable");
    }

    /// A deposit to a vault configured before the current one is tracked
    /// under that vault's parameters.
    #[test]
    fn store_tracks_deposits_to_older_vaults() {
        let dir = temp_dir::TempDir::new().unwrap();
        let dbs = TapscriptDbs::new(dir.path()).unwrap();
        let store = VaultStore::new(dbs.clone());
        let old = params();
        store.set_config(old.clone()).unwrap();
        let current =
            VaultParams::from_root(&ROOT, "new".into(), ScriptBuf::from_bytes(vec![0x52]), 144)
                .unwrap();
        store.set_config(current).unwrap();
        assert_eq!(store.configs().unwrap().len(), 2);

        let deposit = single_input_tx(
            OutPoint::null(),
            vec![TxOut {
                value: Amount::from_sat(7_000),
                script_pubkey: old.vault_script_pubkey().unwrap(),
            }],
            LockTime::ZERO,
        );
        let mut rwtxn = dbs.write_txn().unwrap();
        store
            .apply_block(&mut rwtxn, &taproot::test_block(vec![deposit]), 5)
            .unwrap();
        rwtxn.commit().unwrap();
        let outputs = store.outputs().unwrap();
        assert_eq!(outputs.len(), 1);
        assert_eq!(outputs[0].params, old);
    }

    #[test]
    fn store_tracks_deposits_and_spends() {
        let dir = temp_dir::TempDir::new().unwrap();
        let dbs = TapscriptDbs::new(dir.path()).unwrap();
        let store = VaultStore::new(dbs.clone());
        let params = params();
        store.set_config(params.clone()).unwrap();
        let vault_spk = params.vault_script_pubkey().unwrap();

        let deposit = single_input_tx(
            OutPoint::null(),
            vec![TxOut {
                value: Amount::from_sat(7_000),
                script_pubkey: vault_spk,
            }],
            LockTime::ZERO,
        );
        let block = taproot::test_block(vec![deposit]);
        let apply = |block: &bitcoin::Block, height: u32| {
            let mut rwtxn = dbs.write_txn().unwrap();
            store.apply_block(&mut rwtxn, block, height).unwrap();
            rwtxn.commit().unwrap();
        };
        let disconnect = |height: u32| {
            let mut rwtxn = dbs.write_txn().unwrap();
            store.disconnect_block(&mut rwtxn, height).unwrap();
            rwtxn.commit().unwrap();
        };
        apply(&block, 5);
        let outputs = store.outputs().unwrap();
        assert_eq!(outputs.len(), 1);
        assert_eq!(outputs[0].confirmed_height, Some(5));
        assert!(outputs[0].is_unspent());

        let spend = single_input_tx(outputs[0].outpoint(), vec![], LockTime::ZERO);
        let block = bitcoin::Block {
            txdata: vec![spend.clone()],
            ..block
        };
        apply(&block, 6);
        let outputs = store.outputs().unwrap();
        assert_eq!(outputs[0].spent_by, Some(spend.compute_txid()));
        assert_eq!(outputs[0].spent_height, Some(6));

        // Reorg out the spend: the output is unspent again, still confirmed.
        disconnect(6);
        let outputs = store.outputs().unwrap();
        assert!(outputs[0].is_unspent());
        assert_eq!(outputs[0].confirmed_height, Some(5));
        // Reorg out the deposit too: still tracked, but unconfirmed.
        disconnect(5);
        let outputs = store.outputs().unwrap();
        assert_eq!(outputs[0].confirmed_height, None);
    }
}
