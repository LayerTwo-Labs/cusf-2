//! Block templates and block generation over the validator.

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use bitcoin::{Amount, BlockHash, FeeRate, OutPoint, Transaction, TxOut, Txid, Weight};
use bitcoin_jsonrpsee::{
    MainClient as _,
    client::{GetBlockClient as _, U8Witness},
};
use cusf_enforcer_mempool::{
    cusf_block_producer::{
        CoinbaseTxn, CusfBlockProducer, FilledBlockTemplate, InitialBlockTemplate,
        initial_block_template::{SuffixTxsItem, TxsItem},
        typewit::const_marker::{Bool, BoolWit},
    },
    cusf_enforcer::{
        ConnectBlockAction, CusfEnforcer, DisconnectBlockAction, SyncToTipError, TxAcceptAction,
    },
};
use tracing::instrument;

use crate::{errors::ErrorChain, validator::Validator};

pub mod error;
mod mine;
mod tapscript_submit;

/// A queued spend: the transaction, its absolute fee and its sigop cost.
#[derive(Clone, Debug)]
struct QueuedSpend {
    tx: Transaction,
    fee: Amount,
    sigops: usize,
}

impl QueuedSpend {
    fn fee_rate(&self) -> FeeRate {
        fee_rate(self.fee.to_sat(), self.tx.weight().to_wu())
    }
}

/// The feerate of `fee_sats` paid over `weight_wu`.
fn fee_rate(fee_sats: u64, weight_wu: u64) -> FeeRate {
    FeeRate::from_sat_per_kwu(fee_sats * 1000 / weight_wu.max(1))
}

/// The reason [`PendingSpends::reap`] gives for a spend its block mined.
const MINED: &str = "mined";

/// Spends awaiting block-template injection, keyed by txid. Insertion order is
/// template order, so a queued child follows its queued parent, and removal
/// keeps that order.
type PendingQueue = ordermap::OrderMap<Txid, QueuedSpend>;

/// Which queue a spend belongs to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Queue {
    /// P2QH spends built by `WalletService.SpendP2qh`.
    P2qh,
    /// Spends of Taproot v1 leaves using the BIP360+ opcodes: the vault RPCs,
    /// `SpendTapscript`, and `MiningService.SubmitTapscriptSpend`.
    Tapscript,
}

/// The most weight the queues hold together: a quarter block, so the mempool
/// keeps the rest. Two of the largest tapscript spends fit.
const MAX_QUEUED_WEIGHT: Weight = Weight::from_wu(1_000_000);

/// The most sigop cost the queues hold together: one standard transaction's
/// worth, a fifth of a block's limit. The template server keeps the block's
/// total within the consensus limit; this bounds the queues' share of it.
const MAX_QUEUED_SIGOP_COST: usize = 16_000;

/// How many recent blocks' mined spends are kept, to queue them again if their
/// block is disconnected.
const MINED_BLOCKS_KEPT: usize = 100;
/// The most spends a submission may make one queued package hold: a spend
/// with its queued ancestors, or a spend with its queued descendants (Core's
/// mempool default). It bounds the work eviction does per package; spends a
/// disconnect queues again are not held to it.
const MAX_QUEUED_PACKAGE: usize = 25;
/// The coinbase's witness commitment output, as the template server counts
/// it: an amount and a 39-byte script with its length.
const WITNESS_COMMITMENT_TXOUT_WEIGHT: Weight = Weight::from_wu(4 * (8 + 39));
/// Room kept for the payout output when its scriptPubKey is not known: enough
/// for a scriptPubKey of up to 194 bytes.
const UNKNOWN_PAYOUT_TXOUT_WEIGHT: Weight = Weight::from_wu(812);

/// Both queues behind one lock, so the cross-queue conflict check and the
/// template snapshot see one consistent view and no lock ordering exists.
#[derive(Default)]
struct PendingSpends {
    p2qh: PendingQueue,
    tapscript: PendingQueue,
    /// The spends each recent block mined, in template order.
    mined: ordermap::OrderMap<BlockHash, Vec<(Queue, Txid, QueuedSpend)>>,
    /// Bumped whenever a block connects or disconnects, a spend leaves the
    /// queue, or the queue is marked for a recheck, so a spend checked
    /// against an older queue is refused.
    epoch: u64,
    /// Bumped only when a block connects or disconnects or the queue is
    /// cleared: a recheck's verdict holds across queue-only changes.
    chain_epoch: u64,
    /// A disconnect queued spends again that were checked against a taller
    /// chain (a coinbase they spend may be immature, or a lock time unmet, at
    /// the new tip), or the node refused a block carrying the queue. Set
    /// until [`BlockProducer::recheck_queue`] asks the node.
    recheck: bool,
    /// The block the queues were last settled against. Blocks the validator
    /// connects or disconnects in a sync never pass through here, so
    /// [`BlockProducer::reconcile_queue`] settles the difference afterwards.
    reconciled_tip: Option<BlockHash>,
}

impl PendingSpends {
    fn queue(&mut self, which: Queue) -> &mut PendingQueue {
        match which {
            Queue::P2qh => &mut self.p2qh,
            Queue::Tapscript => &mut self.tapscript,
        }
    }

    /// The queued spend `txid`, from either queue.
    fn get(&self, txid: &Txid) -> Option<&QueuedSpend> {
        self.p2qh.get(txid).or_else(|| self.tapscript.get(txid))
    }

    /// Whether no spend is queued.
    fn is_empty(&self) -> bool {
        self.p2qh.is_empty() && self.tapscript.is_empty()
    }

    /// Drop every queued spend.
    fn clear(&mut self) {
        *self = Self {
            epoch: self.epoch + 1,
            chain_epoch: self.chain_epoch + 1,
            reconciled_tip: self.reconciled_tip,
            ..Self::default()
        };
    }

    /// Keep every queued spend out of templates until
    /// [`BlockProducer::recheck_queue`] has asked the node about them.
    fn mark_for_recheck(&mut self) {
        self.epoch += 1;
        self.recheck = true;
    }

    /// Whether no spend is queued and none is kept from a recent block, so a
    /// change of tip leaves nothing to settle.
    fn is_idle(&self) -> bool {
        self.is_empty() && self.mined.is_empty()
    }

    /// The spends a new template carries, or `None` while spends a disconnect
    /// queued again await [`BlockProducer::recheck_queue`].
    fn template_snapshot(&self) -> Option<Vec<TxsItem>> {
        (!self.recheck).then(|| self.snapshot())
    }

    /// Apply a recheck's verdict (the first spend the node refused, if any),
    /// unless a block connected or disconnected since `chain_epoch` was read:
    /// then it is about another chain, and `None` says check again. Spends
    /// queued or dropped meanwhile do not matter: dropping whole packages from
    /// a valid block leaves it valid, and no spend joins while a recheck is
    /// pending.
    fn apply_recheck(
        &mut self,
        chain_epoch: u64,
        refused: Option<Txid>,
    ) -> Option<Vec<(Txid, &'static str)>> {
        if chain_epoch != self.chain_epoch {
            return None;
        }
        match refused {
            None => {
                self.recheck = false;
                Some(Vec::new())
            }
            Some(txid) => Some(self.drop_spend(txid, "the node refuses it")),
        }
    }

    /// Every queued spend, P2QH first, in template order.
    fn iter(&self) -> impl Iterator<Item = (Queue, &Txid, &QueuedSpend)> {
        let p2qh = self
            .p2qh
            .iter()
            .map(|(txid, spend)| (Queue::P2qh, txid, spend));
        let tapscript = self
            .tapscript
            .iter()
            .map(|(txid, spend)| (Queue::Tapscript, txid, spend));
        p2qh.chain(tapscript)
    }

    /// Every queued spend in template order: P2QH first then tapscript, each in
    /// queue order, except that no spend precedes a queued parent. A
    /// disconnect can queue a tapscript spend again behind a P2QH spend of one
    /// of its outputs.
    fn ordered(&self) -> Vec<(&Txid, &QueuedSpend)> {
        let mut waiting: Vec<(&Txid, &QueuedSpend)> =
            self.iter().map(|(_, txid, spend)| (txid, spend)).collect();
        let mut out = Vec::with_capacity(waiting.len());
        let mut placed: HashSet<Txid> = HashSet::new();
        while !waiting.is_empty() {
            let before = waiting.len();
            let mut rest = Vec::new();
            for (txid, spend) in waiting {
                let ready = spend.tx.input.iter().all(|input| {
                    let parent = input.previous_output.txid;
                    placed.contains(&parent) || self.get(&parent).is_none()
                });
                if ready {
                    placed.insert(*txid);
                    out.push((txid, spend));
                } else {
                    rest.push((txid, spend));
                }
            }
            if rest.len() == before {
                // Unreachable (a spend cannot be its own ancestor); keep order.
                out.extend(rest);
                break;
            }
            waiting = rest;
        }
        out
    }

    /// The fee of the queued spend `txid`, if it is queued.
    fn queued_fee(&self, txid: &Txid) -> Option<Amount> {
        self.get(txid).map(|spend| spend.fee)
    }

    /// Enqueue `spend`, whose txid is `txid`, on `which` if the queues'
    /// `epoch` has not moved since the caller read it. The same transaction
    /// again is a no-op; an input another queued spend already uses is
    /// refused, and so is a spend that would make a package of more than
    /// [`MAX_QUEUED_PACKAGE`]. When the queues are full, lower-feerate
    /// packages make room (see [`Self::make_room`]).
    fn try_enqueue(
        &mut self,
        which: Queue,
        txid: Txid,
        spend: QueuedSpend,
        epoch: u64,
    ) -> Result<Txid, error::QueueSpend> {
        if epoch != self.epoch {
            return Err(error::QueueSpend::TipMoved);
        }
        if self.get(&txid).is_some() {
            return Ok(txid);
        }
        let inputs: HashSet<OutPoint> = spend.tx.input.iter().map(|i| i.previous_output).collect();
        if let Some(outpoint) = self
            .iter()
            .flat_map(|(_, _, queued)| &queued.tx.input)
            .map(|input| input.previous_output)
            .find(|outpoint| inputs.contains(outpoint))
        {
            return Err(error::QueueSpend::Conflict { outpoint });
        }
        self.check_package_limit(&spend.tx)?;
        let fee_rate = spend.fee_rate();
        let evicted = self
            .make_room(&spend, fee_rate)
            .ok_or(error::QueueSpend::QueueFull { fee_rate })?;
        if !evicted.is_empty() {
            // A submission being checked against an evicted parent must not
            // land after it.
            self.epoch += 1;
        }
        // One pass: removing entries one by one shifts the rest each time.
        for queue in [&mut self.p2qh, &mut self.tapscript] {
            queue.retain(|txid, _| !evicted.contains(txid));
        }
        for txid in &evicted {
            tracing::warn!(%txid, "queued spend evicted by a higher-feerate spend");
        }
        self.queue(which).insert(txid, spend);
        Ok(txid)
    }

    /// Every queued spend's queued children.
    fn children(&self) -> HashMap<Txid, Vec<Txid>> {
        let mut children: HashMap<Txid, Vec<Txid>> = HashMap::new();
        for (_, txid, spend) in self.iter() {
            for input in &spend.tx.input {
                let parent = input.previous_output.txid;
                if self.get(&parent).is_some() {
                    children.entry(parent).or_default().push(*txid);
                }
            }
        }
        children
    }

    /// Refuse `tx` if it and its queued ancestors, or any queued ancestor and
    /// its queued descendants with `tx`, would exceed [`MAX_QUEUED_PACKAGE`].
    fn check_package_limit(&self, tx: &Transaction) -> Result<(), error::QueueSpend> {
        let parents = |tx: &Transaction| -> Vec<Txid> {
            tx.input
                .iter()
                .map(|input| input.previous_output.txid)
                .filter(|txid| self.get(txid).is_some())
                .collect()
        };
        let too_many = || error::QueueSpend::TooManyQueuedRelatives {
            limit: MAX_QUEUED_PACKAGE,
        };
        let mut ancestors: HashSet<Txid> = HashSet::new();
        let mut next = parents(tx);
        while let Some(txid) = next.pop() {
            if ancestors.insert(txid) {
                if ancestors.len() + 1 > MAX_QUEUED_PACKAGE {
                    return Err(too_many());
                }
                next.extend(
                    self.get(&txid)
                        .map(|spend| parents(&spend.tx))
                        .unwrap_or_default(),
                );
            }
        }
        if ancestors.is_empty() {
            return Ok(());
        }
        let children = self.children();
        for ancestor in ancestors {
            // The ancestor, its queued descendants, and `tx`.
            if package(&children, ancestor).len() + 1 > MAX_QUEUED_PACKAGE {
                return Err(too_many());
            }
        }
        Ok(())
    }

    /// The spends to evict so `spend` fits under the caps. Each candidate is a
    /// package, a queued spend with its queued descendants, ranked by its
    /// feerate, so a cheap parent cannot shelter behind a small rich child;
    /// one is taken only while it pays a lower feerate than `spend`. A package
    /// holding a parent of `spend` is never a candidate. `None` if the
    /// candidates are not enough.
    fn make_room(&self, spend: &QueuedSpend, fee_rate: FeeRate) -> Option<HashSet<Txid>> {
        let fits = |weight: u64, sigops: usize| {
            weight <= MAX_QUEUED_WEIGHT.to_wu() && sigops <= MAX_QUEUED_SIGOP_COST
        };
        let mut weight = spend.tx.weight().to_wu();
        let mut sigops = spend.sigops;
        for (_, _, queued) in self.iter() {
            weight += queued.tx.weight().to_wu();
            sigops += queued.sigops;
        }
        let mut evicted: HashSet<Txid> = HashSet::new();
        if fits(weight, sigops) {
            return Some(evicted);
        }
        let children = self.children();
        // The fee, weight and sigop cost of queued spends together.
        let package_totals = |members: &[Txid]| {
            members.iter().filter_map(|txid| self.get(txid)).fold(
                (0u64, 0u64, 0usize),
                |(fee, weight, sigops), queued| {
                    (
                        fee + queued.fee.to_sat(),
                        weight + queued.tx.weight().to_wu(),
                        sigops + queued.sigops,
                    )
                },
            )
        };
        let parents: HashSet<Txid> = spend
            .tx
            .input
            .iter()
            .map(|input| input.previous_output.txid)
            .collect();
        let mut candidates: Vec<(FeeRate, Vec<Txid>)> = self
            .iter()
            .map(|(_, root, _)| package(&children, *root))
            .filter(|members| !members.iter().any(|txid| parents.contains(txid)))
            .map(|members| {
                let (fee, weight, _) = package_totals(&members);
                (self::fee_rate(fee, weight), members)
            })
            .collect();
        candidates.sort_by_key(|(rate, _)| *rate);
        for (_, members) in candidates {
            if fits(weight, sigops) {
                break;
            }
            let live: Vec<Txid> = members
                .into_iter()
                .filter(|txid| !evicted.contains(txid))
                .collect();
            if live.is_empty() {
                continue;
            }
            let (fee, live_weight, live_sigops) = package_totals(&live);
            if self::fee_rate(fee, live_weight) >= fee_rate {
                return None;
            }
            weight -= live_weight;
            sigops -= live_sigops;
            evicted.extend(live);
        }
        fits(weight, sigops).then_some(evicted)
    }

    /// Drop every queued spend of an outpoint in `spent`, and their queued
    /// descendants: a transaction in the node's mempool spends it, so they
    /// cannot be mined beside it, and must not hold queue room they never
    /// pay for.
    fn drop_conflicting(&mut self, spent: HashSet<OutPoint>) -> Vec<(Txid, &'static str)> {
        let dropped = self.drop_spending(spent, "a mempool transaction spends its input");
        if !dropped.is_empty() {
            self.epoch += 1;
        }
        dropped
    }

    /// Drop the queued spend `txid` and its queued descendants.
    fn drop_spend(&mut self, txid: Txid, reason: &'static str) -> Vec<(Txid, &'static str)> {
        let Some(spend) = self
            .p2qh
            .remove(&txid)
            .or_else(|| self.tapscript.remove(&txid))
        else {
            return Vec::new();
        };
        self.epoch += 1;
        let outputs = (0..spend.tx.output.len() as u32)
            .map(|vout| OutPoint { txid, vout })
            .collect();
        let mut dropped = vec![(txid, reason)];
        dropped.extend(self.drop_spending(outputs, reason));
        dropped
    }

    /// Drop every queued spend of an outpoint in `invalidated`, then
    /// (repeatedly) any that spent an output of a dropped one.
    fn drop_spending(
        &mut self,
        mut invalidated: HashSet<OutPoint>,
        reason: &'static str,
    ) -> Vec<(Txid, &'static str)> {
        let mut dropped = Vec::new();
        loop {
            let mut removed_outputs = HashSet::new();
            for queue in [&mut self.p2qh, &mut self.tapscript] {
                queue.retain(|txid, queued| {
                    let stale = queued
                        .tx
                        .input
                        .iter()
                        .any(|input| invalidated.contains(&input.previous_output));
                    if stale {
                        dropped.push((*txid, reason));
                        removed_outputs.extend(
                            (0..queued.tx.output.len() as u32)
                                .map(|vout| OutPoint { txid: *txid, vout }),
                        );
                    }
                    !stale
                });
            }
            if removed_outputs.is_empty() {
                return dropped;
            }
            invalidated = removed_outputs;
        }
    }

    /// Settle the queues against a connected block: drop the spends it mined
    /// (kept aside in case the block is disconnected), then any whose input it
    /// spent some other way (it could never be mined now and would poison
    /// every later template), then their queued descendants. Returns the
    /// dropped txids with the reason, [`MINED`] for the mined ones.
    fn reap(&mut self, block: &bitcoin::Block) -> Vec<(Txid, &'static str)> {
        self.epoch += 1;
        self.chain_epoch += 1;
        // A block replayed from further back does not move the settled tip.
        if self
            .reconciled_tip
            .is_none_or(|tip| tip == block.header.prev_blockhash)
        {
            self.reconciled_tip = Some(block.block_hash());
        }
        if self.is_empty() {
            return Vec::new();
        }
        let overflowed = self.overflows();
        let mut dropped = Vec::new();
        let mut mined = Vec::new();
        let mut spent_in_block = HashSet::new();
        for tx in &block.txdata {
            let txid = tx.compute_txid();
            for which in [Queue::P2qh, Queue::Tapscript] {
                if let Some(spend) = self.queue(which).remove(&txid) {
                    dropped.push((txid, MINED));
                    mined.push((which, txid, spend));
                }
            }
            spent_in_block.extend(tx.input.iter().map(|input| input.previous_output));
        }
        if !mined.is_empty() {
            self.mined
                .entry(block.block_hash())
                .or_default()
                .extend(mined);
            while self.mined.len() > MINED_BLOCKS_KEPT {
                self.mined.remove_index(0);
            }
        }
        dropped.extend(self.drop_spending(
            spent_in_block,
            "an input was spent on-chain or its parent was dropped",
        ));
        // A recheck asks only about the spends a template carries. This
        // block may have moved spends past the caps, unchecked since a
        // disconnect queued them again, into the next template: ask first.
        if overflowed && !self.is_empty() {
            self.recheck = true;
        }
        dropped
    }

    /// Undo `block`: queue the spends it mined again, ahead of the rest, and
    /// drop any queued spend of another of its transactions' outputs, which
    /// may never come back, with its queued descendants. Returns the txids
    /// queued again and the dropped ones with the reason.
    fn disconnect(&mut self, block: &bitcoin::Block) -> (Vec<Txid>, Vec<(Txid, &'static str)>) {
        self.epoch += 1;
        self.chain_epoch += 1;
        self.recheck = true;
        if self.reconciled_tip == Some(block.block_hash()) {
            self.reconciled_tip = Some(block.header.prev_blockhash);
        }
        let requeued = self.mined.remove(&block.block_hash()).unwrap_or_default();
        let requeued_txids: Vec<Txid> = requeued.iter().map(|(_, txid, _)| *txid).collect();
        let (mut p2qh_index, mut tapscript_index) = (0, 0);
        for (which, txid, spend) in requeued {
            let index = match which {
                Queue::P2qh => &mut p2qh_index,
                Queue::Tapscript => &mut tapscript_index,
            };
            self.queue(which).shift_insert(*index, txid, spend);
            *index += 1;
        }
        let gone: HashSet<OutPoint> = block
            .txdata
            .iter()
            .map(|tx| (tx.compute_txid(), tx.output.len() as u32))
            .filter(|(txid, _)| !requeued_txids.contains(txid))
            .flat_map(|(txid, outputs)| (0..outputs).map(move |vout| OutPoint { txid, vout }))
            .collect();
        let dropped = self.drop_spending(gone, "it spent an output of a disconnected block");
        (requeued_txids, dropped)
    }

    /// The leading spends of [`Self::ordered`] that fit the weight and sigop
    /// caps together: what a template carries, and all a recheck proposes.
    /// Only spends queued again on a disconnect can push the queues past the
    /// caps; the rest wait for a later template.
    fn fitting_prefix(&self) -> Vec<(&Txid, &QueuedSpend)> {
        let (mut weight, mut sigops) = (0, 0);
        let mut out = Vec::new();
        for (txid, spend) in self.ordered() {
            weight += spend.tx.weight().to_wu();
            sigops += spend.sigops;
            if weight > MAX_QUEUED_WEIGHT.to_wu() || sigops > MAX_QUEUED_SIGOP_COST {
                break;
            }
            out.push((txid, spend));
        }
        out
    }

    /// Whether a queued spend lies past the caps, out of the next template.
    fn overflows(&self) -> bool {
        self.fitting_prefix().len() < self.p2qh.len() + self.tapscript.len()
    }

    /// The spends the next template carries, with their fees and sigop costs,
    /// P2QH first then tapscript, in queue order, while they fit the caps.
    fn snapshot(&self) -> Vec<TxsItem> {
        self.fitting_prefix()
            .into_iter()
            .map(|(_, spend)| (spend.tx.clone(), spend.fee, spend.sigops as u64))
            .collect()
    }
}

/// `root` and its descendants in `children`, `root` first.
fn package(children: &HashMap<Txid, Vec<Txid>>, root: Txid) -> Vec<Txid> {
    let mut members = vec![root];
    let mut seen = HashSet::from([root]);
    let mut next = 0;
    while let Some(txid) = members.get(next).copied() {
        next += 1;
        for child in children.get(&txid).into_iter().flatten() {
            if seen.insert(*child) {
                members.push(*child);
            }
        }
    }
    members
}

/// The index of the first of `len` queued spends the node refuses, found by
/// bisecting on prefixes (`propose(n)` asks about the first `n`), with the
/// reason; `None` when it accepts them all. Only
/// [`error::QueueSpend::RejectedByNode`] is a refusal. Any other error, or a
/// refusal of the empty prefix, says nothing about the spends: it is an
/// error, to retry later.
async fn find_refused<F, Fut>(
    len: usize,
    mut propose: F,
) -> Result<Option<(usize, String)>, error::QueueSpend>
where
    F: FnMut(usize) -> Fut,
    Fut: std::future::Future<Output = Result<(), error::QueueSpend>>,
{
    let verdict = |res: Result<(), error::QueueSpend>| match res {
        Ok(()) => Ok(None),
        Err(error::QueueSpend::RejectedByNode { reason }) => Ok(Some(reason)),
        Err(err) => Err(err),
    };
    let Some(reason) = verdict(propose(len).await)? else {
        return Ok(None);
    };
    if verdict(propose(0).await)?.is_some() {
        return Err(error::QueueSpend::RejectedByNode { reason });
    }
    let (mut accepted, mut refused) = (0, len);
    while refused - accepted > 1 {
        let mid = (accepted + refused) / 2;
        match verdict(propose(mid).await)? {
            None => accepted = mid,
            Some(_) => refused = mid,
        }
    }
    Ok(Some((refused - 1, reason)))
}

/// `spends` without any that spends an outpoint in `spent` or an output of an
/// excluded spend. `spends` lists parents before children.
fn without_conflicts(spends: Vec<TxsItem>, spent: &HashSet<OutPoint>) -> Vec<TxsItem> {
    let mut left_out = HashSet::new();
    spends
        .into_iter()
        .filter(|(tx, _, _)| {
            let conflicts = tx.input.iter().any(|input| {
                spent.contains(&input.previous_output)
                    || left_out.contains(&input.previous_output.txid)
            });
            if conflicts {
                let txid = tx.compute_txid();
                tracing::debug!(%txid, "queued spend conflicts with the template's mempool; left out");
                left_out.insert(txid);
            }
            !conflicts
        })
        .collect()
}

/// Log the spends that left the queue, each with its reason. `cause` says
/// what made them leave, where the reason alone does not.
fn log_dropped(dropped: Vec<(Txid, &'static str)>, cause: Option<&dyn std::fmt::Display>) {
    let cause = cause.map(tracing::field::display);
    for (txid, reason) in dropped {
        if reason == MINED {
            tracing::debug!(%txid, "queued spend mined; dropped from the template queue");
        } else {
            tracing::warn!(%txid, reason, cause, "queued spend dropped from the template queue");
        }
    }
}

struct Inner {
    validator: Validator,
    main_client: bitcoin_jsonrpsee::jsonrpsee::http_client::HttpClient,
    gbt_client: Option<bitcoin_jsonrpsee::jsonrpsee::http_client::HttpClient>,
    // Always Some(_) on signets
    signet_challenge: Option<bitcoin::ScriptBuf>,
    /// Error from the most recent failed block template build, cleared on
    /// success. The GBT server reports template failures to its JSON-RPC client
    /// in a field that JSON-RPC clients such as `bitcoin-cli` drop, so
    /// `GenerateToAddress` attaches this to its own error to surface the root
    /// cause.
    last_gbt_error: parking_lot::RwLock<Option<String>>,
    /// Limits `GenerateToAddress` to one concurrent call at a time.
    generate_blocks_semaphore: Arc<tokio::sync::Semaphore>,
    /// Fully-signed spends awaiting inclusion in a block. Stock Core's mempool
    /// relays neither P2QH spends (witness v2) nor spends of OP_SUCCESS
    /// leaves, so they never reach the enforcer's shadow mempool; instead they
    /// are injected into the block template built here
    /// (`finalize_block_template`) and mined via `submitblock`.
    pending: parking_lot::Mutex<PendingSpends>,
    /// The spends `initial_block_template` reserved weight for, keyed by the
    /// template's parent block, so `finalize_block_template` appends exactly
    /// those and never more than was reserved.
    template_snapshots: parking_lot::Mutex<HashMap<BlockHash, Vec<TxsItem>>>,
    /// Held while [`BlockProducer::recheck_queue`] runs.
    recheck_lock: tokio::sync::Mutex<()>,
    /// [`BlockProducer::node_view`], for the validator tip it was read at.
    node_view: parking_lot::Mutex<Option<(BlockHash, mine::TemplateHeader, FeeRate)>>,
    /// Where served templates pay the block reward; see
    /// [`BlockProducer::set_coinbase_script_pubkey`].
    coinbase_script_pubkey: std::sync::OnceLock<bitcoin::ScriptBuf>,
}

#[derive(Clone)]
pub struct BlockProducer {
    inner: Arc<Inner>,
}

impl BlockProducer {
    pub fn new(
        validator: Validator,
        main_client: bitcoin_jsonrpsee::jsonrpsee::http_client::HttpClient,
        gbt_client: Option<bitcoin_jsonrpsee::jsonrpsee::http_client::HttpClient>,
        signet_challenge: Option<bitcoin::ScriptBuf>,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                validator,
                main_client,
                gbt_client,
                signet_challenge,
                last_gbt_error: parking_lot::RwLock::new(None),
                generate_blocks_semaphore: Arc::new(tokio::sync::Semaphore::new(1)),
                pending: parking_lot::Mutex::new(PendingSpends::default()),
                template_snapshots: parking_lot::Mutex::new(HashMap::new()),
                recheck_lock: tokio::sync::Mutex::new(()),
                node_view: parking_lot::Mutex::new(None),
                coinbase_script_pubkey: std::sync::OnceLock::new(),
            }),
        }
    }

    /// Whether this enforcer serves block templates, i.e. whether a queued
    /// spend can ever be mined.
    pub(crate) fn serves_block_templates(&self) -> bool {
        self.inner.gbt_client.is_some()
    }

    /// The queues' epoch. Read it before checking a spend: the queue refuses
    /// the spend if the epoch moved since, which it does when a block connects
    /// or disconnects, a queued spend is evicted or dropped, or the queue is
    /// marked for a recheck.
    pub(crate) fn queue_epoch(&self) -> u64 {
        self.inner.pending.lock().epoch
    }

    /// The lowest feerate the queue accepts: the node's mempool minimum, and
    /// never below 1 sat/vB. Queueing a spend costs what relaying one would.
    /// Cached with [`Self::node_view`].
    pub(crate) async fn min_queue_fee_rate(&self) -> Result<FeeRate, error::BitcoinCoreRPC> {
        Ok(self.node_view().await?.1)
    }

    /// Where served templates pay the block reward, so a template's suffix
    /// uses exactly the room the template server left for it. Set once, where
    /// the server is configured; later calls change nothing.
    pub fn set_coinbase_script_pubkey(&self, script_pubkey: bitcoin::ScriptBuf) {
        self.inner
            .coinbase_script_pubkey
            .get_or_init(|| script_pubkey);
    }

    /// The weight of the coinbase outputs the template server adds: the
    /// witness commitment and the payout. This producer adds none.
    fn coinbase_txouts_weight(&self) -> Weight {
        let payout = self.inner.coinbase_script_pubkey.get().map_or(
            UNKNOWN_PAYOUT_TXOUT_WEIGHT,
            |script_pubkey| {
                TxOut {
                    value: Amount::MAX_MONEY,
                    script_pubkey: script_pubkey.clone(),
                }
                .weight()
            },
        );
        WITNESS_COMMITMENT_TXOUT_WEIGHT + payout
    }

    /// The fee of a spend already queued, which a resubmission returns at
    /// once.
    pub(crate) fn queued_fee(&self, txid: &Txid) -> Option<Amount> {
        self.inner.pending.lock().queued_fee(txid)
    }

    /// Whether a queued spend left the queue because one of the last
    /// [`MINED_BLOCKS_KEPT`] blocks mined it.
    pub(crate) fn mined_recently(&self, txid: &Txid) -> bool {
        self.inner
            .pending
            .lock()
            .mined
            .values()
            .flatten()
            .any(|(_, mined, _)| mined == txid)
    }

    /// Empty the queues, which cannot be settled against the chain, rather
    /// than leave them to poison every template.
    fn clear_queue(&self, why: impl std::fmt::Display) {
        tracing::warn!("clearing the queued spends: {why}");
        self.inner.pending.lock().clear();
        self.inner.template_snapshots.lock().clear();
    }

    /// `getblock` from the node.
    async fn fetch_block(
        &self,
        block_hash: BlockHash,
    ) -> Result<bitcoin::Block, error::BitcoinCoreRPC> {
        let block = self
            .main_client()
            .get_block(block_hash, U8Witness::<0>)
            .await
            .map_err(error::BitcoinCoreRPC::of("getblock"))?;
        Ok(block.0)
    }

    /// After a disconnect or a refused block, ask the node about the queued
    /// spends the next template carries, in template order, and drop the
    /// first spend it refuses with its descendants until it accepts the rest.
    /// Only those are proposed: the whole queue can exceed the caps after a
    /// disconnect, and past a block's limits the node refuses a proposal for
    /// its size, which a bisection would blame on whichever spend sits at
    /// the boundary. Spends past the caps are asked about once a block moves
    /// them into a template. Proposals build on the validator's tip, so this
    /// waits until the node is on the same one: mid-reorg it would refuse
    /// them all.
    /// On an RPC error or an inconclusive answer the queue stays marked for the
    /// next try. With `wait`, a recheck already running is waited for rather
    /// than left to finish alone.
    async fn recheck_queue(&self, wait: bool) {
        let _guard = if wait {
            self.inner.recheck_lock.lock().await
        } else {
            let Ok(guard) = self.inner.recheck_lock.try_lock() else {
                return; // another caller is at it
            };
            guard
        };
        loop {
            let (chain_epoch, queued) = {
                let pending = self.inner.pending.lock();
                if !pending.recheck {
                    return;
                }
                let queued: Vec<(Txid, Transaction)> = pending
                    .fitting_prefix()
                    .into_iter()
                    .map(|(txid, spend)| (*txid, spend.tx.clone()))
                    .collect();
                (pending.chain_epoch, queued)
            };
            match (
                self.main_client().getbestblockhash().await,
                self.validator().try_get_mainchain_tip(),
            ) {
                (Ok(node_tip), Ok(Some(tip))) if node_tip == tip => (),
                _ => return,
            }
            let refused = match find_refused(queued.len(), |len| {
                self.propose(queued[..len].iter().map(|(_, tx)| tx.clone()).collect())
            })
            .await
            {
                Ok(refused) => refused,
                Err(err) => {
                    tracing::warn!("rechecking the queue: {:#}", ErrorChain::new(&err));
                    return;
                }
            };
            let applied = self.inner.pending.lock().apply_recheck(
                chain_epoch,
                refused.as_ref().map(|(index, _)| queued[*index].0),
            );
            // A block landed meanwhile: the answer is about another chain.
            let Some(dropped) = applied else { continue };
            let Some((_, reason)) = refused else { return };
            log_dropped(dropped, Some(&format_args!("the node's answer: {reason}")));
            self.inner.template_snapshots.lock().clear();
        }
    }

    /// Queue `tx`, whose txid is `txid`, on `which` for the next block
    /// templates, once its feerate clears [`Self::min_queue_fee_rate`] and the
    /// node accepts a block of the queued spends plus `tx`, unless
    /// [`Self::queue_epoch`] moved since `epoch` was read. `fee` is the
    /// absolute fee and `sigops` the sigop cost. The spend is dropped from the
    /// queue once a connected block settles it.
    async fn check_and_queue(
        &self,
        which: Queue,
        txid: Txid,
        tx: Transaction,
        fee: Amount,
        sigops: usize,
        epoch: u64,
    ) -> Result<Txid, error::QueueSpend> {
        if self.queued_fee(&txid).is_some() {
            return Ok(txid);
        }
        let spend = QueuedSpend { tx, fee, sigops };
        self.recheck_queue(true).await;
        // Spends a disconnect queued again are unchecked until the recheck
        // ends; a proposal carrying them says nothing about this one.
        if self.inner.pending.lock().recheck {
            return Err(error::QueueSpend::TipMoved);
        }
        let min = self.min_queue_fee_rate().await?;
        let fee_rate = spend.fee_rate();
        if fee_rate < min {
            return Err(error::QueueSpend::FeeTooLow { fee_rate, min });
        }
        self.check_with_node(&spend.tx).await?;
        // The queue looks for `txid` once more under its lock: the same spend
        // may have been queued while the node was asked.
        self.inner
            .pending
            .lock()
            .try_enqueue(which, txid, spend, epoch)
    }

    /// Queue a fully-signed P2QH spend, as [`Self::check_and_queue`] does.
    /// `epoch` is [`Self::queue_epoch`] read before its prevout was looked up.
    pub(crate) async fn submit_p2qh_spend(
        &self,
        tx: Transaction,
        fee: Amount,
        sigops: usize,
        epoch: u64,
    ) -> Result<Txid, error::QueueSpend> {
        let txid = tx.compute_txid();
        self.check_and_queue(Queue::P2qh, txid, tx, fee, sigops, epoch)
            .await
    }

    /// Drop the queued spends `tx` conflicts with, and their descendants, now
    /// that `tx` is in the node's mempool. Only an input's owner can put such
    /// a conflict there (BIP360+ spends are nonstandard to the node), so a
    /// filler cannot hold queue room while its inputs are spent elsewhere.
    pub(crate) fn drop_conflicting(&self, tx: &Transaction) {
        let txid = tx.compute_txid();
        let spent = tx.input.iter().map(|input| input.previous_output).collect();
        let dropped = {
            let mut pending = self.inner.pending.lock();
            // A queued spend reaching the mempool itself (a chain that relays
            // nonstandard transactions) conflicts with nothing.
            if pending.queued_fee(&txid).is_some() {
                return;
            }
            pending.drop_conflicting(spent)
        };
        log_dropped(dropped, Some(&format_args!("mempool transaction {txid}")));
    }

    /// An output of a queued, not yet mined, tapscript spend, so a submission
    /// can chain on it (the parent precedes the child in the template).
    pub(crate) fn pending_tapscript_output(&self, outpoint: &OutPoint) -> Option<TxOut> {
        let pending = self.inner.pending.lock();
        pending
            .tapscript
            .get(&outpoint.txid)
            .and_then(|queued| queued.tx.output.get(outpoint.vout as usize))
            .cloned()
    }

    /// Settle the queues against a connected block, as [`PendingSpends::reap`]
    /// does.
    ///
    /// Called from every accepted-block path. In wallet mode the mempool sync
    /// drives [`Wallet::connect_block`](crate::wallet::Wallet), which connects
    /// the validator directly rather than through
    /// [`CusfEnforcer::connect_block`] here, so that path must reap explicitly —
    /// otherwise a mined spend lingers in the queue and is re-injected into the
    /// next template, colliding with its already-confirmed self (BIP30).
    pub(crate) fn reap_confirmed_spends(&self, block: &bitcoin::Block) {
        let dropped = self.inner.pending.lock().reap(block);
        log_dropped(dropped, None);
        // Templates built on the previous tip are stale now.
        self.inner.template_snapshots.lock().clear();
    }

    /// Settle the queues against the blocks the validator disconnected and
    /// connected since they were last settled. A sync applies blocks to the
    /// validator alone, so without this a spend mined meanwhile stays queued
    /// and every later template carries it again, and a spend whose block a
    /// reorg removed is never queued again. If the difference cannot be
    /// worked out, the queues are emptied rather than left to poison
    /// templates.
    pub(crate) async fn reconcile_queue(&self) {
        let (from, idle) = {
            let pending = self.inner.pending.lock();
            (pending.reconciled_tip, pending.is_idle())
        };
        let diff = match self.inner.validator.chain_diff(from) {
            Ok(Some(diff)) => diff,
            Ok(None) => return,
            Err(err) => {
                self.clear_queue(format_args!("{:#}", ErrorChain::new(&err)));
                return;
            }
        };
        if from == Some(diff.tip) {
            return;
        }
        if idle {
            self.inner.pending.lock().reconciled_tip = Some(diff.tip);
            return;
        }
        let settled = if diff.rebuilt {
            // The settled tip is unknown to the validator: nothing says which
            // blocks the queued spends were checked against.
            false
        } else {
            self.settle_chain_diff(&diff).await
        };
        let mut pending = self.inner.pending.lock();
        if !settled {
            tracing::warn!(tip = %diff.tip, "clearing the queued spends: could not settle them against the synced chain");
            pending.clear();
        }
        pending.reconciled_tip = Some(diff.tip);
        drop(pending);
        self.inner.template_snapshots.lock().clear();
    }

    /// Apply `diff` to the queues, block by block. `false` if a block could
    /// not be fetched.
    async fn settle_chain_diff(&self, diff: &crate::validator::ChainDiff) -> bool {
        for block_hash in &diff.disconnected {
            if let Err(err) = self.disconnect_queued_spends(*block_hash).await {
                tracing::warn!(%block_hash, "{:#}", ErrorChain::new(&err));
                return false;
            }
        }
        for (block_hash, _) in &diff.connected {
            // An empty queue has nothing a connected block could mine or
            // spend.
            if self.inner.pending.lock().is_empty() {
                break;
            }
            match self.fetch_block(*block_hash).await {
                Ok(block) => self.reap_confirmed_spends(&block),
                Err(err) => {
                    tracing::warn!(%block_hash, "{:#}", ErrorChain::new(&err));
                    return false;
                }
            }
        }
        true
    }

    /// Undo a disconnected block in the queues, as
    /// [`PendingSpends::disconnect`] does.
    async fn disconnect_queued_spends(
        &self,
        block_hash: BlockHash,
    ) -> Result<(), error::BitcoinCoreRPC> {
        let block = self.fetch_block(block_hash).await?;
        let (requeued, dropped) = self.inner.pending.lock().disconnect(&block);
        for txid in requeued {
            tracing::info!(%txid, %block_hash, "queued spend again after its block was disconnected");
        }
        log_dropped(dropped, None);
        self.inner.template_snapshots.lock().clear();
        Ok(())
    }

    pub fn validator(&self) -> &Validator {
        &self.inner.validator
    }

    /// JSON-RPC client for the Bitcoin Core node.
    pub(crate) fn main_client(&self) -> &bitcoin_jsonrpsee::jsonrpsee::http_client::HttpClient {
        &self.inner.main_client
    }

    pub(crate) fn gbt_client(
        &self,
    ) -> Option<&bitcoin_jsonrpsee::jsonrpsee::http_client::HttpClient> {
        self.inner.gbt_client.as_ref()
    }

    pub(crate) fn signet_challenge(&self) -> Option<&bitcoin::Script> {
        self.inner.signet_challenge.as_deref()
    }

    pub fn generate_blocks_semaphore(&self) -> &Arc<tokio::sync::Semaphore> {
        &self.inner.generate_blocks_semaphore
    }

    pub fn last_gbt_error(&self) -> Option<String> {
        self.inner.last_gbt_error.read().clone()
    }

    fn record_gbt_result<T, Err>(&self, res: &Result<T, Err>)
    where
        Err: std::error::Error,
    {
        *self.inner.last_gbt_error.write() = res
            .as_ref()
            .err()
            .map(|err| format!("{:#}", ErrorChain::new(err)));
    }

    /// Connect a block to the validator only, without touching policy state.
    ///
    /// Split out from [`CusfEnforcer::connect_block`] so the wallet can hold the
    /// BDK write lock across [`Self::apply_connected_block_policy`].
    pub(crate) async fn connect_block_validator(
        &mut self,
        block: &bitcoin::Block,
    ) -> Result<ConnectBlockAction, <Validator as CusfEnforcer>::ConnectBlockError> {
        self.inner.validator.clone().connect_block(block).await
    }
}

impl CusfEnforcer for BlockProducer {
    type SyncError = <Validator as CusfEnforcer>::SyncError;
    type InvalidBlockReason = <Validator as CusfEnforcer>::InvalidBlockReason;

    async fn sync_to_tip<Signal>(
        &mut self,
        shutdown_signal: Signal,
        tip_hash: BlockHash,
    ) -> Result<(), SyncToTipError<Self::InvalidBlockReason, Self::SyncError>>
    where
        Signal: std::future::Future<Output = ()> + Send,
    {
        let () = self
            .inner
            .validator
            .clone()
            .sync_to_tip(shutdown_signal, tip_hash)
            .await?;
        // The validator applied the sync's blocks without the queues seeing
        // them.
        self.reconcile_queue().await;
        Ok(())
    }

    type ValidateBlockError = <Validator as CusfEnforcer>::ValidateBlockError;

    fn validate_block(
        &self,
        block: &bitcoin::Block,
    ) -> Result<Option<String>, Self::ValidateBlockError> {
        self.inner.validator.validate_block(block)
    }

    type ConnectBlockError = error::ConnectBlock;

    #[instrument(skip_all, fields(block_hash = %block.block_hash()))]
    async fn connect_block(
        &mut self,
        block: &bitcoin::Block,
    ) -> Result<ConnectBlockAction, Self::ConnectBlockError> {
        let res = self.connect_block_validator(block).await?;
        if matches!(res, ConnectBlockAction::Accept { .. }) {
            self.reap_confirmed_spends(block);
        }
        Ok(res)
    }

    type DisconnectBlockError = <Validator as CusfEnforcer>::DisconnectBlockError;

    async fn disconnect_block(
        &mut self,
        block_hash: BlockHash,
    ) -> Result<DisconnectBlockAction, Self::DisconnectBlockError> {
        let res = self
            .inner
            .validator
            .clone()
            .disconnect_block(block_hash)
            .await?;
        if let Err(err) = self.disconnect_queued_spends(block_hash).await {
            // Without the block, the queue cannot tell which spends lost
            // their inputs.
            self.clear_queue(format_args!(
                "disconnecting {block_hash}: {:#}",
                ErrorChain::new(&err)
            ));
        }
        Ok(res)
    }

    type AcceptTxError = <Validator as CusfEnforcer>::AcceptTxError;

    fn accept_tx(&mut self, tx: &Transaction) -> Result<TxAcceptAction, Self::AcceptTxError> {
        let res = self.inner.validator.clone().accept_tx(tx)?;
        if matches!(res, TxAcceptAction::Accept { .. }) {
            self.drop_conflicting(tx);
        }
        Ok(res)
    }
}

impl CusfBlockProducer for BlockProducer {
    type InitialBlockTemplateError = error::InitialBlockTemplate;

    /// Called when the RPC server starts producing a block template:
    /// 1. the RPC server (in `cusf_enforcer_mempool`) receives the request,
    /// 2. it fetches the initial block template (this function),
    /// 3. it processes that further and returns it to the client.
    ///
    /// Takes one snapshot of the queued spends that fit the suffix weight
    /// budget, reserves their weight so the mempool selection leaves room,
    /// and remembers the snapshot for [`Self::finalize_block_template`], which
    /// appends exactly those transactions.
    async fn initial_block_template<const COINBASE_TXN: bool>(
        &self,
        parent_block_hash: &BlockHash,
        coinbase_txn_wit: BoolWit<COINBASE_TXN>,
        template: &mut InitialBlockTemplate<COINBASE_TXN>,
    ) -> Result<(), Self::InitialBlockTemplateError>
    where
        Bool<COINBASE_TXN>: CoinbaseTxn,
    {
        let _ = coinbase_txn_wit;
        // Spends a disconnect queued again stay out until the node has
        // rechecked them, which runs beside the template, not under it.
        let snapshot = self.inner.pending.lock().template_snapshot();
        let snapshot = snapshot.unwrap_or_else(|| {
            let producer = self.clone();
            tokio::spawn(async move { producer.recheck_queue(false).await });
            Vec::new()
        });
        for (tx, _fee, sigop_cost) in &snapshot {
            template.suffix_txs.push(SuffixTxsItem::Reserved {
                weight: tx.weight(),
                sigop_cost: *sigop_cost,
            });
        }
        self.inner
            .template_snapshots
            .lock()
            .insert(*parent_block_hash, snapshot);
        let res = Ok(());
        self.record_gbt_result(&res);
        res
    }

    type FinalizeBlockTemplateError = error::FinalizeBlockTemplate;

    /// Appends the spends [`Self::initial_block_template`] reserved weight for
    /// to the template's suffix txs. These are mined via `submitblock` even
    /// though stock Core never relayed them.
    async fn finalize_block_template<const COINBASE_TXN: bool>(
        &self,
        parent_block_hash: &BlockHash,
        coinbase_txn_wit: BoolWit<COINBASE_TXN>,
        template: &mut FilledBlockTemplate<COINBASE_TXN>,
    ) -> Result<(), Self::FinalizeBlockTemplateError>
    where
        Bool<COINBASE_TXN>: CoinbaseTxn,
    {
        let _ = coinbase_txn_wit;
        let snapshot = self
            .inner
            .template_snapshots
            .lock()
            .remove(parent_block_hash);
        // No snapshot (a concurrent build on the same parent consumed it, or
        // a recheck cleared it): no weight was reserved for anything else.
        if let Some(spends) = snapshot {
            self.append_queued_spends(spends, template);
        }
        let res = Ok(());
        self.record_gbt_result(&res);
        res
    }
}

impl BlockProducer {
    /// Append `spends`, a template's snapshot of the queue, to its suffix,
    /// less those the template's mempool transactions conflict with or
    /// already carry.
    fn append_queued_spends<const COINBASE_TXN: bool>(
        &self,
        spends: Vec<TxsItem>,
        template: &mut FilledBlockTemplate<COINBASE_TXN>,
    ) where
        Bool<COINBASE_TXN>: CoinbaseTxn,
    {
        // A mempool transaction the template carries may spend a queued
        // spend's input; that spend and its descendants leave the queue. A
        // queued spend that reached the mempool itself (a chain that relays
        // nonstandard transactions) conflicts with nothing: the template
        // carries it once, ahead of its queued children.
        let mut spent: HashSet<OutPoint> = HashSet::new();
        let mut carried: HashSet<Txid> = HashSet::new();
        let dropped = {
            let mut pending = self.inner.pending.lock();
            for (tx, _, _) in template.prefix_txs() {
                let txid = tx.compute_txid();
                if pending.get(&txid).is_some() {
                    carried.insert(txid);
                } else {
                    spent.extend(tx.input.iter().map(|input| input.previous_output));
                }
            }
            pending.drop_conflicting(spent.clone())
        };
        log_dropped(dropped, None);
        let mut spends = without_conflicts(spends, &spent);
        spends.retain(|(tx, _, _)| !carried.contains(&tx.compute_txid()));
        // A concurrent build on the same parent may have swapped snapshots,
        // so append only what fits beside the template's other transactions,
        // parents first. The server left at least the snapshot's weight and
        // sigop cost for this build's own snapshot, so that one always fits.
        let (prefix_weight, prefix_sigop_cost) = template.prefix_txs().iter().fold(
            (0u64, 0u64),
            |(weight, sigop_cost), (tx, _, tx_sigop_cost)| {
                (weight + tx.weight().to_wu(), sigop_cost + tx_sigop_cost)
            },
        );
        let mut room = cusf_enforcer_mempool::mempool::MAX_USABLE_BLOCK_WEIGHT
            .to_wu()
            .saturating_sub(self.coinbase_txouts_weight().to_wu())
            .saturating_sub(prefix_weight);
        let mut sigop_room = (bitcoin::constants::MAX_BLOCK_SIGOPS_COST as u64)
            .saturating_sub(cusf_enforcer_mempool::server::BLOCK_RESERVED_SIGOP_COST)
            .saturating_sub(prefix_sigop_cost);
        let suffix = template.suffix_txs();
        for (tx, fee, sigop_cost) in spends {
            let (Some(left), Some(sigops_left)) = (
                room.checked_sub(tx.weight().to_wu()),
                sigop_room.checked_sub(sigop_cost),
            ) else {
                break;
            };
            (room, sigop_room) = (left, sigops_left);
            suffix.push((tx, fee, sigop_cost));
        }
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::{ScriptBuf, Sequence, TxIn, Witness, hashes::Hash as _, transaction::Version};

    use super::*;
    use crate::validator::test_utils::test_block_header;

    fn outpoint(byte: u8, vout: u32) -> OutPoint {
        OutPoint {
            txid: Txid::from_byte_array([byte; 32]),
            vout,
        }
    }

    fn spend(inputs: &[OutPoint], outputs: u32) -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: inputs
                .iter()
                .map(|o| TxIn {
                    previous_output: *o,
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::MAX,
                    witness: Witness::new(),
                })
                .collect(),
            output: (0..outputs)
                .map(|i| TxOut {
                    value: Amount::from_sat(1_000 + u64::from(i)),
                    script_pubkey: ScriptBuf::new(),
                })
                .collect(),
        }
    }

    fn block(txs: Vec<Transaction>) -> bitcoin::Block {
        bitcoin::Block {
            header: test_block_header(BlockHash::all_zeros()),
            txdata: txs,
        }
    }

    fn queued(tx: &Transaction, fee_sats: u64, sigops: usize) -> QueuedSpend {
        QueuedSpend {
            tx: tx.clone(),
            fee: Amount::from_sat(fee_sats),
            sigops,
        }
    }

    fn enqueue(
        pending: &mut PendingSpends,
        which: Queue,
        spend: QueuedSpend,
    ) -> Result<Txid, error::QueueSpend> {
        let epoch = pending.epoch;
        pending.try_enqueue(which, spend.tx.compute_txid(), spend, epoch)
    }

    fn child_of(parent: &Transaction) -> Transaction {
        spend(
            &[OutPoint {
                txid: parent.compute_txid(),
                vout: 0,
            }],
            1,
        )
    }

    fn txids(pending: &PendingSpends) -> Vec<Txid> {
        pending.iter().map(|(_, txid, _)| *txid).collect()
    }

    #[test]
    fn same_tx_is_idempotent_and_conflicts_are_refused_across_queues() {
        let mut pending = PendingSpends::default();
        let a = spend(&[outpoint(1, 0)], 1);
        let a_txid = enqueue(&mut pending, Queue::P2qh, queued(&a, 0, 0)).unwrap();
        assert_eq!(
            enqueue(&mut pending, Queue::P2qh, queued(&a, 0, 0)).unwrap(),
            a_txid
        );
        // Not added to the other queue either.
        assert_eq!(
            enqueue(&mut pending, Queue::Tapscript, queued(&a, 0, 0)).unwrap(),
            a_txid
        );
        assert_eq!((pending.p2qh.len(), pending.tapscript.len()), (1, 0));
        // A tapscript spend of the same input conflicts with the queued P2QH one.
        let b = spend(&[outpoint(1, 0)], 2);
        assert!(matches!(
            enqueue(&mut pending, Queue::Tapscript, queued(&b, 0, 0)),
            Err(error::QueueSpend::Conflict { outpoint: conflict }) if conflict == outpoint(1, 0)
        ));
        assert!(pending.tapscript.is_empty());
    }

    #[test]
    fn snapshot_orders_p2qh_before_tapscript_within_the_caps() {
        let mut pending = PendingSpends::default();
        let t = spend(&[outpoint(2, 0)], 1);
        let p = spend(&[outpoint(3, 0)], 1);
        enqueue(&mut pending, Queue::Tapscript, queued(&t, 1, 1)).unwrap();
        enqueue(&mut pending, Queue::P2qh, queued(&p, 2, 1)).unwrap();
        let all = pending.snapshot();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].0.compute_txid(), p.compute_txid());
        assert_eq!(all[1].0.compute_txid(), t.compute_txid());
        // Spends queued again on a disconnect may exceed the caps; the
        // snapshot stops at the first that does not fit.
        let heavy = spend(&[outpoint(4, 0)], 1);
        pending.p2qh.shift_insert(
            0,
            heavy.compute_txid(),
            queued(&heavy, 0, MAX_QUEUED_SIGOP_COST),
        );
        let capped = pending.snapshot();
        assert_eq!(capped.len(), 1);
        assert_eq!(capped[0].0.compute_txid(), heavy.compute_txid());
    }

    #[test]
    fn reap_drops_mined_conflicting_and_descendant_spends() {
        let mut pending = PendingSpends::default();
        let mined = spend(&[outpoint(4, 0)], 1);
        let parent = spend(&[outpoint(5, 0)], 1);
        let child = child_of(&parent);
        let unrelated = spend(&[outpoint(6, 0)], 1);
        for tx in [&mined, &parent, &child, &unrelated] {
            enqueue(&mut pending, Queue::Tapscript, queued(tx, 0, 0)).unwrap();
        }
        // The block mines `mined` and spends `parent`'s input some other way.
        let other = spend(&[outpoint(5, 0)], 3);
        let dropped = pending.reap(&block(vec![mined.clone(), other]));
        let dropped: Vec<Txid> = dropped.into_iter().map(|(txid, _)| txid).collect();
        assert!(dropped.contains(&mined.compute_txid()));
        assert!(dropped.contains(&parent.compute_txid()));
        assert!(
            dropped.contains(&child.compute_txid()),
            "descendant cascades"
        );
        assert_eq!(txids(&pending), vec![unrelated.compute_txid()]);
    }

    /// Mining a spend from the middle of the queue keeps every remaining
    /// parent ahead of its child.
    #[test]
    fn reap_keeps_parents_before_children() {
        let mut pending = PendingSpends::default();
        let a = spend(&[outpoint(7, 0)], 1);
        let parent = spend(&[outpoint(8, 0)], 1);
        let child = child_of(&parent);
        for tx in [&a, &parent, &child] {
            enqueue(&mut pending, Queue::Tapscript, queued(tx, 0, 0)).unwrap();
        }
        pending.reap(&block(vec![a]));
        assert_eq!(
            txids(&pending),
            vec![parent.compute_txid(), child.compute_txid()]
        );
    }

    /// A spend checked before a block connected or disconnected is refused.
    #[test]
    fn a_moved_tip_refuses_the_spend() {
        let mut pending = PendingSpends::default();
        let epoch = pending.epoch;
        pending.reap(&block(vec![]));
        let tx = spend(&[outpoint(9, 0)], 1);
        assert!(matches!(
            pending.try_enqueue(
                Queue::Tapscript,
                tx.compute_txid(),
                queued(&tx, 0, 0),
                epoch
            ),
            Err(error::QueueSpend::TipMoved)
        ));
    }

    /// A full queue makes room by evicting whole packages, a spend with its
    /// queued descendants, that pay a lower feerate than the newcomer: a cheap
    /// parent cannot shelter behind a small rich child. Eviction counts as a
    /// change, so a spend checked before it must be submitted again.
    #[test]
    fn a_full_queue_evicts_whole_packages_below_the_newcomer() {
        let mut pending = PendingSpends::default();
        let half = MAX_QUEUED_SIGOP_COST / 2;
        let parent = spend(&[outpoint(10, 0)], 1);
        let child = child_of(&parent);
        enqueue(&mut pending, Queue::Tapscript, queued(&parent, 10, half)).unwrap();
        enqueue(&mut pending, Queue::Tapscript, queued(&child, 1_000, half)).unwrap();
        let epoch = pending.epoch;
        // Outbids the cheap parent alone, but not the package of both.
        let cheap = spend(&[outpoint(11, 0)], 1);
        assert!(matches!(
            enqueue(&mut pending, Queue::Tapscript, queued(&cheap, 400, half)),
            Err(error::QueueSpend::QueueFull { .. })
        ));
        assert_eq!(pending.epoch, epoch);
        let rich = spend(&[outpoint(12, 0)], 1);
        enqueue(&mut pending, Queue::Tapscript, queued(&rich, 10_000, half)).unwrap();
        assert_eq!(txids(&pending), vec![rich.compute_txid()]);
        assert!(pending.epoch > epoch, "an eviction moves the epoch");
    }

    /// A chain, or a parent's queued children, may not grow a package past
    /// [`MAX_QUEUED_PACKAGE`].
    #[test]
    fn packages_are_capped() {
        let mut pending = PendingSpends::default();
        let mut tip = spend(&[outpoint(20, 0)], 1);
        enqueue(&mut pending, Queue::Tapscript, queued(&tip, 1_000, 1)).unwrap();
        for _ in 1..MAX_QUEUED_PACKAGE {
            tip = child_of(&tip);
            enqueue(&mut pending, Queue::Tapscript, queued(&tip, 1_000, 1)).unwrap();
        }
        assert!(matches!(
            enqueue(
                &mut pending,
                Queue::Tapscript,
                queued(&child_of(&tip), 1_000, 1)
            ),
            Err(error::QueueSpend::TooManyQueuedRelatives { .. })
        ));

        let mut pending = PendingSpends::default();
        let fanout = MAX_QUEUED_PACKAGE as u32;
        let parent = spend(&[outpoint(21, 0)], fanout);
        enqueue(&mut pending, Queue::Tapscript, queued(&parent, 1_000, 1)).unwrap();
        let child = |vout| {
            spend(
                &[OutPoint {
                    txid: parent.compute_txid(),
                    vout,
                }],
                1,
            )
        };
        for vout in 0..fanout - 1 {
            enqueue(
                &mut pending,
                Queue::Tapscript,
                queued(&child(vout), 1_000, 1),
            )
            .unwrap();
        }
        assert!(matches!(
            enqueue(
                &mut pending,
                Queue::Tapscript,
                queued(&child(fanout - 1), 1_000, 1)
            ),
            Err(error::QueueSpend::TooManyQueuedRelatives { .. })
        ));
    }

    /// A mempool transaction spending a queued spend's input drops that spend
    /// and its descendants, and moves the epoch.
    #[test]
    fn mempool_conflicts_leave_the_queue() {
        let mut pending = PendingSpends::default();
        let root = spend(&[outpoint(30, 0)], 1);
        let child = child_of(&root);
        let unrelated = spend(&[outpoint(31, 0)], 1);
        for tx in [&root, &child, &unrelated] {
            enqueue(&mut pending, Queue::Tapscript, queued(tx, 1_000, 1)).unwrap();
        }
        let epoch = pending.epoch;
        let dropped = pending.drop_conflicting(HashSet::from([outpoint(30, 0)]));
        assert_eq!(dropped.len(), 2);
        assert_eq!(txids(&pending), vec![unrelated.compute_txid()]);
        assert!(pending.epoch > epoch);
        let epoch = pending.epoch;
        assert!(
            pending
                .drop_conflicting(HashSet::from([outpoint(99, 0)]))
                .is_empty()
        );
        assert_eq!(pending.epoch, epoch, "nothing dropped, nothing moved");
    }

    /// Evicting most of a full queue of packages stays cheap: a newcomer
    /// outbidding 240 parents with 24 queued children each.
    #[test]
    fn mass_eviction_is_cheap() {
        const PARENTS: u32 = 240;
        const CHILDREN: u32 = MAX_QUEUED_PACKAGE as u32 - 1;
        let sigops = MAX_QUEUED_SIGOP_COST / (PARENTS * (CHILDREN + 1)) as usize;
        let mut pending = PendingSpends::default();
        for p in 0..PARENTS {
            let parent = spend(
                &[OutPoint::new(Txid::from_byte_array([2; 32]), p)],
                CHILDREN,
            );
            // Filled directly: checking each of these thousands of spends on
            // the way in is not what this measures.
            pending
                .tapscript
                .insert(parent.compute_txid(), queued(&parent, 100, sigops));
            for vout in 0..CHILDREN {
                let child = spend(
                    &[OutPoint {
                        txid: parent.compute_txid(),
                        vout,
                    }],
                    1,
                );
                pending
                    .tapscript
                    .insert(child.compute_txid(), queued(&child, 100, sigops));
            }
        }
        let start = std::time::Instant::now();
        let rich = spend(&[outpoint(40, 0)], 1);
        let sigops_left = MAX_QUEUED_SIGOP_COST - sigops * 5 * MAX_QUEUED_PACKAGE;
        enqueue(
            &mut pending,
            Queue::Tapscript,
            queued(&rich, 10_000_000, sigops_left),
        )
        .unwrap();
        assert!(txids(&pending).len() < 6 * MAX_QUEUED_PACKAGE);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(1),
            "took {:?}",
            start.elapsed()
        );
    }

    /// A spend may not join a package of more than [`MAX_QUEUED_PACKAGE`]
    /// through its ancestors either: 25 independent parents are too many.
    #[test]
    fn many_parents_are_capped() {
        let mut pending = PendingSpends::default();
        let parents: Vec<Transaction> = (0..MAX_QUEUED_PACKAGE as u8)
            .map(|i| spend(&[outpoint(100 + i, 0)], 1))
            .collect();
        for parent in &parents {
            enqueue(&mut pending, Queue::Tapscript, queued(parent, 1_000, 1)).unwrap();
        }
        let inputs: Vec<OutPoint> = parents
            .iter()
            .map(|parent| OutPoint {
                txid: parent.compute_txid(),
                vout: 0,
            })
            .collect();
        assert!(matches!(
            enqueue(
                &mut pending,
                Queue::Tapscript,
                queued(&spend(&inputs, 1), 1_000, 1)
            ),
            Err(error::QueueSpend::TooManyQueuedRelatives { .. })
        ));
        assert!(
            enqueue(
                &mut pending,
                Queue::Tapscript,
                queued(&spend(&inputs[1..], 1), 1_000, 1)
            )
            .is_ok()
        );
    }

    /// Spends a disconnect queued again stay out of templates until a
    /// recheck settles; a recheck answer about another chain does not.
    #[test]
    fn rechecks_settle_only_on_the_chain_they_checked() {
        let mut pending = PendingSpends::default();
        let mined = spend(&[outpoint(50, 0)], 1);
        enqueue(&mut pending, Queue::Tapscript, queued(&mined, 1_000, 1)).unwrap();
        let mined_block = block(vec![mined.clone()]);
        pending.reap(&mined_block);
        pending.disconnect(&mined_block);
        assert!(pending.template_snapshot().is_none(), "requeued, unchecked");

        // Queue-only changes do not void the answer.
        let chain_epoch = pending.chain_epoch;
        let other = spend(&[outpoint(51, 0)], 1);
        enqueue(&mut pending, Queue::Tapscript, queued(&other, 1_000, 1)).unwrap();
        pending.drop_conflicting(HashSet::from([outpoint(51, 0)]));
        let refused = Some(mined.compute_txid());
        assert_eq!(
            pending
                .apply_recheck(chain_epoch, refused)
                .map(|dropped| dropped.len()),
            Some(1)
        );
        assert!(pending.recheck, "the rest is checked again");

        // A block voids it.
        let chain_epoch = pending.chain_epoch;
        pending.reap(&block(Vec::new()));
        assert!(pending.apply_recheck(chain_epoch, None).is_none());
        assert!(pending.recheck);
        let chain_epoch = pending.chain_epoch;
        assert!(pending.apply_recheck(chain_epoch, None).is_some());
        assert!(pending.template_snapshot().is_some());
    }

    /// A package holding a parent of the newcomer is never evicted for it.
    #[test]
    fn eviction_spares_the_newcomers_parents() {
        let mut pending = PendingSpends::default();
        let half = MAX_QUEUED_SIGOP_COST / 2;
        let parent = spend(&[outpoint(13, 0)], 2);
        let child = child_of(&parent);
        enqueue(&mut pending, Queue::Tapscript, queued(&parent, 10, half)).unwrap();
        enqueue(&mut pending, Queue::Tapscript, queued(&child, 20, half)).unwrap();
        let sibling = spend(
            &[OutPoint {
                txid: parent.compute_txid(),
                vout: 1,
            }],
            1,
        );
        enqueue(
            &mut pending,
            Queue::Tapscript,
            queued(&sibling, 10_000, half),
        )
        .unwrap();
        assert_eq!(
            txids(&pending),
            vec![parent.compute_txid(), sibling.compute_txid()]
        );
    }

    /// The culprit search blames the first refused spend; an answer that is
    /// no refusal, or a refusal of the empty block, blames none.
    #[tokio::test]
    async fn find_refused_blames_only_the_first_refused_spend() {
        let refuse_from = |bad: usize, reason: &'static str| {
            move |len: usize| async move {
                if len > bad {
                    Err(error::QueueSpend::RejectedByNode {
                        reason: reason.to_owned(),
                    })
                } else {
                    Ok(())
                }
            }
        };
        assert_eq!(
            find_refused(5, refuse_from(2, "bad-txns")).await.unwrap(),
            Some((2, "bad-txns".to_owned()))
        );
        assert_eq!(
            find_refused(5, refuse_from(5, "bad-txns")).await.unwrap(),
            None
        );
        assert!(matches!(
            find_refused(5, |_| async { Err(error::QueueSpend::TipMoved) }).await,
            Err(error::QueueSpend::TipMoved)
        ));
        // Refused even when empty: not the spends' fault, and no index.
        for len in [0, 3] {
            assert!(
                find_refused(len, |_| async {
                    Err(error::QueueSpend::RejectedByNode {
                        reason: "bad-cb".to_owned(),
                    })
                })
                .await
                .is_err()
            );
        }
    }

    /// A tapscript spend queued again behind a P2QH spend of its output
    /// still comes first in the template.
    #[test]
    fn templates_put_parents_first_across_queues() {
        let mut pending = PendingSpends::default();
        let parent = spend(&[outpoint(14, 0)], 1);
        let child = child_of(&parent);
        enqueue(&mut pending, Queue::P2qh, queued(&child, 0, 0)).unwrap();
        pending
            .tapscript
            .insert(parent.compute_txid(), queued(&parent, 0, 0));
        let order: Vec<Txid> = pending
            .snapshot()
            .iter()
            .map(|(tx, _, _)| tx.compute_txid())
            .collect();
        assert_eq!(order, vec![parent.compute_txid(), child.compute_txid()]);
    }

    /// A disconnected block's mined spends go back ahead of the queue; a
    /// queued spend of another of its transactions' outputs is dropped.
    #[test]
    fn disconnect_requeues_mined_spends_and_drops_spends_of_its_outputs() {
        let mut pending = PendingSpends::default();
        let mined = spend(&[outpoint(13, 0)], 1);
        let after = child_of(&mined);
        enqueue(&mut pending, Queue::Tapscript, queued(&mined, 0, 0)).unwrap();
        enqueue(&mut pending, Queue::Tapscript, queued(&after, 0, 0)).unwrap();
        let funding = spend(&[outpoint(14, 0)], 1);
        let block = block(vec![funding.clone(), mined.clone()]);
        pending.reap(&block);
        let on_funding = child_of(&funding);
        enqueue(&mut pending, Queue::Tapscript, queued(&on_funding, 0, 0)).unwrap();

        let (requeued, dropped) = pending.disconnect(&block);
        assert_eq!(requeued, vec![mined.compute_txid()]);
        assert_eq!(
            dropped
                .into_iter()
                .map(|(txid, _)| txid)
                .collect::<Vec<_>>(),
            vec![on_funding.compute_txid()]
        );
        assert_eq!(
            txids(&pending),
            vec![mined.compute_txid(), after.compute_txid()]
        );
        assert!(pending.mined.is_empty());
    }

    /// A disconnect can queue spends again past the caps. A recheck then
    /// proposes only what a template carries, so the node never refuses a
    /// proposal for its size (and a bisection never blames a valid spend for
    /// it), and a block that moves spends past the caps into the template
    /// has them checked first.
    #[test]
    fn rechecks_cover_what_templates_carry_and_follow_promotions() {
        let mut pending = PendingSpends::default();
        // Two of these fit the sigop cap together; three do not.
        let sigops = MAX_QUEUED_SIGOP_COST / 2;
        let mined: Vec<Transaction> = (20..22)
            .map(|byte| spend(&[outpoint(byte, 0)], 1))
            .collect();
        for tx in &mined {
            enqueue(&mut pending, Queue::P2qh, queued(tx, 1_000, sigops)).unwrap();
        }
        let block = block(mined.clone());
        pending.reap(&block);
        assert!(!pending.recheck, "nothing was past the caps");
        let waiting = spend(&[outpoint(22, 0)], 1);
        enqueue(&mut pending, Queue::P2qh, queued(&waiting, 1_000, sigops)).unwrap();

        let (requeued, _) = pending.disconnect(&block);
        assert_eq!(requeued.len(), 2);
        assert!(pending.overflows());
        assert_eq!(
            pending
                .fitting_prefix()
                .into_iter()
                .map(|(txid, _)| *txid)
                .collect::<Vec<_>>(),
            mined
                .iter()
                .map(Transaction::compute_txid)
                .collect::<Vec<_>>(),
            "the proposal is the template's spends, not the whole queue"
        );
        let chain_epoch = pending.chain_epoch;
        assert_eq!(
            pending
                .apply_recheck(chain_epoch, None)
                .map(|dropped| dropped.len()),
            Some(0)
        );
        assert!(!pending.recheck);
        assert_eq!(pending.template_snapshot().map(|txs| txs.len()), Some(2));
        assert_eq!(
            txids(&pending).len(),
            3,
            "the spend past the caps stays queued"
        );

        // Mining one of the two moves the third into the template: unchecked
        // since the disconnect, so the queue is checked again first.
        pending.reap(&self::block(vec![mined[0].clone()]));
        assert!(pending.recheck);
        assert!(pending.template_snapshot().is_none());
        let chain_epoch = pending.chain_epoch;
        pending.apply_recheck(chain_epoch, None).unwrap();
        assert_eq!(
            pending.template_snapshot().map(|txs| txs
                .iter()
                .map(|(tx, _, _)| tx.compute_txid())
                .collect::<Vec<_>>()),
            Some(vec![mined[1].compute_txid(), waiting.compute_txid()])
        );
        // Nothing is past the caps now, so a connect asks nothing.
        pending.reap(&self::block(vec![mined[1].clone()]));
        assert!(!pending.recheck);
    }

    #[test]
    fn the_settled_tip_follows_the_chain_but_not_a_replay() {
        let child_block = |parent: &bitcoin::Block, nonce: u32| {
            let mut header = test_block_header(parent.block_hash());
            header.nonce = nonce;
            bitcoin::Block {
                header,
                txdata: Vec::new(),
            }
        };
        let genesis = block(Vec::new());
        let one = child_block(&genesis, 1);
        let two = child_block(&one, 2);
        let mut pending = PendingSpends::default();
        assert!(pending.is_idle());

        // The first block seen settles the tip; its children advance it.
        pending.reap(&one);
        assert_eq!(pending.reconciled_tip, Some(one.block_hash()));
        pending.reap(&two);
        assert_eq!(pending.reconciled_tip, Some(two.block_hash()));
        // A wallet replaying an older block does not move it back.
        pending.reap(&one);
        assert_eq!(pending.reconciled_tip, Some(two.block_hash()));
        // Disconnecting the tip steps back; disconnecting another block does
        // not.
        pending.disconnect(&one);
        assert_eq!(pending.reconciled_tip, Some(two.block_hash()));
        pending.disconnect(&two);
        assert_eq!(pending.reconciled_tip, Some(one.block_hash()));
        // Clearing the queues keeps what they were settled against.
        pending.clear();
        assert_eq!(pending.reconciled_tip, Some(one.block_hash()));
    }

    /// A spend kept from a recent block still needs settling: a reorg may
    /// queue it again.
    #[test]
    fn a_recently_mined_spend_keeps_the_queues_busy() {
        let mut pending = PendingSpends::default();
        let mined = spend(&[outpoint(21, 0)], 1);
        enqueue(&mut pending, Queue::P2qh, queued(&mined, 0, 0)).unwrap();
        assert!(!pending.is_idle());
        pending.reap(&block(vec![mined]));
        assert!(txids(&pending).is_empty());
        assert!(!pending.is_idle());
    }

    #[test]
    fn without_conflicts_drops_descendants() {
        let parent = spend(&[outpoint(15, 0)], 1);
        let child = child_of(&parent);
        let unrelated = spend(&[outpoint(16, 0)], 1);
        let spends = [&parent, &child, &unrelated]
            .into_iter()
            .map(|tx| (tx.clone(), Amount::ZERO, 0))
            .collect();
        let kept = without_conflicts(spends, &HashSet::from([outpoint(15, 0)]));
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].0.compute_txid(), unrelated.compute_txid());
    }
}
