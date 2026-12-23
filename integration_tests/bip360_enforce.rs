//! Hand-built-block helpers for BIP 360 enforcement trials.
//!
//! The wallet only ever produces valid P2QH spends, so to prove the enforcer
//! rejects an invalid one a trial assembles a block containing a tampered
//! spend and submits it straight to bitcoind (which accepts it: P2QH outputs
//! are anyone-can-spend to Core), then checks the enforcer `invalidateblock`s
//! it.

use bitcoin::{
    Amount, Block, BlockHash, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxMerkleNode,
    TxOut, Txid, Witness,
    block::Header,
    consensus::encode::{deserialize_hex, serialize_hex},
    hashes::Hash as _,
    merkle_tree,
    opcodes::OP_0,
    script::{Builder as ScriptBuilder, PushBytesBuf},
    transaction::Version,
};
use serde::Deserialize;

use crate::setup::PostSetup;

const WITNESS_RESERVED_VALUE: [u8; 32] = [0; 32];

pub struct BlockTemplate {
    pub prev_hash: BlockHash,
    pub height: u32,
    pub coinbasevalue: u64,
    /// Sum of the fees of the template's transactions, backed out of
    /// `coinbasevalue` by [`BlockTemplate::subsidy_sats`].
    pub template_fees: u64,
    pub bits: bitcoin::pow::CompactTarget,
    pub curtime: u32,
    pub version: i32,
}

impl BlockTemplate {
    /// The block subsidy alone, with the template's fee income backed out.
    ///
    /// A hand-assembled block holds a different tx set than the template, so
    /// claiming `coinbasevalue` overpays and is rejected as `bad-cb-amount`.
    /// Forgoing the fees is always valid, and survives regtest's halvings.
    #[must_use]
    pub fn subsidy_sats(&self) -> u64 {
        self.coinbasevalue.saturating_sub(self.template_fees)
    }
}

/// Fetch bitcoind's current `getblocktemplate` (used only for header fields and
/// the coinbase value; the tx set is chosen by the caller).
async fn fetch_block_template(post_setup: &mut PostSetup) -> anyhow::Result<BlockTemplate> {
    let request = format!(
        r#"{{"rules":["segwit","{}"]}}"#,
        bip360p_enforcer_lib::rpc_client::ECASH_TEMPLATE_RULE
    );
    let template_json =
        crate::util::node_rpc(&post_setup.bitcoind_client, "getblocktemplate", [request]).await?;
    let template: serde_json::Value = serde_json::from_str(&template_json)?;
    let prev_hash: BlockHash = template["previousblockhash"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing previousblockhash"))?
        .parse()?;
    let height = template["height"]
        .as_u64()
        .ok_or_else(|| anyhow::anyhow!("missing height"))? as u32;
    let coinbasevalue = template["coinbasevalue"]
        .as_u64()
        .ok_or_else(|| anyhow::anyhow!("missing coinbasevalue"))?;
    // Sum the template's per-tx fees so the coinbase can claim the subsidy
    // alone: the hand-built block below holds our own tx set, not the
    // template's, so claiming `coinbasevalue` would overpay (`bad-cb-amount`).
    let template_fees: u64 = template["transactions"]
        .as_array()
        .map(|txs| txs.iter().filter_map(|tx| tx["fee"].as_u64()).sum())
        .unwrap_or(0);
    let bits = template["bits"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing bits"))?;
    let bits = bitcoin::pow::CompactTarget::from_consensus(u32::from_str_radix(bits, 16)?);
    let curtime = template["curtime"]
        .as_u64()
        .ok_or_else(|| anyhow::anyhow!("missing curtime"))? as u32;
    let version = template["version"]
        .as_i64()
        .ok_or_else(|| anyhow::anyhow!("missing version"))? as i32;
    Ok(BlockTemplate {
        prev_hash,
        height,
        coinbasevalue,
        template_fees,
        bits,
        curtime,
        version,
    })
}

fn build_coinbase(post_setup: &PostSetup, template: &BlockTemplate) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: bitcoin::locktime::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            // Height-only scriptSig can be 1 byte and fails Core's
            // `bad-cb-length` check; append OP_0 like the wallet miner does.
            script_sig: ScriptBuilder::new()
                .push_int(template.height as i64)
                .push_opcode(OP_0)
                .into_script(),
            sequence: Sequence::MAX,
            witness: Witness::from_slice(&[WITNESS_RESERVED_VALUE]),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(template.subsidy_sats()),
            script_pubkey: post_setup.mining_address.script_pubkey(),
        }],
    }
}

/// Fetch the current template once and return `(template, coinbase)`.
pub async fn prepare_coinbase(
    post_setup: &mut PostSetup,
) -> anyhow::Result<(BlockTemplate, Transaction)> {
    let template = fetch_block_template(post_setup).await?;
    let coinbase = build_coinbase(post_setup, &template);
    Ok((template, coinbase))
}

/// Assemble a block from a template and coinbase already tied to that template,
/// adding the witness commitment, computing the merkle root, and grinding the
/// header to a valid PoW.
pub async fn build_block_with_coinbase(
    template: &BlockTemplate,
    coinbase: Transaction,
    non_coinbase_txs: Vec<Transaction>,
) -> anyhow::Result<Block> {
    let mut txdata = Vec::with_capacity(1 + non_coinbase_txs.len());
    txdata.push(coinbase);
    txdata.extend(non_coinbase_txs);

    let header = Header {
        version: bitcoin::block::Version::from_consensus(template.version),
        prev_blockhash: template.prev_hash,
        merkle_root: TxMerkleNode::all_zeros(),
        time: template.curtime,
        bits: template.bits,
        nonce: 0,
    };
    let mut block = Block { header, txdata };

    let witness_root = block
        .witness_root()
        .ok_or_else(|| anyhow::anyhow!("failed to compute witness merkle root"))?;
    let witness_commitment =
        Block::compute_witness_commitment(&witness_root, &WITNESS_RESERVED_VALUE);
    const WITNESS_COMMITMENT_HEADER: [u8; 4] = [0xaa, 0x21, 0xa9, 0xed];
    let witness_commitment_spk = {
        let mut push_bytes = PushBytesBuf::from(WITNESS_COMMITMENT_HEADER);
        push_bytes.extend_from_slice(witness_commitment.as_byte_array())?;
        ScriptBuf::new_op_return(push_bytes)
    };
    block.txdata[0].output.push(TxOut {
        script_pubkey: witness_commitment_spk,
        value: Amount::ZERO,
    });

    let mut tx_hashes: Vec<_> = block.txdata.iter().map(Transaction::compute_txid).collect();
    block.header.merkle_root = merkle_tree::calculate_root_inline(&mut tx_hashes)
        .ok_or_else(|| anyhow::anyhow!("failed to compute tx merkle root"))?
        .to_raw_hash()
        .into();

    block.header = crate::util::grind(block.header).await?;
    Ok(block)
}

/// Submit a hand-built block to bitcoind and return its hash. bitcoind accepts
/// P2QH spends (anyone-can-spend to Core); the enforcer is what may reject.
pub async fn submit_block(post_setup: &mut PostSetup, block: &Block) -> anyhow::Result<BlockHash> {
    let block_hash = block.block_hash();
    let submit_resp = crate::util::node_rpc(
        &post_setup.bitcoind_client,
        "submitblock",
        [serialize_hex(block)],
    )
    .await?;
    anyhow::ensure!(
        submit_resp.is_empty(),
        "submitblock unexpectedly rejected: `{submit_resp}`"
    );
    Ok(block_hash)
}

fn witness_stack_element<'a>(
    witness: &'a Witness,
    index: usize,
    label: &'static str,
) -> anyhow::Result<&'a [u8]> {
    witness
        .nth(index)
        .ok_or_else(|| anyhow::anyhow!("P2QH witness stack missing {label} (element {index})"))
}

/// Flip the first byte of the signature element (stack item 0) of a P2QH
/// witness `[sig, leaf, control]`.
pub fn tamper_witness_signature(spend_tx: &mut Transaction) -> anyhow::Result<()> {
    let witness = &spend_tx.input[0].witness;
    let mut bad_sig = witness_stack_element(witness, 0, "signature")?.to_vec();
    bad_sig[0] ^= 0x01;
    let mut bad_witness = Witness::new();
    bad_witness.push(bad_sig);
    bad_witness.push(witness_stack_element(witness, 1, "leaf script")?);
    bad_witness.push(witness_stack_element(witness, 2, "control block")?);
    spend_tx.input[0].witness = bad_witness;
    Ok(())
}

#[derive(Deserialize)]
struct SignResult {
    hex: String,
    complete: bool,
}

/// A prevout `signrawtransactionwithwallet` is told about, for an input of a
/// transaction the node does not know (one in no block or mempool): it
/// needs every prevout to compute a BIP 341 sighash.
#[derive(serde::Serialize)]
struct PrevTx {
    txid: Txid,
    vout: u32,
    #[serde(rename = "scriptPubKey")]
    script_pubkey: String,
    amount: f64,
}

/// Sign with the node's wallet the inputs of `tx` it holds the keys to;
/// `prevouts` tells it the prevouts of the rest. The node leaves an input it
/// cannot sign (a P2QH one) alone but reports the transaction incomplete for
/// it, so instead the inputs `signed` are checked for a witness. A P2QH
/// witness already on an input would be dropped: add those afterwards.
pub async fn wallet_sign_inputs(
    post_setup: &PostSetup,
    tx: Transaction,
    prevouts: &[(OutPoint, TxOut)],
    signed: &[usize],
) -> anyhow::Result<Transaction> {
    let prevtxs: Vec<PrevTx> = prevouts
        .iter()
        .map(|(outpoint, txout)| PrevTx {
            txid: outpoint.txid,
            vout: outpoint.vout,
            script_pubkey: txout.script_pubkey.to_hex_string(),
            amount: txout.value.to_btc(),
        })
        .collect();
    let json = crate::util::node_rpc(
        &post_setup.bitcoind_client,
        "signrawtransactionwithwallet",
        [serialize_hex(&tx), serde_json::to_string(&prevtxs)?],
    )
    .await?;
    let result: SignResult = serde_json::from_str(&json)?;
    let signed_tx: Transaction = deserialize_hex(&result.hex)?;
    for &index in signed {
        anyhow::ensure!(
            !signed_tx.input[index].witness.is_empty(),
            "the node's wallet did not sign input {index}: {json}"
        );
    }
    Ok(signed_tx)
}

/// Sign a transaction with bitcoind's wallet (`signrawtransactionwithwallet`).
async fn wallet_sign_transaction(
    post_setup: &PostSetup,
    tx: Transaction,
) -> anyhow::Result<Transaction> {
    let json = crate::util::node_rpc(
        &post_setup.bitcoind_client,
        "signrawtransactionwithwallet",
        [serialize_hex(&tx)],
    )
    .await?;
    let signed: SignResult = serde_json::from_str(&json)?;
    anyhow::ensure!(signed.complete, "signrawtransactionwithwallet incomplete");
    Ok(deserialize_hex(&signed.hex)?)
}

/// The coinbase outpoint of the block at `height` (mature enough to spend when
/// `height <= tip - 100`), with its output. The trials mine past coinbase
/// maturity to the bitcoind wallet before funding from it.
pub async fn coinbase_output_at_height(
    post_setup: &PostSetup,
    height: u32,
) -> anyhow::Result<(OutPoint, TxOut)> {
    let block_hash = crate::util::node_rpc(
        &post_setup.bitcoind_client,
        "getblockhash",
        [height.to_string()],
    )
    .await?;
    let block_hex = crate::util::node_rpc(
        &post_setup.bitcoind_client,
        "getblock",
        [block_hash.trim(), "0"],
    )
    .await?;
    let block: Block = deserialize_hex(block_hex.trim())?;
    let coinbase = &block.txdata[0];
    Ok((
        OutPoint {
            txid: coinbase.compute_txid(),
            vout: 0,
        },
        coinbase.output[0].clone(),
    ))
}

/// A transaction paying `outputs` from the coinbase of the block at `height`
/// (mature, and the node wallet's), signed by the node's wallet. Whatever the
/// outputs leave of the coinbase is fee.
pub async fn coinbase_funding_tx(
    post_setup: &PostSetup,
    height: u32,
    outputs: Vec<TxOut>,
) -> anyhow::Result<Transaction> {
    let unsigned = Transaction {
        version: Version::TWO,
        lock_time: bitcoin::locktime::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: coinbase_output_at_height(post_setup, height).await?.0,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: outputs,
    };
    wallet_sign_transaction(post_setup, unsigned).await
}

/// Wait until the enforcer's validator has caught up to bitcoind's tip.
pub async fn wait_for_enforcer_synced(post_setup: &PostSetup) -> anyhow::Result<()> {
    crate::integration_test::wait_for_validator_tip(post_setup).await
}

/// A spend the enforcer wallet built must carry the fork's replay-protection
/// lock time (none on Bitcoin), with its input non-final so it is enforced.
pub async fn ensure_replay_protected(
    post_setup: &PostSetup,
    txid: bitcoin::Txid,
) -> anyhow::Result<()> {
    #[derive(Deserialize)]
    struct RawTxInput {
        sequence: u32,
    }
    #[derive(Deserialize)]
    struct RawTx {
        locktime: u32,
        vin: Vec<RawTxInput>,
    }
    let raw = crate::util::node_rpc(
        &post_setup.bitcoind_client,
        "getrawtransaction",
        [txid.to_string(), "true".to_owned()],
    )
    .await?;
    let tx: RawTx = serde_json::from_str(&raw)?;
    let lock_time = crate::setup::bitcoind_regtest_params().spend_lock_time();
    anyhow::ensure!(
        tx.locktime == lock_time.to_consensus_u32(),
        "spend {txid} has nLockTime {}, want {lock_time}",
        tx.locktime
    );
    let sequence = bip360p_enforcer_lib::types::input_sequence(lock_time);
    anyhow::ensure!(
        tx.vin.iter().all(|input| input.sequence == sequence.0),
        "spend {txid} inputs do not all have nSequence {sequence}"
    );
    Ok(())
}

/// Mine `n` blocks directly via bitcoind to the harness mining address.
pub async fn generate_blocks(post_setup: &PostSetup, n: u32) -> anyhow::Result<()> {
    let address = post_setup.mining_address.to_string();
    crate::util::node_rpc(
        &post_setup.bitcoind_client,
        "generatetoaddress",
        [n.to_string(), address],
    )
    .await?;
    Ok(())
}
