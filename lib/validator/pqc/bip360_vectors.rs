//! The BIP 360 reference test vectors, run against this module's P2QH code.
//!
//! The vectors are `bip-0360/ref-impl/common/tests/data/*.json` in
//! <https://github.com/bitcoin/bips> at commit
//! `01b72c1d9261c9c8fef2708387824180c217ee4f` (draft 0.13.0), copied to
//! `vectors/bip360_*.json` unchanged. They are Schnorr vectors: every signed
//! leaf is `<32-byte key> OP_CHECKSIG` with a 64 or 65-byte signature. This
//! enforcer's P2QH leaves hold post-quantum keys only, so what the vectors
//! check here is everything around the signature, which BIP 360 does define:
//!
//! - construction: TapLeaf hashes under any leaf version, the TapBranch
//!   merkle root, the control block of every leaf (which
//!   [`merkle::verify_merkle_path`] must accept), the `OP_2 PUSH32` output and
//!   its bech32m address;
//! - spending: the witness layout, the annex, control blocks from one byte to
//!   depth 128, the BIP 342 sighash under every hash type (the message a
//!   post-quantum signature signs), and spends of unknown leaf versions, which
//!   pass with no signature at all;
//! - every invalid spend is rejected.
//!
//! A signed Schnorr input is rejected with `UnrecognizedSize`, the one place
//! this ruleset departs from the reference, and that is asserted explicitly.

use std::{cell::RefCell, collections::HashMap};

use bitcoin::{
    Address, Amount, Network, OutPoint, Script, ScriptBuf, Transaction, TxOut,
    consensus::encode::deserialize_hex,
    hashes::Hash as _,
    sighash::{Prevouts, SighashCache, TapSighashType},
    taproot::TapNodeHash,
};
use serde::Deserialize;

use super::{
    merkle::{self, tap_leaf_hash},
    schemes::{self, SchemeError, TapscriptVerifyContext},
    signer::p2qh_script_pubkey,
    spend::{self, SpendError},
};

#[derive(Deserialize)]
#[serde(untagged)]
enum Tree {
    Leaf(Leaf),
    Branch(Vec<Tree>),
}

#[derive(Deserialize)]
struct Leaf {
    id: u32,
    script: String,
    #[serde(rename = "leafVersion")]
    leaf_version: u8,
}

impl Leaf {
    fn script(&self) -> ScriptBuf {
        ScriptBuf::from_bytes(hex::decode(&self.script).unwrap())
    }

    fn hash(&self) -> TapNodeHash {
        tap_leaf_hash(self.leaf_version, &self.script()).into()
    }
}

impl Tree {
    /// The leaves, depth first, left to right: the order of the vectors'
    /// `leafHashes` and `scriptPathControlBlocks`.
    fn leaves(&self) -> Vec<&Leaf> {
        match self {
            Tree::Leaf(leaf) => vec![leaf],
            Tree::Branch(children) => children.iter().flat_map(Tree::leaves).collect(),
        }
    }

    fn leaf(&self, id: u32) -> &Leaf {
        self.leaves()
            .into_iter()
            .find(|leaf| leaf.id == id)
            .unwrap_or_else(|| panic!("no leaf {id}"))
    }

    fn node_hash(&self) -> TapNodeHash {
        match self {
            Tree::Leaf(leaf) => leaf.hash(),
            Tree::Branch(children) => {
                let [left, right] = children.as_slice() else {
                    panic!("a branch has two children");
                };
                TapNodeHash::from_node_hashes(left.node_hash(), right.node_hash())
            }
        }
    }

    /// The control block of every leaf, in [`Tree::leaves`] order: the leaf
    /// version with its low bit set, then the merkle path leaf upwards.
    fn control_blocks(&self) -> Vec<Vec<u8>> {
        match self {
            Tree::Leaf(leaf) => vec![vec![leaf.leaf_version | 1]],
            Tree::Branch(children) => {
                let [left, right] = children.as_slice() else {
                    panic!("a branch has two children");
                };
                let mut blocks = Vec::new();
                for (child, sibling) in [(left, right), (right, left)] {
                    let sibling_hash = sibling.node_hash().to_byte_array();
                    for mut block in child.control_blocks() {
                        block.extend_from_slice(&sibling_hash);
                        blocks.push(block);
                    }
                }
                blocks
            }
        }
    }
}

#[derive(Deserialize)]
struct Construction {
    test_vectors: Vec<ConstructionCase>,
}

#[derive(Deserialize)]
struct ConstructionCase {
    id: String,
    given: ConstructionGiven,
    #[serde(default)]
    intermediary: ConstructionIntermediary,
    expected: ConstructionExpected,
}

#[derive(Deserialize)]
struct ConstructionGiven {
    #[serde(rename = "scriptTree")]
    script_tree: Option<Tree>,
}

#[derive(Default, Deserialize)]
struct ConstructionIntermediary {
    #[serde(rename = "leafHashes")]
    leaf_hashes: Option<Vec<String>>,
    #[serde(rename = "merkleRoot")]
    merkle_root: Option<String>,
}

#[derive(Deserialize)]
struct ConstructionExpected {
    #[serde(rename = "scriptPubKey")]
    script_pubkey: Option<String>,
    #[serde(rename = "bip350Address")]
    bip350_address: Option<String>,
    #[serde(rename = "scriptPathControlBlocks")]
    control_blocks: Option<Vec<String>>,
    error: Option<String>,
}

fn hex32(hex: &str) -> [u8; 32] {
    hex::decode(hex).unwrap().try_into().expect("32 bytes")
}

/// Check every tree of a construction fixture, of which there must be
/// `trees` (the other cases are refusals).
fn check_construction(fixture: &str, trees: usize) {
    let fixture: Construction = serde_json::from_str(fixture).unwrap();
    let mut checked = 0;
    for case in &fixture.test_vectors {
        let Some(tree) = &case.given.script_tree else {
            // No tree (or an internal key, which P2QH has no use for): the
            // reference refuses to build an output, and this module has no
            // construction API to refuse with.
            assert!(case.expected.error.is_some(), "{}", case.id);
            continue;
        };
        let id = &case.id;
        let leaves = tree.leaves();

        let leaf_hashes = case.intermediary.leaf_hashes.as_ref().unwrap();
        assert_eq!(leaves.len(), leaf_hashes.len(), "{id}");
        for (leaf, expected) in leaves.iter().zip(leaf_hashes) {
            assert_eq!(
                leaf.hash().to_byte_array(),
                hex32(expected),
                "{id} leaf {}",
                leaf.id
            );
        }

        let root = tree.node_hash().to_byte_array();
        assert_eq!(
            root,
            hex32(case.intermediary.merkle_root.as_ref().unwrap()),
            "{id}"
        );

        let script_pubkey = p2qh_script_pubkey(root);
        assert_eq!(
            script_pubkey.to_hex_string(),
            *case.expected.script_pubkey.as_ref().unwrap(),
            "{id}"
        );
        // The wallet renders P2QH addresses with this same call.
        assert_eq!(
            Address::from_script(script_pubkey.as_script(), Network::Bitcoin)
                .unwrap()
                .to_string(),
            *case.expected.bip350_address.as_ref().unwrap(),
            "{id}"
        );

        let control_blocks = case.expected.control_blocks.as_ref().unwrap();
        assert_eq!(leaves.len(), control_blocks.len(), "{id}");
        for ((leaf, expected), built) in
            leaves.iter().zip(control_blocks).zip(tree.control_blocks())
        {
            let expected = hex::decode(expected).unwrap();
            assert_eq!(built, expected, "{id} control block of leaf {}", leaf.id);
            let (control, leaf_hash) = merkle::verify_merkle_path(&leaf.script(), root, &expected)
                .unwrap_or_else(|err| panic!("{id} leaf {}: {err}", leaf.id));
            assert_eq!(control.leaf_version, leaf.leaf_version, "{id}");
            assert_eq!(TapNodeHash::from(leaf_hash), leaf.hash(), "{id}");
            assert_eq!(control.node_count(), (expected.len() - 1) / 32, "{id}");
        }
        checked += 1;
    }
    assert_eq!(checked, trees, "trees checked");
}

#[test]
fn bip360_construction_vectors() {
    check_construction(include_str!("vectors/bip360_construction.json"), 8);
}

#[test]
fn bip360_pqc_construction_vectors() {
    check_construction(include_str!("vectors/bip360_pqc_construction.json"), 6);
}

#[derive(Deserialize)]
struct Spending {
    #[serde(rename = "scriptPathSpending")]
    script_path: Vec<SpendGroup>,
    #[serde(rename = "invalidSpending")]
    invalid: Vec<InvalidSpend>,
}

#[derive(Deserialize)]
struct SpendGroup {
    given: SpendGiven,
    #[serde(rename = "inputSpending")]
    inputs: Vec<InputSpend>,
    auxiliary: Auxiliary,
}

#[derive(Deserialize)]
struct SpendGiven {
    #[serde(rename = "rawUnsignedTx")]
    raw_unsigned_tx: String,
    #[serde(rename = "utxosSpent")]
    utxos_spent: Vec<Utxo>,
}

#[derive(Deserialize)]
struct Utxo {
    #[serde(rename = "scriptPubKey")]
    script_pubkey: String,
    #[serde(rename = "amountSats")]
    amount_sats: u64,
}

impl Utxo {
    fn txout(&self) -> TxOut {
        TxOut {
            value: Amount::from_sat(self.amount_sats),
            script_pubkey: ScriptBuf::from_bytes(hex::decode(&self.script_pubkey).unwrap()),
        }
    }
}

#[derive(Deserialize)]
struct InputSpend {
    given: InputGiven,
    intermediary: InputIntermediary,
    expected: InputExpected,
    comment: String,
}

#[derive(Deserialize)]
struct InputGiven {
    #[serde(rename = "txinIndex")]
    txin_index: usize,
    #[serde(rename = "scriptTree")]
    script_tree: Tree,
    #[serde(rename = "leafId")]
    leaf_id: u32,
    privkey: Option<String>,
    #[serde(rename = "hashType")]
    hash_type: Option<u8>,
    annex: Option<String>,
}

#[derive(Deserialize)]
struct InputIntermediary {
    #[serde(rename = "leafHash")]
    leaf_hash: String,
    #[serde(rename = "merkleRoot")]
    merkle_root: String,
    #[serde(rename = "controlBlock")]
    control_block: String,
    #[serde(rename = "sigHash")]
    sig_hash: Option<String>,
}

#[derive(Deserialize)]
struct InputExpected {
    witness: Vec<String>,
}

#[derive(Deserialize)]
struct Auxiliary {
    #[serde(rename = "fullySignedTx")]
    fully_signed_tx: String,
}

#[derive(Deserialize)]
struct InvalidSpend {
    id: String,
    given: InvalidGiven,
    expected: InvalidExpected,
}

#[derive(Deserialize)]
struct InvalidGiven {
    #[serde(rename = "rawTx")]
    raw_tx: String,
    #[serde(rename = "utxoSpent")]
    utxo_spent: Utxo,
}

#[derive(Deserialize)]
struct InvalidExpected {
    error: String,
}

fn spending_fixture() -> Spending {
    let mut deserializer =
        serde_json::Deserializer::from_str(include_str!("vectors/bip360_spending.json"));
    // The depth-128 vector's tree nests 128 arrays, past the default limit.
    deserializer.disable_recursion_limit();
    Spending::deserialize(&mut deserializer).unwrap()
}

fn witness_of(elements: &[String]) -> bitcoin::Witness {
    bitcoin::Witness::from_slice(
        &elements
            .iter()
            .map(|element| hex::decode(element).unwrap())
            .collect::<Vec<_>>(),
    )
}

/// The merkle commitment, control block and sighash of every valid input,
/// and the verdict on its witness: a signature-free spend of an unknown leaf
/// version passes, a Schnorr-signed one is refused for its signature length.
#[test]
fn bip360_spending_vectors() {
    let fixture = spending_fixture();
    let (mut signed, mut unsigned, mut annexed) = (0, 0, 0);
    for group in &fixture.script_path {
        let tx: Transaction = deserialize_hex(&group.given.raw_unsigned_tx).unwrap();
        let utxos: Vec<TxOut> = group.given.utxos_spent.iter().map(Utxo::txout).collect();
        assert_eq!(tx.input.len(), utxos.len());
        let prevouts = Prevouts::All(&utxos);

        for input in &group.inputs {
            let label = &input.comment;
            let index = input.given.txin_index;
            let leaf = input.given.script_tree.leaf(input.given.leaf_id);
            let script = leaf.script();
            let root = input.given.script_tree.node_hash().to_byte_array();
            assert_eq!(
                leaf.hash().to_byte_array(),
                hex32(&input.intermediary.leaf_hash),
                "{label}"
            );
            assert_eq!(root, hex32(&input.intermediary.merkle_root), "{label}");
            assert_eq!(
                utxos[index].script_pubkey,
                p2qh_script_pubkey(root),
                "{label}: the prevout commits to the tree"
            );

            let control_block = hex::decode(&input.intermediary.control_block).unwrap();
            let (control, leaf_hash) = merkle::verify_merkle_path(&script, root, &control_block)
                .unwrap_or_else(|err| panic!("{label}: {err}"));
            assert_eq!(control.leaf_version, leaf.leaf_version, "{label}");

            // The witness is the vector's: signature(s), leaf, control block,
            // then the annex if any.
            let witness = &input.expected.witness;
            let annex = input
                .given
                .annex
                .as_ref()
                .map(|annex| hex::decode(annex).unwrap());
            let trailer = if annex.is_some() { 3 } else { 2 };
            assert_eq!(
                hex::decode(&witness[witness.len() - trailer]).unwrap(),
                script.to_bytes()
            );
            assert_eq!(
                hex::decode(&witness[witness.len() - trailer + 1]).unwrap(),
                control_block
            );
            if let Some(annex) = &annex {
                assert_eq!(
                    hex::decode(witness.last().unwrap()).unwrap(),
                    *annex,
                    "{label}"
                );
                annexed += 1;
            }

            let mut spend = tx.clone();
            spend.input[index].witness = witness_of(witness);
            let verdict = spend::validate_p2qh_input_spend(&spend, index, &utxos[index], &prevouts);

            if input.given.privkey.is_none() {
                // No signature: an unknown leaf version passes on the merkle
                // check alone, as the reference has it.
                assert_ne!(leaf.leaf_version, 0xc0, "{label}");
                assert!(input.intermediary.sig_hash.is_none(), "{label}");
                verdict.unwrap_or_else(|err| panic!("{label}: {err}"));
                unsigned += 1;
                continue;
            }

            // The sighash this enforcer would have a post-quantum key sign is
            // the reference's.
            let sighash_type =
                TapSighashType::from_consensus_u8(input.given.hash_type.unwrap()).unwrap();
            let cache = RefCell::new(SighashCache::new(&spend));
            let ctx = TapscriptVerifyContext {
                sighash: &cache,
                input_index: index,
                prevouts: &prevouts,
                leaf_hash,
                annex: annex.as_deref(),
            };
            let sighash = schemes::tapscript_sighash(&ctx, sighash_type)
                .unwrap_or_else(|err| panic!("{label}: {err}"));
            assert_eq!(
                sighash.to_byte_array(),
                hex32(input.intermediary.sig_hash.as_ref().unwrap()),
                "{label}: sighash under {sighash_type:?}"
            );

            // A Schnorr signature has no post-quantum scheme's length.
            let signature_len = hex::decode(&witness[0]).unwrap().len();
            assert!(
                matches!(
                    verdict,
                    Err(SpendError::Scheme(SchemeError::UnrecognizedSize { size })) if size == signature_len
                ),
                "{label}: {verdict:?}"
            );
            signed += 1;
        }

        // The fully signed transaction: the witnesses are the inputs' above,
        // and the transaction as a whole gets the same verdict.
        let full: Transaction = deserialize_hex(&group.auxiliary.fully_signed_tx).unwrap();
        for input in &group.inputs {
            assert_eq!(
                full.input[input.given.txin_index].witness,
                witness_of(&input.expected.witness),
                "{}",
                input.comment
            );
        }
        let available: HashMap<OutPoint, TxOut> = full
            .input
            .iter()
            .zip(&utxos)
            .map(|(input, utxo)| (input.previous_output, utxo.clone()))
            .collect();
        let verdict = spend::validate_transaction_spends(&full, &available, None, None);
        if group
            .inputs
            .iter()
            .all(|input| input.given.privkey.is_none())
        {
            verdict.unwrap();
        } else {
            assert!(matches!(
                verdict,
                Err(SpendError::Scheme(SchemeError::UnrecognizedSize { .. }))
            ));
        }
    }
    assert!(
        signed >= 10 && unsigned >= 2 && annexed >= 1,
        "{signed} / {unsigned} / {annexed}"
    );
}

/// Every invalid spend is rejected, each for the reason this module gives.
#[test]
fn bip360_invalid_spending_vectors() {
    let fixture = spending_fixture();
    let mut seen = Vec::new();
    for case in &fixture.invalid {
        let tx: Transaction = deserialize_hex(&case.given.raw_tx).unwrap();
        assert_eq!(tx.input.len(), 1, "{}", case.id);
        let available =
            HashMap::from([(tx.input[0].previous_output, case.given.utxo_spent.txout())]);
        let err = spend::validate_transaction_spends(&tx, &available, None, None).expect_err(
            &format!("{} must be rejected ({})", case.id, case.expected.error),
        );
        let accepted = match case.id.as_str() {
            // A Schnorr signature of any length is refused before it is
            // checked, where the reference reads the hash type or verifies.
            "p2mr_spend_invalid_signature" | "p2mr_spend_undefined_hash_type" => {
                matches!(
                    err,
                    SpendError::Scheme(SchemeError::UnrecognizedSize { .. })
                )
            }
            "p2mr_spend_tampered_merkle_path" => {
                matches!(
                    err,
                    SpendError::Merkle(merkle::MerkleError::MerkleRootMismatch)
                )
            }
            "p2mr_spend_control_byte_low_bit_zero" => {
                matches!(
                    err,
                    SpendError::Merkle(merkle::MerkleError::InvalidControlByte)
                )
            }
            "p2mr_spend_control_block_too_deep"
            | "p2mr_spend_empty_control_block"
            | "p2mr_spend_control_block_bad_length" => {
                matches!(
                    err,
                    SpendError::Merkle(merkle::MerkleError::InvalidControlBlockSize)
                )
            }
            "p2mr_spend_single_witness_element" => matches!(err, SpendError::IncompleteWitness),
            "p2mr_spend_two_elements_ending_in_annex" => {
                matches!(err, SpendError::AnnexWithoutScript)
            }
            "p2mr_spend_empty_witness" | "p2mr_spend_depth_zero_missing_signature" => {
                matches!(err, SpendError::EmptyWitness)
            }
            other => panic!("new vector {other}: decide its expected rejection"),
        };
        assert!(
            accepted,
            "{}: {err:?} (reference: {})",
            case.id, case.expected.error
        );
        seen.push(case.id.as_str());
    }
    assert_eq!(seen.len(), 11, "{seen:?}");
}

/// The vectors' leaf scripts are the ones this test reads, byte for byte:
/// a leaf is `script` under `leafVersion`, nothing else.
#[test]
fn vector_leaf_hash_is_the_tagged_hash_of_version_and_script() {
    let leaf = Leaf {
        id: 0,
        script: String::new(),
        leaf_version: 0xc0,
    };
    // An empty script hashes with a compact size of zero (the
    // `p2mr_empty_leaf_script` case relies on this).
    assert_eq!(
        leaf.hash(),
        TapNodeHash::from(tap_leaf_hash(0xc0, Script::from_bytes(&[])))
    );
}
