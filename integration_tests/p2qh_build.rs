//! Hand-built P2QH trees and spends for the spend-shape trial: trees of any
//! shape and leaf version, leaves with several signature sites, and
//! signatures under any hash type, with or without an annex. Built with
//! rust-bitcoin and the library's key and leaf-hash primitives alone, as an
//! outside wallet would: the wallet's own spend path is not used.

use bip360p_enforcer_lib::validator::pqc::{
    merkle::tap_leaf_hash,
    pq::{self, PqKeyPair, PqScheme},
    signer::{append_sighash, build_checksig_leaf, p2qh_script_pubkey},
};
use bitcoin::{
    ScriptBuf, Transaction, TxOut, Witness,
    hashes::Hash as _,
    opcodes::all::{OP_CHECKMULTISIG, OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_PUSHBYTES_0, OP_RETURN},
    script::{Builder, PushBytes},
    sighash::{Annex, Prevouts, SighashCache, TapSighashType},
    taproot::TapNodeHash,
};

/// The tapscript leaf version, the only one whose leaves execute.
pub const TAPSCRIPT: u8 = 0xc0;
/// A leaf version no soft fork has defined: its leaves pass unexecuted.
pub const UNKNOWN_LEAF_VERSION: u8 = 0xfa;

/// A leaf of a hand-built tree: a script under a leaf version.
#[derive(Clone, Debug)]
pub struct Leaf {
    pub script: ScriptBuf,
    pub version: u8,
}

impl Leaf {
    pub fn tapscript(script: ScriptBuf) -> Self {
        Self {
            script,
            version: TAPSCRIPT,
        }
    }

    /// An `OP_RETURN` leaf: unspendable under tapscript, and the usual
    /// filler beside a signing leaf.
    pub fn unspendable() -> Self {
        Self::tapscript(Builder::new().push_opcode(OP_RETURN).into_script())
    }

    fn hash(&self) -> TapNodeHash {
        tap_leaf_hash(self.version, &self.script).into()
    }
}

/// A script tree: a leaf, or two subtrees.
#[derive(Clone, Debug)]
pub enum Tree {
    Leaf(Leaf),
    Branch(Box<Tree>, Box<Tree>),
}

impl Tree {
    pub fn branch(left: Tree, right: Tree) -> Self {
        Self::Branch(Box::new(left), Box::new(right))
    }

    /// The signing leaf beside an unspendable one: the shape the wallet
    /// gives every tree.
    pub fn with_filler(leaf: Leaf) -> Self {
        Self::branch(Self::Leaf(leaf), Self::Leaf(Leaf::unspendable()))
    }

    fn root(&self) -> TapNodeHash {
        match self {
            Self::Leaf(leaf) => leaf.hash(),
            Self::Branch(left, right) => TapNodeHash::from_node_hashes(left.root(), right.root()),
        }
    }

    /// The `OP_2 PUSH32 <root>` output committing to this tree.
    pub fn script_pubkey(&self) -> ScriptBuf {
        p2qh_script_pubkey(self.root().to_byte_array())
    }

    /// Every leaf, depth first and left to right, with its merkle path from
    /// the leaf upwards.
    fn leaves(&self) -> Vec<(&Leaf, Vec<[u8; 32]>)> {
        match self {
            Self::Leaf(leaf) => vec![(leaf, Vec::new())],
            Self::Branch(left, right) => {
                let mut leaves = Vec::new();
                for (child, sibling) in [(left, right), (right, left)] {
                    let sibling = sibling.root().to_byte_array();
                    for (leaf, mut path) in child.leaves() {
                        path.push(sibling);
                        leaves.push((leaf, path));
                    }
                }
                leaves
            }
        }
    }

    /// The `index`-th leaf (depth first, left to right).
    pub fn leaf(&self, index: usize) -> &Leaf {
        self.leaves()[index].0
    }

    /// The control block spending the `index`-th leaf: its version with the
    /// low bit set, then its merkle path.
    pub fn control_block(&self, index: usize) -> Vec<u8> {
        let (leaf, path) = &self.leaves()[index];
        let mut control = vec![leaf.version | 1];
        for node in path {
            control.extend_from_slice(node);
        }
        control
    }
}

/// A post-quantum key the trial holds both halves of.
pub struct Key {
    pub keypair: PqKeyPair,
}

impl Key {
    /// `scheme`'s key from 128 bytes of `seed`.
    pub fn from_seed(scheme: PqScheme, seed: u8) -> anyhow::Result<Self> {
        let keypair = pq::keypair_from_entropy(scheme, &[seed; 128])
            .map_err(|err| anyhow::anyhow!("{scheme} key from seed {seed}: {err}"))?;
        Ok(Self { keypair })
    }

    pub fn scheme(&self) -> PqScheme {
        self.keypair.scheme
    }

    fn push(&self, builder: Builder) -> Builder {
        let push: &PushBytes = self
            .keypair
            .public_key
            .as_slice()
            .try_into()
            .expect("pushable");
        builder.push_slice(push)
    }
}

/// `PUSH <pk> OP_CHECKSIG`: the wallet's own leaf.
pub fn checksig_leaf(key: &Key) -> anyhow::Result<Leaf> {
    let script =
        build_checksig_leaf(&key.keypair.public_key).map_err(|err| anyhow::anyhow!(err))?;
    Ok(Leaf::tapscript(script))
}

/// `OP_0 PUSH <pk>… OP_N OP_CHECKMULTISIG`, every key in `keys` to sign (the
/// rules make an overloaded multisig N-of-N).
pub fn multisig_leaf(keys: &[&Key]) -> Leaf {
    let mut builder = Builder::new().push_opcode(OP_PUSHBYTES_0);
    for key in keys {
        builder = key.push(builder);
    }
    let script = builder
        .push_int(keys.len() as i64)
        .push_opcode(OP_CHECKMULTISIG)
        .into_script();
    Leaf::tapscript(script)
}

/// `PUSH <pk1> OP_CHECKSIGVERIFY PUSH <pk2> OP_CHECKSIG`: two sites in a
/// row.
pub fn checksigverify_pair_leaf(first: &Key, second: &Key) -> Leaf {
    let builder = first.push(Builder::new()).push_opcode(OP_CHECKSIGVERIFY);
    let script = second.push(builder).push_opcode(OP_CHECKSIG).into_script();
    Leaf::tapscript(script)
}

/// The signature element for a site of `key` in `leaf`, spent by `tx`'s
/// input `index` under `hash_type` with `annex` (if any) in the witness:
/// the BIP 342 sighash over `prevouts`, signed, with the hash-type byte
/// the rules want after it.
pub fn sign(
    key: &Key,
    tx: &Transaction,
    index: usize,
    prevouts: &Prevouts<'_, TxOut>,
    leaf: &Leaf,
    annex: Option<&[u8]>,
    hash_type: TapSighashType,
) -> anyhow::Result<Vec<u8>> {
    let annex = annex.map(Annex::new).transpose()?;
    let leaf_hash = tap_leaf_hash(leaf.version, &leaf.script);
    let sighash = SighashCache::new(tx).taproot_signature_hash(
        index,
        prevouts,
        annex,
        Some((leaf_hash, 0xffff_ffff)),
        hash_type,
    )?;
    let signature = pq::sign(
        key.scheme(),
        &key.keypair.secret_key,
        sighash.as_byte_array(),
    )
    .map_err(|err| anyhow::anyhow!("signing with {}: {err}", key.scheme()))?;
    Ok(append_sighash(signature, hash_type))
}

/// A P2QH witness: `signatures` (one per site, in script order), the leaf,
/// its control block, and the annex if any.
pub fn witness(
    signatures: Vec<Vec<u8>>,
    leaf: &Leaf,
    control_block: Vec<u8>,
    annex: Option<&[u8]>,
) -> Witness {
    let mut witness = Witness::new();
    for signature in signatures {
        witness.push(signature);
    }
    witness.push(leaf.script.as_bytes());
    witness.push(control_block);
    if let Some(annex) = annex {
        witness.push(annex);
    }
    witness
}
