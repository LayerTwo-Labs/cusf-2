//! P2QH merkle path verification via control blocks (BIP 360 draft 0.12.1).
//!
//! ```text
//! control_block = c || (32 * m merkle-path nodes), 0 <= m <= 128
//! ```
//!
//! `c & 0xfe` is the leaf version (0xc0 for tapscript) and the low bit of `c`
//! must be set: a P2QH output has no internal key, so there is no parity to
//! carry. A single-leaf tree (m = 0) is exactly the one control byte.

use bitcoin::{
    Script,
    consensus::Encodable as _,
    hashes::Hash as _,
    taproot::{
        TAPROOT_CONTROL_MAX_NODE_COUNT, TAPROOT_CONTROL_NODE_SIZE, TAPROOT_LEAF_MASK, TapLeafHash,
        TapNodeHash,
    },
};
use thiserror::Error;

#[derive(Debug, Eq, Error, PartialEq)]
pub enum MerkleError {
    #[error("invalid P2QH control block size")]
    InvalidControlBlockSize,
    #[error("invalid P2QH control byte (low bit must be set)")]
    InvalidControlByte,
    #[error("merkle root mismatch for leaf script")]
    MerkleRootMismatch,
}

/// A parsed P2QH control block.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ControlBlock<'a> {
    /// `c & 0xfe`: 0xc0 is tapscript; any other even value is a future leaf
    /// version whose spends succeed without execution.
    pub leaf_version: u8,
    /// The merkle path from the leaf to the root, 32 bytes per node.
    pub branch: &'a [u8],
}

impl ControlBlock<'_> {
    /// Number of merkle-path nodes (`m`). Zero means a single-leaf tree.
    #[must_use]
    pub fn node_count(&self) -> usize {
        self.branch.len() / TAPROOT_CONTROL_NODE_SIZE
    }
}

/// Parse a control block: one control byte with its low bit set, then
/// `32 * m` bytes of merkle path with `m <= 128`.
fn parse_control_block(bytes: &[u8]) -> Result<ControlBlock<'_>, MerkleError> {
    let Some((&control_byte, branch)) = bytes.split_first() else {
        return Err(MerkleError::InvalidControlBlockSize);
    };
    if control_byte & 1 == 0 {
        return Err(MerkleError::InvalidControlByte);
    }
    if !branch.len().is_multiple_of(TAPROOT_CONTROL_NODE_SIZE)
        || branch.len() / TAPROOT_CONTROL_NODE_SIZE > TAPROOT_CONTROL_MAX_NODE_COUNT
    {
        return Err(MerkleError::InvalidControlBlockSize);
    }
    Ok(ControlBlock {
        leaf_version: control_byte & TAPROOT_LEAF_MASK,
        branch,
    })
}

/// The BIP 341 TapLeaf hash of `script` under `leaf_version`, for any even
/// version byte (rust-bitcoin's `LeafVersion` refuses some values that the
/// consensus hash accepts, 0x50 among them).
#[must_use]
pub fn tap_leaf_hash(leaf_version: u8, script: &Script) -> TapLeafHash {
    let mut engine = TapLeafHash::engine();
    leaf_version
        .consensus_encode(&mut engine)
        .expect("engines don't error");
    script
        .consensus_encode(&mut engine)
        .expect("engines don't error");
    TapLeafHash::from_engine(engine)
}

/// Verify that `leaf_script` is committed to `merkle_root`: fold its leaf
/// hash up the merkle path in `control_block_bytes` and compare. Returns the
/// parsed control block and the leaf hash.
pub fn verify_merkle_path<'a>(
    leaf_script: &Script,
    merkle_root: [u8; 32],
    control_block_bytes: &'a [u8],
) -> Result<(ControlBlock<'a>, TapLeafHash), MerkleError> {
    let control = parse_control_block(control_block_bytes)?;
    let leaf_hash = tap_leaf_hash(control.leaf_version, leaf_script);
    let mut node = TapNodeHash::from(leaf_hash);
    for chunk in control.branch.chunks_exact(TAPROOT_CONTROL_NODE_SIZE) {
        let sibling = TapNodeHash::from_slice(chunk).expect("chunk is a node");
        node = TapNodeHash::from_node_hashes(node, sibling);
    }
    if node.to_byte_array() != merkle_root {
        return Err(MerkleError::MerkleRootMismatch);
    }
    Ok((control, leaf_hash))
}

#[cfg(test)]
mod tests {
    use bitcoin::ScriptBuf;

    use super::*;

    /// `PUSH32 <pk> OP_CHECKSIG`.
    fn sample_leaf_script() -> ScriptBuf {
        let mut b = vec![0x20];
        b.extend_from_slice(&[1u8; 32]);
        b.push(0xac);
        ScriptBuf::from_bytes(b)
    }

    fn leaf_only_root(leaf: &ScriptBuf) -> [u8; 32] {
        tap_leaf_hash(0xc0, leaf).to_byte_array()
    }

    /// Fold `leaf` with each of `siblings` in turn, as the control block would.
    fn root_with_siblings(leaf_version: u8, leaf: &ScriptBuf, siblings: &[[u8; 32]]) -> [u8; 32] {
        let mut node = TapNodeHash::from(tap_leaf_hash(leaf_version, leaf));
        for sibling in siblings {
            node = TapNodeHash::from_node_hashes(node, TapNodeHash::from_byte_array(*sibling));
        }
        node.to_byte_array()
    }

    fn control(control_byte: u8, siblings: &[[u8; 32]]) -> Vec<u8> {
        let mut bytes = vec![control_byte];
        for sibling in siblings {
            bytes.extend_from_slice(sibling);
        }
        bytes
    }

    #[test]
    fn rejects_empty_control_block() {
        let script = bitcoin::Script::from_bytes(&[0x20; 33]);
        assert!(matches!(
            verify_merkle_path(script, [0u8; 32], &[]),
            Err(MerkleError::InvalidControlBlockSize)
        ));
    }

    #[test]
    fn rejects_control_byte_without_low_bit() {
        let leaf = sample_leaf_script();
        let root = leaf_only_root(&leaf);
        assert!(matches!(
            verify_merkle_path(leaf.as_script(), root, &[0xc0]),
            Err(MerkleError::InvalidControlByte)
        ));
    }

    #[test]
    fn single_leaf_control_is_one_byte_c1() {
        let leaf = sample_leaf_script();
        let root = leaf_only_root(&leaf);
        let (control, _) = verify_merkle_path(leaf.as_script(), root, &[0xc1]).unwrap();
        assert_eq!(control.leaf_version, 0xc0);
        assert_eq!(control.node_count(), 0);
    }

    /// The leaf version comes from the control byte and goes into the leaf
    /// hash, including values `LeafVersion::from_consensus` refuses.
    #[test]
    fn other_leaf_versions_hash_under_their_own_version() {
        let leaf = sample_leaf_script();
        for (control_byte, leaf_version) in [(0xc3u8, 0xc2u8), (0x51, 0x50), (0xff, 0xfe)] {
            let root = root_with_siblings(leaf_version, &leaf, &[[0xab; 32]]);
            let control_bytes = control(control_byte, &[[0xab; 32]]);
            let (control, _) = verify_merkle_path(leaf.as_script(), root, &control_bytes).unwrap();
            assert_eq!(control.leaf_version, leaf_version);
            // The tapscript-version root does not match this spend.
            let tapscript_root = root_with_siblings(0xc0, &leaf, &[[0xab; 32]]);
            assert!(matches!(
                verify_merkle_path(leaf.as_script(), tapscript_root, &control_bytes),
                Err(MerkleError::MerkleRootMismatch)
            ));
        }
    }

    #[test]
    fn a_sibling_is_folded_not_stripped() {
        // A 33-byte control block is depth one, whatever the sibling's bytes
        // (an all-zero sibling included).
        let leaf = sample_leaf_script();
        for sibling in [[0xab; 32], [0u8; 32]] {
            let root = root_with_siblings(0xc0, &leaf, &[sibling]);
            let control_bytes = control(0xc1, &[sibling]);
            assert_eq!(
                verify_merkle_path(leaf.as_script(), root, &control_bytes)
                    .unwrap()
                    .0
                    .node_count(),
                1
            );
            assert!(matches!(
                verify_merkle_path(leaf.as_script(), leaf_only_root(&leaf), &control_bytes),
                Err(MerkleError::MerkleRootMismatch)
            ));
        }
    }

    #[test]
    fn two_nodes_fold_in_order() {
        let leaf = sample_leaf_script();
        let siblings = [[0x11; 32], [0x22; 32]];
        let root = root_with_siblings(0xc0, &leaf, &siblings);
        assert!(verify_merkle_path(leaf.as_script(), root, &control(0xc1, &siblings)).is_ok());
    }

    #[test]
    fn rejects_non_multiple_of_32_branch_len() {
        let leaf = sample_leaf_script();
        let mut bad = vec![0xc1];
        bad.extend_from_slice(&[0u8; 16]);
        assert!(matches!(
            verify_merkle_path(leaf.as_script(), leaf_only_root(&leaf), &bad),
            Err(MerkleError::InvalidControlBlockSize)
        ));
    }

    #[test]
    fn merkle_path_is_capped_at_128_nodes() {
        let leaf = sample_leaf_script();
        let siblings: Vec<[u8; 32]> = (0..129u8).map(|i| [i; 32]).collect();
        let root = root_with_siblings(0xc0, &leaf, &siblings[..128]);
        assert!(
            verify_merkle_path(leaf.as_script(), root, &control(0xc1, &siblings[..128])).is_ok()
        );
        assert!(matches!(
            verify_merkle_path(leaf.as_script(), root, &control(0xc1, &siblings)),
            Err(MerkleError::InvalidControlBlockSize)
        ));
    }
}
