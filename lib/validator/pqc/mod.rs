//! BIP 360 P2QH and post-quantum signature validation.
//!
//! The P2QH rule group: witness-v2 outputs, their Merkle commitments, and the
//! post-quantum signature leaves that spend them. Orchestrated per block and
//! per transaction, beside the tapscript opcode rules, by
//! [`crate::validator::rules`].

#[cfg(test)]
mod bip360_vectors;
pub mod leaf_script;
pub mod limits;
pub mod merkle;
pub mod p2qh_output;
pub mod p2qh_utxo;
pub mod pq;
pub mod schemes;
pub mod signer;
pub mod spend;
