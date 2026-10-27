//! Structural validation of P2QH `scriptPubKey` outputs.

use bitcoin::Script;
use thiserror::Error;

/// The leaf version of a P2QH tapscript leaf (BIP 360: the same 0xc0 as
/// BIP 342). Only a leaf of this version is executed; any other version
/// succeeds without execution.
pub const P2QH_LEAF_VERSION: u8 = 0xc0;

#[derive(Debug, Eq, Error, PartialEq)]
pub enum P2qhOutputError {
    #[error("script is not a P2QH output (expected witness v2 program)")]
    NotP2qh,
}

/// Returns true if `script` is a BIP 360 P2QH `scriptPubKey` (witness version 2).
#[must_use]
pub fn is_p2qh_script(script: &Script) -> bool {
    let bytes = script.as_bytes();
    bytes.len() == 34 && bytes[0] == 0x52 && bytes[1] == 0x20
}

/// The 32-byte merkle root a P2QH `scriptPubKey` commits to.
pub fn validate_p2qh_output(script: &Script) -> Result<[u8; 32], P2qhOutputError> {
    if !is_p2qh_script(script) {
        return Err(P2qhOutputError::NotP2qh);
    }
    // OP_2 (0x52) + OP_PUSHBYTES_32 (0x20) + 32-byte merkle root
    let merkle_root: [u8; 32] = script.as_bytes()[2..34]
        .try_into()
        .expect("`is_p2qh_script` checked the length");
    Ok(merkle_root)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_merkle_root() {
        let root = [0xAB; 32];
        let mut bytes = vec![0x52, 0x20];
        bytes.extend_from_slice(&root);
        let script = bitcoin::ScriptBuf::from_bytes(bytes);
        let extracted = validate_p2qh_output(script.as_script()).unwrap();
        assert_eq!(extracted, root);
    }

    #[test]
    fn non_p2qh_script_rejected() {
        let script = bitcoin::ScriptBuf::from_bytes(vec![0x00, 0x14]);
        assert!(matches!(
            validate_p2qh_output(script.as_script()),
            Err(P2qhOutputError::NotP2qh)
        ));
    }
}
