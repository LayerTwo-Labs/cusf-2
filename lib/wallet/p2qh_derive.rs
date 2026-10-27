//! Deterministic P2QH and vault key material from the wallet seed.
//!
//! The wallet derives one 32-byte root from its BIP39 seed and every P2QH key
//! and vault Key #1 is HKDF-SHA512 of that root, so the 12-word mnemonic
//! reproduces every key:
//!
//! ```text
//! root         = HMAC-SHA512(key = "bip360p/p2qh/root/<coin type>", msg = BIP39 seed)[..32]
//! PRK          = HMAC-SHA512(key = "bip360p/p2qh", msg = root)
//! OKM(info, L) = RFC 5869 expand
//! info         = scheme label || index (u32 LE)
//! P2QH key     = OKM(info, 128)
//! vault Key #1 = OKM("vault" || index, 32)
//! tapscript key = OKM("tapscript" || index, 32)
//! ```
//!
//! `<coin type>` is the SLIP-44 coin type (0 on mainnet, 1 elsewhere), so
//! test coins and mainnet coins never share keys. No elliptic-curve step
//! anywhere: the chain from seed to post-quantum key is hash-only, and no
//! xpub-style public derivation exists (BIP 360 notes that xpubs leak
//! quantum-vulnerable keys). The root is held in memory only; the key store
//! persists a fingerprint of it, never the root.

pub use bdk_wallet::bip39::Mnemonic;
use bitcoin::hashes::{Hash as _, HashEngine as _, hmac::HmacEngine, sha256, sha512};

use crate::{
    validator::pqc::signer::ENTROPY_LEN,
    wallet::{p2qh_store::P2qhScheme, slip44_coin_type},
};

const SALT: &[u8] = b"bip360p/p2qh";

/// The wallet-derived root every P2QH key comes from.
pub type Root = [u8; 32];

/// The P2QH root for `mnemonic` on `network`: a keyed hash of the BIP39 seed
/// (empty passphrase, the same seed the BIP84 descriptors come from).
#[must_use]
pub fn root_from_mnemonic(mnemonic: &Mnemonic, network: bitcoin::Network) -> Root {
    let seed = mnemonic.to_seed("");
    let key = format!("bip360p/p2qh/root/{}", slip44_coin_type(network));
    let mac = hmac_sha512(key.as_bytes(), &seed);
    <[u8; 32]>::try_from(&mac[..32]).expect("32 of 64 bytes")
}

/// A public identifier of `root`, stored in the key store so a different seed
/// restored into an old data dir is detected. Reveals nothing about the root.
#[must_use]
pub(crate) fn root_fingerprint(root: &Root) -> String {
    let mut engine = sha256::Hash::engine();
    engine.input(b"bip360p/p2qh/fingerprint");
    engine.input(root);
    hex::encode(sha256::Hash::from_engine(engine).to_byte_array())
}

fn hmac_sha512(key: &[u8], msg: &[u8]) -> [u8; 64] {
    let mut engine = HmacEngine::<sha512::Hash>::new(key);
    engine.input(msg);
    bitcoin::hashes::Hmac::<sha512::Hash>::from_engine(engine).to_byte_array()
}

/// RFC 5869 HKDF-SHA512.
pub fn hkdf_sha512(ikm: &[u8], salt: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let prk = hmac_sha512(salt, ikm);
    let mut okm = Vec::with_capacity(len);
    let mut previous: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while okm.len() < len {
        let mut msg = previous.clone();
        msg.extend_from_slice(info);
        msg.push(counter);
        let block = hmac_sha512(&prk, &msg);
        okm.extend_from_slice(&block);
        previous = block.to_vec();
        counter += 1;
    }
    okm.truncate(len);
    okm
}

fn info(scheme: P2qhScheme, index: u32) -> Vec<u8> {
    let mut info = scheme.label().as_bytes().to_vec();
    info.extend_from_slice(&index.to_le_bytes());
    info
}

/// Key entropy for `scheme` at `index`: the [`ENTROPY_LEN`] bytes the signer
/// generates the key from.
pub fn derive_entropy(root: &Root, scheme: P2qhScheme, index: u32) -> Vec<u8> {
    hkdf_sha512(root, SALT, &info(scheme, index), ENTROPY_LEN)
}

/// Vault Key #1 secret for the `index`-th vault.
pub fn derive_vault_secret(root: &Root, index: u32) -> [u8; 32] {
    derive_secret32(root, b"vault", index)
}

/// The `index`-th Schnorr key a wallet-built tapscript leaf may require
/// (`NewTapscriptKey`).
pub fn derive_tapscript_secret(root: &Root, index: u32) -> [u8; 32] {
    derive_secret32(root, b"tapscript", index)
}

fn derive_secret32(root: &Root, label: &[u8], index: u32) -> [u8; 32] {
    let mut info = label.to_vec();
    info.extend_from_slice(&index.to_le_bytes());
    let okm = hkdf_sha512(root, SALT, &info, 32);
    <[u8; 32]>::try_from(okm.as_slice()).expect("requested 32 bytes")
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: Root = [0x42; 32];

    #[test]
    fn hkdf_expand_chains_blocks() {
        let okm = hkdf_sha512(b"ikm", b"salt", b"info", 100);
        let prk = hmac_sha512(b"salt", b"ikm");
        let t1 = hmac_sha512(&prk, b"info\x01");
        let mut msg = t1.to_vec();
        msg.extend_from_slice(b"info\x02");
        let t2 = hmac_sha512(&prk, &msg);
        let mut expected = t1.to_vec();
        expected.extend_from_slice(&t2);
        expected.truncate(100);
        assert_eq!(okm, expected);
    }

    #[test]
    fn entropy_is_128_bytes_for_every_scheme() {
        for scheme in P2qhScheme::ALL {
            assert_eq!(derive_entropy(&ROOT, scheme, 0).len(), 128);
        }
    }

    #[test]
    fn deterministic_and_distinct() {
        let a = derive_entropy(&ROOT, P2qhScheme::MlDsa44, 3);
        assert_eq!(a, derive_entropy(&ROOT, P2qhScheme::MlDsa44, 3));
        assert_ne!(a, derive_entropy(&ROOT, P2qhScheme::MlDsa44, 4));
        assert_ne!(a, derive_entropy(&ROOT, P2qhScheme::SlhDsaSha2_128s, 3));
        assert_ne!(a, derive_entropy(&ROOT, P2qhScheme::MlDsa65, 3));
        assert_ne!(a, derive_entropy(&[0x43; 32], P2qhScheme::MlDsa44, 3));
        assert_ne!(derive_vault_secret(&ROOT, 0), derive_vault_secret(&ROOT, 1));
        assert_ne!(
            derive_tapscript_secret(&ROOT, 0),
            derive_tapscript_secret(&ROOT, 1)
        );
        assert_ne!(
            derive_tapscript_secret(&ROOT, 0),
            derive_vault_secret(&ROOT, 0)
        );
    }

    /// Known answers for the seed → root step, cross-checked against an
    /// independent HMAC-SHA512 implementation. A change here breaks recovery
    /// of existing coins.
    #[test]
    fn root_known_answer() {
        let mnemonic = Mnemonic::parse(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        )
        .unwrap();
        let regtest = root_from_mnemonic(&mnemonic, bitcoin::Network::Regtest);
        let mainnet = root_from_mnemonic(&mnemonic, bitcoin::Network::Bitcoin);
        assert_eq!(
            hex::encode(regtest),
            "222f5956ed6a486f0a4b7f5cf8fcb8bc7ab9432129deee46e4ae7a178b616d29"
        );
        assert_eq!(
            hex::encode(mainnet),
            "22425b66a0d966c228d9a71c53207f3c34ff5ec56885e193bcca6b444acd5dd6"
        );
        assert_eq!(
            root_from_mnemonic(&mnemonic, bitcoin::Network::Signet),
            regtest
        );
        assert_eq!(
            root_fingerprint(&regtest),
            "dcd0bf5c55a405d2f93f43e62581b99c8d5b3964f660ae3eadd503d65d413089"
        );
    }

    /// Known answers: a change here breaks recovery of existing coins.
    #[test]
    fn known_answer() {
        assert_eq!(
            hex::encode(&derive_entropy(&ROOT, P2qhScheme::MlDsa44, 1)[..16]),
            "3fe08afb41d774e740daadb9c9381530"
        );
        assert_eq!(
            hex::encode(&derive_entropy(&ROOT, P2qhScheme::SlhDsaSha2_192s, 0)[..16]),
            "6ffdf8b4f03ffc0547a7ba3bcd191599"
        );
        assert_eq!(
            hex::encode(derive_vault_secret(&ROOT, 7)),
            "a12d191caab5ec80ddb32e5af90e22417208508eaca408b1ad4cd43decf73ac3"
        );
        assert_eq!(
            hex::encode(derive_tapscript_secret(&ROOT, 7)),
            hex::encode(hkdf_sha512(&ROOT, SALT, b"tapscript\x07\x00\x00\x00", 32))
        );
    }
}
