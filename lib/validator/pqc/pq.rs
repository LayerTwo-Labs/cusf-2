//! The post-quantum signature schemes behind P2QH leaves, in pure Rust.
//!
//! ML-DSA (FIPS 204) comes from `libcrux-ml-dsa`, SLH-DSA (FIPS 205) from
//! RustCrypto's `slh-dsa`. Both run in their pure (non-prehash) mode with an
//! empty context string; the message is the 32-byte BIP 342 sighash. Key
//! generation and signing are deterministic: a key pair is a function of the
//! wallet's derived entropy, and a message always yields the same signature.
//!
//! Every scheme has its own public key and signature lengths, which is how a
//! leaf's `OP_CHECKSIG` tells them apart (see `schemes`).

use libcrux_ml_dsa::{ml_dsa_44, ml_dsa_65, ml_dsa_87};
use serde::{Deserialize, Serialize};
use slh_dsa::{Sha2_128s, Sha2_192s, Shake256s, Signature, SigningKey, VerifyingKey};
use thiserror::Error;
use zeroize::Zeroizing;

/// A post-quantum signature scheme a P2QH leaf can require. Three
/// lattice-based and three hash-based, at NIST security categories 1 to 5,
/// so that each category from 3 up has one of each family: a lattice
/// scheme's security and a hash-based one's rest on different assumptions.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum PqScheme {
    /// ML-DSA-44 (Dilithium 2), FIPS 204, category 2.
    #[serde(rename = "mldsa44")]
    MlDsa44,
    /// ML-DSA-65 (Dilithium 3), FIPS 204, category 3.
    #[serde(rename = "mldsa65")]
    MlDsa65,
    /// ML-DSA-87 (Dilithium 5), FIPS 204, category 5.
    #[serde(rename = "mldsa87")]
    MlDsa87,
    /// SLH-DSA-SHA2-128s (SPHINCS+ SHA-256, small), FIPS 205, category 1.
    #[serde(rename = "slh128s")]
    SlhDsaSha2_128s,
    /// SLH-DSA-SHA2-192s (SPHINCS+ SHA-256, small), FIPS 205, category 3.
    #[serde(rename = "slh192s")]
    SlhDsaSha2_192s,
    /// SLH-DSA-SHAKE-256s (SPHINCS+ SHAKE256, small), FIPS 205, category 5.
    #[serde(rename = "slh256s")]
    SlhDsaShake256s,
}

impl PqScheme {
    pub const ALL: [PqScheme; 6] = [
        PqScheme::MlDsa44,
        PqScheme::MlDsa65,
        PqScheme::MlDsa87,
        PqScheme::SlhDsaSha2_128s,
        PqScheme::SlhDsaSha2_192s,
        PqScheme::SlhDsaShake256s,
    ];

    /// The scheme's standard name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
            Self::SlhDsaSha2_128s => "SLH-DSA-SHA2-128s",
            Self::SlhDsaSha2_192s => "SLH-DSA-SHA2-192s",
            Self::SlhDsaShake256s => "SLH-DSA-SHAKE-256s",
        }
    }

    /// The short label used in key derivation and as the serialized name.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::MlDsa44 => "mldsa44",
            Self::MlDsa65 => "mldsa65",
            Self::MlDsa87 => "mldsa87",
            Self::SlhDsaSha2_128s => "slh128s",
            Self::SlhDsaSha2_192s => "slh192s",
            Self::SlhDsaShake256s => "slh256s",
        }
    }

    /// Public key length in bytes.
    #[must_use]
    pub const fn pubkey_len(self) -> usize {
        match self {
            Self::MlDsa44 => ml_dsa_44::MLDSA44VerificationKey::len(),
            Self::MlDsa65 => ml_dsa_65::MLDSA65VerificationKey::len(),
            Self::MlDsa87 => ml_dsa_87::MLDSA87VerificationKey::len(),
            Self::SlhDsaSha2_128s => 32,
            Self::SlhDsaSha2_192s => 48,
            Self::SlhDsaShake256s => 64,
        }
    }

    /// Signature length in bytes, without a trailing sighash byte.
    #[must_use]
    pub const fn sig_len(self) -> usize {
        match self {
            Self::MlDsa44 => ml_dsa_44::MLDSA44Signature::len(),
            Self::MlDsa65 => ml_dsa_65::MLDSA65Signature::len(),
            Self::MlDsa87 => ml_dsa_87::MLDSA87Signature::len(),
            Self::SlhDsaSha2_128s => 7856,
            Self::SlhDsaSha2_192s => 16224,
            Self::SlhDsaShake256s => 29792,
        }
    }

    /// Bytes of entropy a key pair derives from: ML-DSA's 32-byte seed, or
    /// SLH-DSA's three n-byte seeds (`SK.seed`, `SK.prf`, `PK.seed`).
    #[must_use]
    pub const fn seed_len(self) -> usize {
        match self {
            Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87 => 32,
            Self::SlhDsaSha2_128s => 3 * 16,
            Self::SlhDsaSha2_192s => 3 * 24,
            Self::SlhDsaShake256s => 3 * 32,
        }
    }

    /// The scheme whose signatures are `len` bytes long, if any.
    #[must_use]
    pub fn from_sig_len(len: usize) -> Option<Self> {
        Self::ALL.into_iter().find(|scheme| scheme.sig_len() == len)
    }
}

impl std::fmt::Display for PqScheme {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

#[derive(Debug, Eq, Error, PartialEq)]
pub enum PqError {
    #[error("{scheme} needs at least {needed} bytes of entropy, got {got}")]
    ShortEntropy {
        scheme: PqScheme,
        needed: usize,
        got: usize,
    },
    #[error("malformed {0} secret key")]
    MalformedSecretKey(PqScheme),
    #[error("{0} signing failed")]
    Signing(PqScheme),
}

/// A key pair derived from entropy. The secret key is wiped on drop.
pub struct PqKeyPair {
    pub scheme: PqScheme,
    pub secret_key: Zeroizing<Vec<u8>>,
    pub public_key: Vec<u8>,
}

/// Derive `scheme`'s key pair from the first [`PqScheme::seed_len`] bytes of
/// `entropy`.
pub fn keypair_from_entropy(scheme: PqScheme, entropy: &[u8]) -> Result<PqKeyPair, PqError> {
    let needed = scheme.seed_len();
    if entropy.len() < needed {
        return Err(PqError::ShortEntropy {
            scheme,
            needed,
            got: entropy.len(),
        });
    }
    let (secret_key, public_key) = match scheme {
        PqScheme::MlDsa44 => {
            let keypair = ml_dsa_44::generate_key_pair(seed32(entropy));
            (
                keypair.signing_key.as_slice().to_vec(),
                keypair.verification_key.as_slice().to_vec(),
            )
        }
        PqScheme::MlDsa65 => {
            let keypair = ml_dsa_65::generate_key_pair(seed32(entropy));
            (
                keypair.signing_key.as_slice().to_vec(),
                keypair.verification_key.as_slice().to_vec(),
            )
        }
        PqScheme::MlDsa87 => {
            let keypair = ml_dsa_87::generate_key_pair(seed32(entropy));
            (
                keypair.signing_key.as_slice().to_vec(),
                keypair.verification_key.as_slice().to_vec(),
            )
        }
        PqScheme::SlhDsaSha2_128s => slh_keypair::<Sha2_128s>(entropy, 16),
        PqScheme::SlhDsaSha2_192s => slh_keypair::<Sha2_192s>(entropy, 24),
        PqScheme::SlhDsaShake256s => slh_keypair::<Shake256s>(entropy, 32),
    };
    Ok(PqKeyPair {
        scheme,
        secret_key: Zeroizing::new(secret_key),
        public_key,
    })
}

fn seed32(entropy: &[u8]) -> [u8; 32] {
    entropy[..32].try_into().expect("length checked")
}

fn slh_keypair<P>(entropy: &[u8], n: usize) -> (Vec<u8>, Vec<u8>)
where
    P: slh_dsa::ParameterSet + slh_dsa::VerifyingKeyLen,
{
    let signing_key = SigningKey::<P>::slh_keygen_internal(
        &entropy[..n],
        &entropy[n..2 * n],
        &entropy[2 * n..3 * n],
    );
    let verifying_key: &VerifyingKey<P> = signing_key.as_ref();
    (signing_key.to_vec(), verifying_key.to_vec())
}

/// Sign `message` with `secret_key` (deterministic, empty context).
pub fn sign(scheme: PqScheme, secret_key: &[u8], message: &[u8]) -> Result<Vec<u8>, PqError> {
    let malformed = || PqError::MalformedSecretKey(scheme);
    let failed = |_| PqError::Signing(scheme);
    match scheme {
        PqScheme::MlDsa44 => {
            let key =
                ml_dsa_44::MLDSA44SigningKey::new(secret_key.try_into().map_err(|_| malformed())?);
            // Zero randomness is the FIPS 204 deterministic variant.
            let signature = ml_dsa_44::sign(&key, message, &[], [0u8; 32]).map_err(failed)?;
            Ok(signature.as_slice().to_vec())
        }
        PqScheme::MlDsa65 => {
            let key =
                ml_dsa_65::MLDSA65SigningKey::new(secret_key.try_into().map_err(|_| malformed())?);
            let signature = ml_dsa_65::sign(&key, message, &[], [0u8; 32]).map_err(failed)?;
            Ok(signature.as_slice().to_vec())
        }
        PqScheme::MlDsa87 => {
            let key =
                ml_dsa_87::MLDSA87SigningKey::new(secret_key.try_into().map_err(|_| malformed())?);
            let signature = ml_dsa_87::sign(&key, message, &[], [0u8; 32]).map_err(failed)?;
            Ok(signature.as_slice().to_vec())
        }
        PqScheme::SlhDsaSha2_128s => {
            slh_sign::<Sha2_128s>(secret_key, message).ok_or(PqError::Signing(scheme))
        }
        PqScheme::SlhDsaSha2_192s => {
            slh_sign::<Sha2_192s>(secret_key, message).ok_or(PqError::Signing(scheme))
        }
        PqScheme::SlhDsaShake256s => {
            slh_sign::<Shake256s>(secret_key, message).ok_or(PqError::Signing(scheme))
        }
    }
}

fn slh_sign<P: slh_dsa::ParameterSet>(secret_key: &[u8], message: &[u8]) -> Option<Vec<u8>> {
    let signing_key = SigningKey::<P>::try_from(secret_key).ok()?;
    // No extra randomness is the FIPS 205 deterministic variant.
    let signature = signing_key.try_sign_with_context(message, &[], None).ok()?;
    Some(signature.to_vec())
}

/// Whether `signature` is `scheme`'s valid signature of `message` under
/// `public_key` and `context`. A malformed key or signature verifies as false.
#[must_use]
pub fn verify_with_context(
    scheme: PqScheme,
    public_key: &[u8],
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> bool {
    match scheme {
        PqScheme::MlDsa44 => {
            let (Ok(public_key), Ok(signature)) = (public_key.try_into(), signature.try_into())
            else {
                return false;
            };
            ml_dsa_44::verify(
                &ml_dsa_44::MLDSA44VerificationKey::new(public_key),
                message,
                context,
                &ml_dsa_44::MLDSA44Signature::new(signature),
            )
            .is_ok()
        }
        PqScheme::MlDsa65 => {
            let (Ok(public_key), Ok(signature)) = (public_key.try_into(), signature.try_into())
            else {
                return false;
            };
            ml_dsa_65::verify(
                &ml_dsa_65::MLDSA65VerificationKey::new(public_key),
                message,
                context,
                &ml_dsa_65::MLDSA65Signature::new(signature),
            )
            .is_ok()
        }
        PqScheme::MlDsa87 => {
            let (Ok(public_key), Ok(signature)) = (public_key.try_into(), signature.try_into())
            else {
                return false;
            };
            ml_dsa_87::verify(
                &ml_dsa_87::MLDSA87VerificationKey::new(public_key),
                message,
                context,
                &ml_dsa_87::MLDSA87Signature::new(signature),
            )
            .is_ok()
        }
        PqScheme::SlhDsaSha2_128s => {
            slh_verify::<Sha2_128s>(public_key, message, context, signature)
        }
        PqScheme::SlhDsaSha2_192s => {
            slh_verify::<Sha2_192s>(public_key, message, context, signature)
        }
        PqScheme::SlhDsaShake256s => {
            slh_verify::<Shake256s>(public_key, message, context, signature)
        }
    }
}

fn slh_verify<P>(public_key: &[u8], message: &[u8], context: &[u8], signature: &[u8]) -> bool
where
    P: slh_dsa::ParameterSet + slh_dsa::VerifyingKeyLen,
{
    let (Ok(verifying_key), Ok(signature)) = (
        VerifyingKey::<P>::try_from(public_key),
        Signature::<P>::try_from(signature),
    ) else {
        return false;
    };
    verifying_key
        .try_verify_with_context(message, context, &signature)
        .is_ok()
}

/// [`verify_with_context`] with the empty context P2QH leaves use.
#[must_use]
pub fn verify(scheme: PqScheme, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    verify_with_context(scheme, public_key, message, &[], signature)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    #[test]
    fn sizes_are_distinct_so_length_selects_the_scheme() {
        for (i, a) in PqScheme::ALL.iter().enumerate() {
            for b in &PqScheme::ALL[i + 1..] {
                assert_ne!(a.sig_len(), b.sig_len());
                assert_ne!(a.pubkey_len(), b.pubkey_len());
            }
            assert_eq!(PqScheme::from_sig_len(a.sig_len()), Some(*a));
        }
        assert_eq!(PqScheme::from_sig_len(64), None);
    }

    #[test]
    fn labels_are_the_serde_names() {
        for scheme in PqScheme::ALL {
            let json = serde_json::to_string(&scheme).unwrap();
            assert_eq!(json, format!("\"{}\"", scheme.label()));
            assert_eq!(serde_json::from_str::<PqScheme>(&json).unwrap(), scheme);
        }
    }

    #[test]
    fn keypair_sign_verify_roundtrip_is_deterministic() {
        for scheme in PqScheme::ALL {
            let keypair = keypair_from_entropy(scheme, &[0x42; 128]).unwrap();
            assert_eq!(keypair.public_key.len(), scheme.pubkey_len());
            let again = keypair_from_entropy(scheme, &[0x42; 128]).unwrap();
            assert_eq!(again.public_key, keypair.public_key);
            assert_ne!(
                keypair_from_entropy(scheme, &[0x43; 128])
                    .unwrap()
                    .public_key,
                keypair.public_key
            );

            let message = [0x5a; 32];
            let signature = sign(scheme, &keypair.secret_key, &message).unwrap();
            assert_eq!(signature.len(), scheme.sig_len());
            assert_eq!(
                sign(scheme, &keypair.secret_key, &message).unwrap(),
                signature
            );
            assert!(verify(scheme, &keypair.public_key, &message, &signature));
            assert!(!verify(
                scheme,
                &keypair.public_key,
                &[0x5b; 32],
                &signature
            ));
            let mut tampered = signature.clone();
            tampered[0] ^= 1;
            assert!(!verify(scheme, &keypair.public_key, &message, &tampered));
            assert!(!verify(
                scheme,
                &keypair.public_key[1..],
                &message,
                &signature
            ));
            assert!(!verify(
                scheme,
                &keypair.public_key,
                &message,
                &signature[1..]
            ));
        }
    }

    #[test]
    fn short_entropy_is_refused() {
        for scheme in PqScheme::ALL {
            assert!(matches!(
                keypair_from_entropy(scheme, &[0u8; 8]),
                Err(PqError::ShortEntropy { .. })
            ));
        }
    }

    #[derive(serde::Deserialize)]
    struct Fixture {
        cases: Vec<Case>,
    }

    #[derive(serde::Deserialize)]
    struct Case {
        parameter_set: String,
        tc_id: u32,
        pk: String,
        message: String,
        context: String,
        signature: String,
        test_passed: bool,
        reason: String,
    }

    #[derive(serde::Deserialize)]
    struct SigGenFixture {
        cases: Vec<SigGenCase>,
    }

    #[derive(serde::Deserialize)]
    struct SigGenCase {
        parameter_set: String,
        tc_id: u32,
        sk: String,
        pk: String,
        message: String,
        signature: String,
    }

    /// NIST ACVP deterministic signature-generation vectors over an empty
    /// context (FIPS 204 / FIPS 205, pure mode, external interface), the mode
    /// P2QH signs in, extracted by `scripts/extract_acvp_sigver.py --siggen`.
    /// The signer must reproduce NIST's signature byte for byte.
    #[test]
    fn acvp_siggen_deterministic_empty_context_vectors() {
        let fixture: SigGenFixture =
            serde_json::from_str(include_str!("vectors/acvp_siggen_pure.json")).unwrap();
        let mut seen: HashMap<PqScheme, usize> = HashMap::new();
        for case in &fixture.cases {
            let scheme = PqScheme::ALL
                .into_iter()
                .find(|scheme| scheme.name() == case.parameter_set)
                .unwrap_or_else(|| panic!("unknown parameter set {}", case.parameter_set));
            let message = hex::decode(&case.message).unwrap();
            let signature = sign(scheme, &hex::decode(&case.sk).unwrap(), &message).unwrap();
            assert!(
                signature == hex::decode(&case.signature).unwrap(),
                "{} tcId {}: signature differs from NIST's",
                case.parameter_set,
                case.tc_id
            );
            assert!(verify(
                scheme,
                &hex::decode(&case.pk).unwrap(),
                &message,
                &signature
            ));
            *seen.entry(scheme).or_default() += 1;
        }
        for scheme in PqScheme::ALL {
            assert!(
                seen.get(&scheme).is_some_and(|n| *n > 0),
                "no {scheme} vector"
            );
        }
    }

    /// NIST ACVP signature-verification vectors (FIPS 204 / FIPS 205, pure
    /// mode, external interface), extracted by `scripts/extract_acvp_sigver.py`.
    /// The verifier is consensus-critical: every case must agree with NIST.
    #[test]
    fn acvp_sigver_pure_vectors() {
        let fixture: Fixture =
            serde_json::from_str(include_str!("vectors/acvp_sigver_pure.json")).unwrap();
        let mut seen: HashMap<PqScheme, (usize, usize)> = HashMap::new();
        for case in &fixture.cases {
            let scheme = PqScheme::ALL
                .into_iter()
                .find(|scheme| scheme.name() == case.parameter_set)
                .unwrap_or_else(|| panic!("unknown parameter set {}", case.parameter_set));
            let verified = verify_with_context(
                scheme,
                &hex::decode(&case.pk).unwrap(),
                &hex::decode(&case.message).unwrap(),
                &hex::decode(&case.context).unwrap(),
                &hex::decode(&case.signature).unwrap(),
            );
            assert_eq!(
                verified, case.test_passed,
                "{} tcId {}: {}",
                case.parameter_set, case.tc_id, case.reason
            );
            let counts = seen.entry(scheme).or_default();
            if case.test_passed {
                counts.0 += 1;
            } else {
                counts.1 += 1;
            }
        }
        for scheme in PqScheme::ALL {
            let (passed, failed) = seen.get(&scheme).copied().unwrap_or_default();
            assert!(
                passed > 0 && failed > 0,
                "{scheme} needs both valid and invalid vectors, saw {passed} / {failed}"
            );
        }
    }
}
