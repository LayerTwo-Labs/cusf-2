//! Size-gated signature scheme selection and verification.
//!
//! A P2QH leaf's `OP_CHECKSIG` is overloaded: the signature's length picks the
//! scheme (every [`PqScheme`] has a distinct one), and the public key pushed
//! before the opcode must have that scheme's length.

use std::{borrow::Borrow, cell::RefCell};

use bitcoin::{
    TapSighash, Transaction,
    hashes::Hash as _,
    sighash::{Annex, Prevouts, SighashCache, TapSighashType},
    taproot::TapLeafHash,
};
use thiserror::Error;

use super::pq::{self, PqScheme};

/// BIP 342 `codeseparator_position` when no `OP_CODESEPARATOR` ran.
const NO_CODESEPARATOR: u32 = 0xFFFF_FFFF;

#[derive(Debug, Eq, Error, PartialEq)]
pub enum SchemeError {
    #[error("invalid {0} signature")]
    InvalidSignature(PqScheme),
    #[error("pubkey size {pubkey_size} incompatible with signature scheme {scheme}")]
    PubkeySchemeMismatch {
        pubkey_size: usize,
        scheme: PqScheme,
    },
    #[error("failed to compute tapscript sighash: {0}")]
    Sighash(String),
    #[error("unrecognized signature size: {size} bytes")]
    UnrecognizedSize { size: usize },
}

/// The sighash type of a witness signature element: its trailing byte, or
/// [`TapSighashType::Default`] when bare. `Default` is not `All`: the two
/// commit to the same data but hash to different messages.
#[must_use]
pub fn parse_sighash_type(signature: &[u8]) -> TapSighashType {
    split_signature(signature).1
}

/// A witness signature element split into its body and hash type: a valid
/// trailing sighash byte after a canonical-length body is stripped, and
/// anything else is all body under [`TapSighashType::Default`]. BIP 341 makes
/// an explicit `0x00` invalid, so it stays in the body.
fn split_signature(signature: &[u8]) -> (&[u8], TapSighashType) {
    if let Some((&last, body)) = signature.split_last()
        && last != 0x00
        && PqScheme::from_sig_len(body.len()).is_some()
        && let Ok(sighash_type) = TapSighashType::from_consensus_u8(last)
    {
        return (body, sighash_type);
    }
    (signature, TapSighashType::Default)
}

/// The scheme whose signatures have the length of `body`, a signature
/// without its sighash byte.
fn scheme_of_body(body: &[u8]) -> Result<PqScheme, SchemeError> {
    let size = body.len();
    PqScheme::from_sig_len(size).ok_or(SchemeError::UnrecognizedSize { size })
}

/// Per-input tapscript verification context threaded through spend validation.
pub struct TapscriptVerifyContext<'a, 'tx, T: Borrow<bitcoin::TxOut> + 'a> {
    /// The transaction's sighash cache, shared by every signature in it.
    pub sighash: &'a RefCell<SighashCache<&'tx Transaction>>,
    pub input_index: usize,
    pub prevouts: &'a Prevouts<'a, T>,
    pub leaf_hash: TapLeafHash,
    /// The spend's annex, if any: it is committed by the sighash.
    pub annex: Option<&'a [u8]>,
}

/// Check that `pubkey_bytes` length is valid for `scheme`.
pub fn validate_pubkey_for_scheme(
    pubkey_bytes: &[u8],
    scheme: PqScheme,
) -> Result<(), SchemeError> {
    let size = pubkey_bytes.len();
    if size == scheme.pubkey_len() {
        Ok(())
    } else {
        Err(SchemeError::PubkeySchemeMismatch {
            pubkey_size: size,
            scheme,
        })
    }
}

/// The BIP 342 tapscript sighash of the input and leaf in `ctx` under
/// `sighash_type`: the message every signature at a site of that leaf signs.
pub(crate) fn tapscript_sighash<T: Borrow<bitcoin::TxOut>>(
    ctx: &TapscriptVerifyContext<'_, '_, T>,
    sighash_type: TapSighashType,
) -> Result<TapSighash, SchemeError> {
    let annex = match ctx.annex {
        Some(bytes) => {
            Some(Annex::new(bytes).map_err(|err| SchemeError::Sighash(err.to_string()))?)
        }
        None => None,
    };
    ctx.sighash
        .borrow_mut()
        .taproot_signature_hash(
            ctx.input_index,
            ctx.prevouts,
            annex,
            Some((ctx.leaf_hash, NO_CODESEPARATOR)),
            sighash_type,
        )
        .map_err(|err| SchemeError::Sighash(err.to_string()))
}

/// Verify an overloaded OP_CHECKSIG: the signature's length picks the scheme,
/// the pubkey must have that scheme's length, and the signature must verify
/// over the tapscript sighash of the leaf and input in `ctx`.
pub fn verify_overloaded_checksig<T: Borrow<bitcoin::TxOut>>(
    pubkey_bytes: &[u8],
    signature: &[u8],
    ctx: &TapscriptVerifyContext<'_, '_, T>,
) -> Result<(), SchemeError> {
    let (body, sighash_type) = split_signature(signature);
    let scheme = scheme_of_body(body)?;
    validate_pubkey_for_scheme(pubkey_bytes, scheme)?;
    let sighash = tapscript_sighash(ctx, sighash_type)?;

    if pq::verify(scheme, pubkey_bytes, sighash.as_byte_array(), body) {
        Ok(())
    } else {
        Err(SchemeError::InvalidSignature(scheme))
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::{
        Amount, ScriptBuf, Sequence, TxIn, TxOut, Witness,
        taproot::{LeafVersion, TapLeafHash},
    };

    use super::{
        super::signer::{append_sighash, build_checksig_leaf},
        *,
    };

    const SIG_LEN: usize = PqScheme::MlDsa44.sig_len();

    fn classify_signature(signature: &[u8]) -> Result<PqScheme, SchemeError> {
        scheme_of_body(split_signature(signature).0)
    }

    #[test]
    fn classify_each_scheme_by_size_with_and_without_sighash_byte() {
        for scheme in PqScheme::ALL {
            let sig = vec![0u8; scheme.sig_len()];
            assert_eq!(classify_signature(&sig).unwrap(), scheme);
            let mut with_byte = sig.clone();
            with_byte.push(TapSighashType::All as u8);
            assert_eq!(classify_signature(&with_byte).unwrap(), scheme);
            assert_eq!(split_signature(&with_byte).0, &sig[..]);
        }
    }

    #[test]
    fn parse_sighash_defaults_to_default_for_bare_signature() {
        let sig = vec![0u8; SIG_LEN];
        assert_eq!(parse_sighash_type(&sig), TapSighashType::Default);
    }

    #[test]
    fn parse_sighash_reads_trailing_all_byte() {
        let mut sig = vec![0u8; SIG_LEN];
        sig.push(TapSighashType::All as u8);
        assert_eq!(parse_sighash_type(&sig), TapSighashType::All);
    }

    #[test]
    fn parse_sighash_matrix() {
        let sighash_types = [
            TapSighashType::All,
            TapSighashType::None,
            TapSighashType::Single,
            TapSighashType::AllPlusAnyoneCanPay,
            TapSighashType::NonePlusAnyoneCanPay,
            TapSighashType::SinglePlusAnyoneCanPay,
        ];
        for sighash_type in sighash_types {
            let mut sig = vec![0u8; SIG_LEN];
            sig.push(sighash_type as u8);
            assert_eq!(parse_sighash_type(&sig), sighash_type);
        }
        // A trailing byte that is not a sighash type, including an explicit
        // 0x00, is part of the body and leaves a non-canonical length.
        for byte in [0x7f, 0x00] {
            let mut sig = vec![0u8; SIG_LEN];
            sig.push(byte);
            assert_eq!(parse_sighash_type(&sig), TapSighashType::Default);
            assert_eq!(split_signature(&sig).0.len(), SIG_LEN + 1);
            assert!(matches!(
                classify_signature(&sig),
                Err(SchemeError::UnrecognizedSize { .. })
            ));
        }
    }

    #[test]
    fn unrecognized_size_errors() {
        for size in [64, 100, SIG_LEN + 2] {
            let sig = vec![0u8; size];
            assert!(matches!(
                classify_signature(&sig),
                Err(SchemeError::UnrecognizedSize { size: s }) if s == size
            ));
        }
    }

    #[test]
    fn pubkey_size_must_match_the_scheme() {
        for scheme in PqScheme::ALL {
            assert!(validate_pubkey_for_scheme(&vec![0u8; scheme.pubkey_len()], scheme).is_ok());
            let err = validate_pubkey_for_scheme(&[0u8; 7], scheme).unwrap_err();
            assert_eq!(
                err,
                SchemeError::PubkeySchemeMismatch {
                    pubkey_size: 7,
                    scheme,
                }
            );
        }
    }

    #[test]
    fn invalid_signature_error_names_the_scheme() {
        for scheme in PqScheme::ALL {
            let err = SchemeError::InvalidSignature(scheme);
            assert_eq!(
                err.to_string(),
                format!("invalid {} signature", scheme.name())
            );
        }
    }

    fn multi_io_tx() -> (Transaction, TxOut, TxOut) {
        let prevout0 = TxOut {
            value: Amount::from_sat(50_000),
            script_pubkey: ScriptBuf::new(),
        };
        let prevout1 = TxOut {
            value: Amount::from_sat(60_000),
            script_pubkey: ScriptBuf::new(),
        };
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::locktime::absolute::LockTime::ZERO,
            input: vec![
                TxIn {
                    previous_output: bitcoin::OutPoint::null(),
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::MAX,
                    witness: Witness::new(),
                },
                TxIn {
                    previous_output: bitcoin::OutPoint::null(),
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::MAX,
                    witness: Witness::new(),
                },
            ],
            output: vec![
                TxOut {
                    value: Amount::from_sat(40_000),
                    script_pubkey: ScriptBuf::new(),
                },
                TxOut {
                    value: Amount::from_sat(50_000),
                    script_pubkey: ScriptBuf::new(),
                },
            ],
        };
        (tx, prevout0, prevout1)
    }

    fn verify_ctx<'a, 'tx, T: Borrow<TxOut> + 'a>(
        sighash: &'a RefCell<SighashCache<&'tx Transaction>>,
        input_index: usize,
        prevouts: &'a Prevouts<'a, T>,
        leaf_hash: TapLeafHash,
    ) -> TapscriptVerifyContext<'a, 'tx, T> {
        TapscriptVerifyContext {
            sighash,
            input_index,
            prevouts,
            leaf_hash,
            annex: None,
        }
    }

    /// Sign and verify under each sighash type, for each scheme: the
    /// signature's length selects the scheme, its trailing byte the message.
    fn sighash_matrix(scheme: PqScheme, sighash_types: &[TapSighashType]) {
        let keypair = pq::keypair_from_entropy(scheme, &[0x33; 128]).unwrap();
        let leaf_script = build_checksig_leaf(&keypair.public_key).unwrap();
        let leaf_hash = TapLeafHash::from_script(leaf_script.as_script(), LeafVersion::TapScript);
        let (tx, prevout0, prevout1) = multi_io_tx();
        let prevouts = Prevouts::All(&[prevout0, prevout1]);

        let cache = RefCell::new(SighashCache::new(&tx));
        for &sighash_type in sighash_types {
            let sighash = cache
                .borrow_mut()
                .taproot_script_spend_signature_hash(0, &prevouts, leaf_hash, sighash_type)
                .expect("sighash");
            let signature =
                pq::sign(scheme, &keypair.secret_key, sighash.as_byte_array()).expect("sign");
            let witness_sig = append_sighash(signature, sighash_type);
            let ctx = verify_ctx(&cache, 0, &prevouts, leaf_hash);
            verify_overloaded_checksig(&keypair.public_key, &witness_sig, &ctx)
                .unwrap_or_else(|err| panic!("{scheme} verify failed for {sighash_type:?}: {err}"));
            // A wrong-size key for this signature length is a scheme mismatch.
            assert!(matches!(
                verify_overloaded_checksig(&[0u8; 7], &witness_sig, &ctx),
                Err(SchemeError::PubkeySchemeMismatch { pubkey_size: 7, .. })
            ));
        }
    }

    #[test]
    fn ml_dsa_44_sighash_matrix_overloaded_checksig() {
        sighash_matrix(
            PqScheme::MlDsa44,
            &[
                TapSighashType::Default,
                TapSighashType::All,
                TapSighashType::None,
                TapSighashType::Single,
                TapSighashType::NonePlusAnyoneCanPay,
                TapSighashType::SinglePlusAnyoneCanPay,
                TapSighashType::AllPlusAnyoneCanPay,
            ],
        );
    }

    #[test]
    fn other_schemes_overloaded_checksig_default_and_all() {
        for scheme in [
            PqScheme::MlDsa65,
            PqScheme::SlhDsaSha2_128s,
            PqScheme::SlhDsaSha2_192s,
        ] {
            sighash_matrix(scheme, &[TapSighashType::Default, TapSighashType::All]);
        }
    }
}
