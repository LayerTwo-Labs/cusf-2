//! Minimal tapscript parser for overloaded OP_CHECKSIG-family opcodes in P2QH leaves.

use bitcoin::{
    Script,
    blockdata::{
        opcodes::{
            Opcode,
            all::{
                OP_BOOLAND, OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY, OP_CHECKSIG, OP_CHECKSIGADD,
                OP_CHECKSIGVERIFY, OP_PUSHNUM_1, OP_PUSHNUM_16, OP_VERIFY,
            },
        },
        script::Instruction,
    },
};
use thiserror::Error;

use super::pq::PqScheme;

#[derive(Debug, Eq, Error, PartialEq)]
pub enum LeafScriptError {
    #[error("P2QH leaf script has an OP_N that does not lead to OP_CHECKMULTISIG")]
    DanglingMultisigKeyCount,
    #[error("empty P2QH leaf script")]
    EmptyScript,
    #[error("forbidden opcode {opcode} in P2QH leaf script")]
    ForbiddenOpcode { opcode: Opcode },
    #[error("invalid opcode in P2QH leaf script")]
    InvalidOpcode,
    #[error(
        "invalid pubkey size {size} at signature-check site (expected 32, 48, 64, 1312, 1952 or \
         2592 bytes)"
    )]
    InvalidPubkeySize { size: usize },
    #[error("OP_BOOLAND / OP_VERIFY not directly after a completed signature-check site")]
    MisplacedSeparator,
    #[error("signature-check opcode missing preceding pubkey push")]
    MissingPubkeyPush,
    #[error("OP_CHECKMULTISIG keys are not opened by the OP_0 dummy")]
    MultisigMissingDummy,
    #[error("OP_CHECKMULTISIG missing preceding OP_N pubkey count")]
    MultisigMissingKeyCount,
    #[error("OP_CHECKMULTISIG expects {expected} pubkey pushes, found {found} in script")]
    MultisigPubkeyCountMismatch { expected: usize, found: usize },
    #[error("P2QH leaf script contains no overloaded signature-check opcode")]
    NoSigCheckOpcode,
    #[error("P2QH leaf script has a push no signature-check site consumes")]
    UnconsumedPush,
    #[error(
        "witness signature count {witness_sigs} does not match script signature sites {script_sites}"
    )]
    WitnessSigCountMismatch {
        witness_sigs: usize,
        script_sites: usize,
    },
}

fn decode_pushnum(opcode: Opcode) -> Option<usize> {
    let code = opcode.to_u8();
    (OP_PUSHNUM_1.to_u8()..=OP_PUSHNUM_16.to_u8())
        .contains(&code)
        .then(|| (code - OP_PUSHNUM_1.to_u8() + 1) as usize)
}

fn validate_pubkey_size(pubkey: &[u8]) -> Result<(), LeafScriptError> {
    let size = pubkey.len();
    if PqScheme::ALL
        .iter()
        .any(|scheme| scheme.pubkey_len() == size)
    {
        Ok(())
    } else {
        Err(LeafScriptError::InvalidPubkeySize { size })
    }
}

fn push_site(site_pubkeys: &mut Vec<Vec<u8>>, pubkey: Vec<u8>) -> Result<(), LeafScriptError> {
    validate_pubkey_size(&pubkey)?;
    site_pubkeys.push(pubkey);
    Ok(())
}

/// Walk `script` and return the public key of each overloaded signature-check
/// site, in execution order. The leaf must be exactly a sequence of sites,
/// each either
/// `PUSH <pk> OP_CHECKSIG` / `OP_CHECKSIGVERIFY` / `OP_CHECKSIGADD` or
/// `OP_0 PUSH <pk>… OP_N OP_CHECKMULTISIG(VERIFY)` with N the number of keys,
/// optionally followed by one `OP_BOOLAND` or `OP_VERIFY`, every push in its
/// minimal form. Anything else is refused: a push no site consumes, an `OP_N`
/// that does not lead to its `OP_CHECKMULTISIG` (so a trailing `OP_TRUE` too),
/// any other opcode.
pub fn parse_leaf_script(script: &Script) -> Result<Vec<Vec<u8>>, LeafScriptError> {
    if script.as_bytes().is_empty() {
        return Err(LeafScriptError::EmptyScript);
    }

    let mut site_pubkeys = Vec::new();
    // Pubkeys pushed for the site being read.
    let mut pushes: Vec<Vec<u8>> = Vec::new();
    // An `OP_0` dummy opened a multisig site.
    let mut multisig = false;
    // The `OP_N` just read, which must be followed by OP_CHECKMULTISIG(VERIFY).
    let mut key_count: Option<usize> = None;
    // A site just completed, so one separator may follow.
    let mut site_ended = false;

    for result in script.instructions_minimal() {
        let instruction = result.map_err(|_| LeafScriptError::InvalidOpcode)?;
        if let Some(expected) = key_count.take() {
            let Instruction::Op(OP_CHECKMULTISIG | OP_CHECKMULTISIGVERIFY) = instruction else {
                return Err(LeafScriptError::DanglingMultisigKeyCount);
            };
            if pushes.len() != expected {
                return Err(LeafScriptError::MultisigPubkeyCountMismatch {
                    expected,
                    found: pushes.len(),
                });
            }
            for pubkey in pushes.drain(..) {
                push_site(&mut site_pubkeys, pubkey)?;
            }
            multisig = false;
            site_ended = true;
            continue;
        }
        let after_site = std::mem::take(&mut site_ended);
        match instruction {
            // OP_0: the dummy that opens a multisig site.
            Instruction::PushBytes(push) if push.is_empty() => {
                if multisig || !pushes.is_empty() {
                    return Err(LeafScriptError::UnconsumedPush);
                }
                multisig = true;
            }
            Instruction::PushBytes(push) => {
                if !multisig && !pushes.is_empty() {
                    return Err(LeafScriptError::UnconsumedPush);
                }
                pushes.push(push.as_bytes().to_vec());
            }
            Instruction::Op(OP_CHECKSIG | OP_CHECKSIGVERIFY | OP_CHECKSIGADD) => {
                if multisig {
                    return Err(LeafScriptError::UnconsumedPush);
                }
                let pubkey = pushes.pop().ok_or(LeafScriptError::MissingPubkeyPush)?;
                push_site(&mut site_pubkeys, pubkey)?;
                site_ended = true;
            }
            Instruction::Op(OP_CHECKMULTISIG | OP_CHECKMULTISIGVERIFY) => {
                return Err(LeafScriptError::MultisigMissingKeyCount);
            }
            Instruction::Op(opcode) => {
                if let Some(n) = decode_pushnum(opcode) {
                    if !multisig {
                        return Err(if pushes.is_empty() {
                            LeafScriptError::DanglingMultisigKeyCount
                        } else {
                            LeafScriptError::MultisigMissingDummy
                        });
                    }
                    key_count = Some(n);
                } else if opcode == OP_BOOLAND || opcode == OP_VERIFY {
                    if !after_site {
                        return Err(LeafScriptError::MisplacedSeparator);
                    }
                } else {
                    return Err(LeafScriptError::ForbiddenOpcode { opcode });
                }
            }
        }
    }

    if key_count.is_some() {
        return Err(LeafScriptError::DanglingMultisigKeyCount);
    }
    if multisig || !pushes.is_empty() {
        return Err(LeafScriptError::UnconsumedPush);
    }
    if site_pubkeys.is_empty() {
        return Err(LeafScriptError::NoSigCheckOpcode);
    }

    Ok(site_pubkeys)
}

/// [`parse_leaf_script`], requiring one witness signature per site.
pub fn validate_witness_sig_count(
    script: &Script,
    witness_sig_count: usize,
) -> Result<Vec<Vec<u8>>, LeafScriptError> {
    let site_pubkeys = parse_leaf_script(script)?;
    let script_sites = site_pubkeys.len();
    if witness_sig_count != script_sites {
        return Err(LeafScriptError::WitnessSigCountMismatch {
            witness_sigs: witness_sig_count,
            script_sites,
        });
    }
    Ok(site_pubkeys)
}

/// Leaf builders for this module's tests and the spend tests.
#[cfg(test)]
pub(crate) mod test_leaves {
    use bitcoin::{
        ScriptBuf,
        blockdata::{
            opcodes::{
                Opcode,
                all::{OP_PUSHBYTES_0, OP_PUSHNUM_2},
            },
            script::{Builder, PushBytes},
        },
    };

    /// Push `pubkey`, of any length consensus can push.
    fn push_key(builder: Builder, pubkey: &[u8]) -> Builder {
        let push: &PushBytes = pubkey.try_into().expect("pushable key");
        builder.push_slice(push)
    }

    /// `PUSH <pk> <opcode>`, for `OP_CHECKSIG`, `OP_CHECKSIGVERIFY` or
    /// `OP_CHECKSIGADD`.
    pub(crate) fn single_sig_leaf(pubkey: &[u8], opcode: Opcode) -> ScriptBuf {
        push_key(Builder::new(), pubkey)
            .push_opcode(opcode)
            .into_script()
    }

    /// `OP_0 PUSH <pk1> PUSH <pk2> OP_2 <opcode>`, for `OP_CHECKMULTISIG` or
    /// `OP_CHECKMULTISIGVERIFY`.
    pub(crate) fn multisig_2of2_leaf(pk1: &[u8], pk2: &[u8], opcode: Opcode) -> ScriptBuf {
        push_key(
            push_key(Builder::new().push_opcode(OP_PUSHBYTES_0), pk1),
            pk2,
        )
        .push_opcode(OP_PUSHNUM_2)
        .push_opcode(opcode)
        .into_script()
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::blockdata::{
        opcodes::all::{OP_IF, OP_NOTIF, OP_PUSHBYTES_0, OP_PUSHBYTES_32, OP_PUSHNUM_2, OP_RETURN},
        script::Builder,
    };

    use super::{
        test_leaves::{multisig_2of2_leaf, single_sig_leaf},
        *,
    };

    #[test]
    fn parses_single_32_byte_key_leaf() {
        let mut bytes = vec![OP_PUSHBYTES_32.to_u8()];
        bytes.extend_from_slice(&[0xCD; 32]);
        bytes.push(OP_CHECKSIG.to_u8());
        let script = bitcoin::ScriptBuf::from_bytes(bytes);
        assert_eq!(
            parse_leaf_script(script.as_script()).unwrap(),
            [vec![0xCD; 32]]
        );
    }

    /// Any opcode outside the grammar is refused; the same byte inside a
    /// pubkey push is data.
    #[test]
    fn rejects_other_opcodes_but_not_their_bytes_in_pushes() {
        let mut bytes = vec![OP_PUSHBYTES_32.to_u8()];
        bytes.extend(std::iter::repeat_n(0xAB, 32));
        bytes.push(0x7f);
        let script = bitcoin::ScriptBuf::from_bytes(bytes);
        assert!(matches!(
            parse_leaf_script(script.as_script()),
            Err(LeafScriptError::ForbiddenOpcode { opcode }) if opcode.to_u8() == 0x7f
        ));
        let mut pk = [0u8; 32];
        pk[0] = 0x7f;
        parse_leaf_script(single_sig_leaf(&pk, OP_CHECKSIG).as_script())
            .expect("0x7f as push data");
    }

    #[test]
    fn rejects_missing_pubkey_push() {
        let script = bitcoin::ScriptBuf::from_bytes(vec![OP_CHECKSIG.to_u8()]);
        assert_eq!(
            parse_leaf_script(script.as_script()),
            Err(LeafScriptError::MissingPubkeyPush)
        );
    }

    #[test]
    fn rejects_invalid_pubkey_size() {
        let mut bytes = vec![0x04]; // push 4 bytes
        bytes.extend_from_slice(&[0u8; 4]);
        bytes.push(OP_CHECKSIG.to_u8());
        let script = bitcoin::ScriptBuf::from_bytes(bytes);
        assert_eq!(
            parse_leaf_script(script.as_script()),
            Err(LeafScriptError::InvalidPubkeySize { size: 4 })
        );
    }

    /// P2QH multisig is N-of-N: `OP_2` needs two witness signatures, one per
    /// site, not Bitcoin's 1-of-2.
    #[test]
    fn witness_sig_count_must_match_sites() {
        let script = multisig_2of2_leaf(&[1; 32], &[2; 32], OP_CHECKMULTISIG);
        assert!(validate_witness_sig_count(script.as_script(), 2).is_ok());
        assert_eq!(
            validate_witness_sig_count(script.as_script(), 1),
            Err(LeafScriptError::WitnessSigCountMismatch {
                witness_sigs: 1,
                script_sites: 2,
            })
        );
    }

    #[test]
    fn parses_every_single_sig_opcode() {
        for opcode in [OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKSIGADD] {
            let script = single_sig_leaf(&[0xEE; 32], opcode);
            assert_eq!(
                parse_leaf_script(script.as_script()).unwrap(),
                [vec![0xEE; 32]],
                "{opcode}"
            );
        }
    }

    #[test]
    fn parses_2of2_multisig_leaves_in_key_order() {
        for opcode in [OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY] {
            let script = multisig_2of2_leaf(&[0x11; 32], &[0x22; 32], opcode);
            assert_eq!(
                parse_leaf_script(script.as_script()).unwrap(),
                [vec![0x11; 32], vec![0x22; 32]],
                "{opcode}"
            );
        }
    }

    #[test]
    fn rejects_multisig_without_key_count() {
        let script = Builder::new()
            .push_slice([0xCD; 32])
            .push_opcode(OP_CHECKMULTISIG)
            .into_script();
        assert_eq!(
            parse_leaf_script(script.as_script()),
            Err(LeafScriptError::MultisigMissingKeyCount)
        );
    }

    #[test]
    fn rejects_dangling_op_n_without_multisig() {
        let script = Builder::new()
            .push_slice([0xCD; 32])
            .push_opcode(OP_CHECKSIG)
            .push_opcode(OP_PUSHNUM_2)
            .into_script();
        assert_eq!(
            parse_leaf_script(script.as_script()),
            Err(LeafScriptError::DanglingMultisigKeyCount)
        );
    }

    #[test]
    fn rejects_multisig_pubkey_count_mismatch() {
        let script = Builder::new()
            .push_opcode(OP_PUSHBYTES_0)
            .push_slice([0xCD; 32])
            .push_opcode(OP_PUSHNUM_2)
            .push_opcode(OP_CHECKMULTISIG)
            .into_script();
        assert_eq!(
            parse_leaf_script(script.as_script()),
            Err(LeafScriptError::MultisigPubkeyCountMismatch {
                expected: 2,
                found: 1,
            })
        );
    }

    #[test]
    fn rejects_forbidden_op_if() {
        let script = Builder::new()
            .push_slice([0xCD; 32])
            .push_opcode(OP_CHECKSIG)
            .push_opcode(OP_IF)
            .into_script();
        assert!(matches!(
            parse_leaf_script(script.as_script()),
            Err(LeafScriptError::ForbiddenOpcode { opcode }) if opcode == OP_IF
        ));
    }

    #[test]
    fn rejects_forbidden_op_return() {
        let script = Builder::new()
            .push_slice([0xCD; 32])
            .push_opcode(OP_CHECKSIG)
            .push_opcode(OP_RETURN)
            .into_script();
        assert!(matches!(
            parse_leaf_script(script.as_script()),
            Err(LeafScriptError::ForbiddenOpcode { opcode }) if opcode == OP_RETURN
        ));
    }

    #[test]
    fn rejects_forbidden_op_notif() {
        let script = Builder::new()
            .push_slice([0xCD; 32])
            .push_opcode(OP_CHECKSIG)
            .push_opcode(OP_NOTIF)
            .into_script();
        assert!(matches!(
            parse_leaf_script(script.as_script()),
            Err(LeafScriptError::ForbiddenOpcode { opcode }) if opcode == OP_NOTIF
        ));
    }

    #[test]
    fn parses_mldsa_pushdata2_leaf() {
        let pk = vec![0xAB; PqScheme::MlDsa44.pubkey_len()];
        let script = single_sig_leaf(&pk, OP_CHECKSIG);
        assert_eq!(parse_leaf_script(script.as_script()).unwrap(), [pk]);
    }

    fn leaf(f: impl FnOnce(Builder) -> Builder) -> bitcoin::ScriptBuf {
        f(Builder::new()).into_script()
    }

    /// Chained sites, with or without a separator, parse in order.
    #[test]
    fn parses_chained_sites() {
        for script in [
            leaf(|b| {
                b.push_slice([1; 32])
                    .push_opcode(OP_CHECKSIG)
                    .push_slice([2; 32])
                    .push_opcode(OP_CHECKSIG)
                    .push_opcode(OP_BOOLAND)
            }),
            leaf(|b| {
                b.push_slice([1; 32])
                    .push_opcode(OP_CHECKSIGVERIFY)
                    .push_slice([2; 32])
                    .push_opcode(OP_CHECKSIG)
            }),
        ] {
            assert_eq!(
                parse_leaf_script(script.as_script()).unwrap(),
                [vec![1; 32], vec![2; 32]]
            );
        }
    }

    /// Scripts outside the grammar are refused, each for its own reason.
    #[test]
    fn refuses_what_the_grammar_does_not_describe() {
        use LeafScriptError::*;
        let cases = [
            // A push no site consumes, before or after the site.
            (
                leaf(|b| {
                    b.push_slice([9; 32])
                        .push_slice([1; 32])
                        .push_opcode(OP_CHECKSIG)
                }),
                UnconsumedPush,
            ),
            (
                leaf(|b| {
                    b.push_slice([1; 32])
                        .push_opcode(OP_CHECKSIG)
                        .push_slice([9; 5])
                }),
                UnconsumedPush,
            ),
            // Bitcoin m-of-n: the leading OP_M is not a dummy.
            (
                leaf(|b| {
                    b.push_opcode(OP_PUSHNUM_2)
                        .push_slice([1; 32])
                        .push_slice([2; 32])
                        .push_slice([3; 32])
                        .push_opcode(bitcoin::opcodes::all::OP_PUSHNUM_3)
                        .push_opcode(OP_CHECKMULTISIG)
                }),
                DanglingMultisigKeyCount,
            ),
            // No OP_0 dummy.
            (
                leaf(|b| {
                    b.push_slice([1; 32])
                        .push_opcode(OP_PUSHNUM_1)
                        .push_opcode(OP_CHECKMULTISIG)
                }),
                MultisigMissingDummy,
            ),
            // A stray OP_N before a single site.
            (
                leaf(|b| {
                    b.push_slice([1; 32])
                        .push_opcode(OP_PUSHNUM_2)
                        .push_slice([2; 32])
                        .push_opcode(OP_CHECKSIG)
                }),
                MultisigMissingDummy,
            ),
            // Keys left over from one multisig cannot feed the next.
            (
                leaf(|b| {
                    b.push_opcode(OP_PUSHBYTES_0)
                        .push_slice([1; 32])
                        .push_slice([2; 32])
                        .push_opcode(OP_PUSHNUM_1)
                        .push_opcode(OP_CHECKMULTISIG)
                }),
                MultisigPubkeyCountMismatch {
                    expected: 1,
                    found: 2,
                },
            ),
            // OP_N must directly precede OP_CHECKMULTISIG.
            (
                leaf(|b| {
                    b.push_opcode(OP_PUSHBYTES_0)
                        .push_slice([1; 32])
                        .push_opcode(OP_PUSHNUM_1)
                        .push_opcode(OP_PUSHNUM_1)
                        .push_opcode(OP_CHECKMULTISIG)
                }),
                DanglingMultisigKeyCount,
            ),
            // A separator only follows a completed site.
            (
                leaf(|b| {
                    b.push_opcode(OP_BOOLAND)
                        .push_slice([1; 32])
                        .push_opcode(OP_CHECKSIG)
                }),
                MisplacedSeparator,
            ),
            (
                leaf(|b| {
                    b.push_opcode(OP_PUSHBYTES_0)
                        .push_slice([1; 32])
                        .push_opcode(OP_BOOLAND)
                        .push_slice([2; 32])
                        .push_opcode(OP_PUSHNUM_2)
                        .push_opcode(OP_CHECKMULTISIG)
                }),
                MisplacedSeparator,
            ),
            // Two separators after one site.
            (
                leaf(|b| {
                    b.push_slice([1; 32])
                        .push_opcode(OP_CHECKSIG)
                        .push_opcode(OP_VERIFY)
                        .push_opcode(OP_BOOLAND)
                }),
                MisplacedSeparator,
            ),
            // A stray push cannot become a later site's key.
            (
                leaf(|b| {
                    b.push_slice([9; 32])
                        .push_slice([1; 32])
                        .push_opcode(OP_CHECKSIG)
                        .push_opcode(OP_CHECKSIG)
                }),
                UnconsumedPush,
            ),
            // The dummy opens only a multisig site.
            (
                leaf(|b| {
                    b.push_opcode(OP_PUSHBYTES_0)
                        .push_slice([1; 32])
                        .push_opcode(OP_CHECKSIG)
                }),
                UnconsumedPush,
            ),
        ];
        for (script, expected) in cases {
            assert_eq!(
                parse_leaf_script(script.as_script()),
                Err(expected),
                "{script}"
            );
        }
    }

    /// Pushes must be minimal: a key behind an oversized push opcode, or an
    /// empty push standing in for `OP_0`, is refused.
    #[test]
    fn refuses_non_minimal_pushes() {
        let key_by_pushdata1 = [&[0x4c, 32][..], &[1; 32], &[0xac]].concat();
        let dummy_by_pushdata1 = [&[0x4c, 0][..], &[0x20], &[1; 32], &[0x51, 0xae]].concat();
        for bytes in [key_by_pushdata1, dummy_by_pushdata1] {
            assert_eq!(
                parse_leaf_script(bitcoin::ScriptBuf::from_bytes(bytes).as_script()),
                Err(LeafScriptError::InvalidOpcode)
            );
        }
    }
}
