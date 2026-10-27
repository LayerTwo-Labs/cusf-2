//! Consensus limits for BIP 360 P2QH validation.

/// Maximum witness weight units for signature elements per input (1 WU per
/// byte). Fits the largest supported signature (SLH-DSA-SHA2-192s, 16,224
/// bytes) with its sighash byte.
pub const MAX_PQC_SIG_WU_PER_INPUT: usize = 16_384;

#[cfg(test)]
mod tests {
    use super::{super::pq::PqScheme, *};

    #[test]
    fn every_signature_plus_sighash_byte_fits_per_input_wu_budget() {
        for scheme in PqScheme::ALL {
            assert!(scheme.sig_len() < MAX_PQC_SIG_WU_PER_INPUT);
        }
    }
}
