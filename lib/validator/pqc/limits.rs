//! Consensus limits for BIP 360 P2QH validation.

/// Maximum witness weight units for signature elements per input (1 WU per
/// byte). Fits any two signatures of the largest supported schemes
/// (SLH-DSA-SHAKE-256s, 29,792 bytes, and ML-DSA-87, 4,627 bytes) with their
/// sighash bytes, so a two-site leaf can pair a category-5 scheme of each
/// family. It bounds the verification work one input can demand: Core counts
/// no sigops for a witness-v2 input.
pub const MAX_PQC_SIG_WU_PER_INPUT: usize = 65_536;

#[cfg(test)]
mod tests {
    use super::{super::pq::PqScheme, *};

    #[test]
    fn every_signature_plus_sighash_byte_fits_per_input_wu_budget() {
        for scheme in PqScheme::ALL {
            assert!(scheme.sig_len() < MAX_PQC_SIG_WU_PER_INPUT);
        }
        let largest = PqScheme::ALL
            .map(PqScheme::sig_len)
            .into_iter()
            .max()
            .unwrap();
        assert!(2 * (largest + 1) <= MAX_PQC_SIG_WU_PER_INPUT);
    }
}
