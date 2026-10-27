//! The chain parameters the BIP360+ rules depend on: one activation height for
//! the whole rule set (P2QH and the tapscript opcodes), and the fork's
//! replay-protection lock time.

use crate::types::NetworkParams;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RuleParams {
    /// Height at which the BIP360+ rules become mandatory.
    pub activation_height: u32,
    /// The fork's replay-protection `nLockTime`. A transaction carrying it
    /// never satisfies `OP_CHECKLOCKTIMEVERIFY`, as on the fork's own nodes.
    /// `None` on Bitcoin.
    pub replay_protection_lock_time: Option<u32>,
}

impl RuleParams {
    /// Rules active from `activation_height`, on a chain without replay
    /// protection.
    #[must_use]
    pub const fn active_from(activation_height: u32) -> Self {
        Self {
            activation_height,
            replay_protection_lock_time: None,
        }
    }

    /// Returns whether `height` is at or past the activation height.
    #[must_use]
    pub fn is_active(self, height: u32) -> bool {
        height >= self.activation_height
    }
}

impl From<&NetworkParams> for RuleParams {
    fn from(params: &NetworkParams) -> Self {
        Self {
            activation_height: params.activation_height,
            replay_protection_lock_time: params.replay_protection_lock_time,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn activation_at_height_zero_is_always_active() {
        let params = RuleParams::active_from(0);
        assert!(params.is_active(0));
        assert!(params.is_active(1));
    }

    #[test]
    fn activation_before_height_is_inactive() {
        let params = RuleParams::active_from(100);
        assert!(!params.is_active(99));
        assert!(params.is_active(100));
    }

    #[test]
    fn takes_the_fork_replay_protection_lock_time() {
        let params = NetworkParams::new(crate::types::Fork::Ecash, bitcoin::Network::Regtest, None);
        let rule_params = RuleParams::from(&params);
        assert_eq!(rule_params.activation_height, params.activation_height);
        assert_eq!(rule_params.replay_protection_lock_time, Some(499_999_998));
    }
}
