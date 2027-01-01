use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use forkbox_core::denial::CapabilityDenial;
use forkbox_core::identity::random_hex;
use subtle::ConstantTimeEq;
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum CapabilityError {
    #[error("token does not belong to this channel")]
    WrongToken,
    #[error("token was revoked")]
    Revoked,
    #[error("token expired")]
    Expired,
    #[error("sequence was already used")]
    Replayed,
}

impl CapabilityError {
    pub(crate) fn kind(self) -> CapabilityDenial {
        match self {
            Self::WrongToken => CapabilityDenial::WrongToken,
            Self::Revoked => CapabilityDenial::Revoked,
            Self::Expired => CapabilityDenial::Expired,
            Self::Replayed => CapabilityDenial::Replayed,
        }
    }
}

pub struct Capability {
    token: String,
    expires_at: Instant,
    state: Mutex<State>,
}

struct State {
    last_sequence: u64,
    revoked: bool,
}

impl Capability {
    pub fn mint(lifetime: Duration) -> Self {
        Self {
            token: random_hex(32),
            expires_at: Instant::now() + lifetime,
            state: Mutex::new(State {
                last_sequence: 0,
                revoked: false,
            }),
        }
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    pub fn redeem(&self, token: &str, sequence: u64) -> Result<(), CapabilityError> {
        if !bool::from(self.token.as_bytes().ct_eq(token.as_bytes())) {
            return Err(CapabilityError::WrongToken);
        }
        self.check()?;
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if sequence <= state.last_sequence {
            return Err(CapabilityError::Replayed);
        }
        state.last_sequence = sequence;
        Ok(())
    }

    pub fn check(&self) -> Result<(), CapabilityError> {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.revoked {
            return Err(CapabilityError::Revoked);
        }
        if Instant::now() >= self.expires_at {
            return Err(CapabilityError::Expired);
        }
        Ok(())
    }

    pub fn revoke(&self) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .revoked = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequences_are_single_use() {
        let capability = Capability::mint(Duration::from_secs(60));
        let token = capability.token().to_owned();
        assert_eq!(capability.redeem(&token, 1), Ok(()));
        assert_eq!(capability.redeem(&token, 1), Err(CapabilityError::Replayed));
        assert_eq!(capability.redeem(&token, 5), Ok(()));
        assert_eq!(capability.redeem(&token, 4), Err(CapabilityError::Replayed));
    }

    #[test]
    fn foreign_expired_and_revoked_tokens_fail() {
        let capability = Capability::mint(Duration::from_secs(60));
        let token = capability.token().to_owned();
        let other = Capability::mint(Duration::from_secs(60));
        assert_eq!(
            capability.redeem(other.token(), 1),
            Err(CapabilityError::WrongToken)
        );
        capability.revoke();
        assert_eq!(capability.redeem(&token, 1), Err(CapabilityError::Revoked));

        let expired = Capability::mint(Duration::ZERO);
        let token = expired.token().to_owned();
        assert_eq!(expired.redeem(&token, 1), Err(CapabilityError::Expired));
    }
}
