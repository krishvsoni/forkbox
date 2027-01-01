mod api;
mod github;
mod hashicorp;
mod keyring;

use std::time::Duration;

use async_trait::async_trait;
use forkbox_core::identity::RunIdentity;
use secrecy::SecretString;
use thiserror::Error;

pub use github::GithubSettings;
pub use hashicorp::VaultSettings;
pub use keyring::{Keyring, Service, Source};

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("credential {credential} needs the host variable {variable}")]
    Unset {
        credential: String,
        variable: String,
    },
    #[error("credential {credential} is set up wrong: {reason}")]
    Settings {
        credential: String,
        reason: &'static str,
    },
    #[error("credential {0} is not configured")]
    Unknown(String),
    #[error("credentials were already handed back")]
    Closed,
    #[error("the credential service is unreachable")]
    Unreachable,
    #[error("the credential service answered {0}")]
    Refused(u16),
    #[error("the credential service sent an answer without a usable key")]
    Malformed,
    #[error("this credential only works for a git repository")]
    NeedsRepository,
}

#[derive(Debug, Clone)]
pub struct LeaseRequest {
    pub credential: String,
    pub repository: Option<String>,
    pub identity: RunIdentity,
}

pub struct Lease {
    pub secret: SecretString,
    pub lifetime: Option<Duration>,
    pub receipt: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Release {
    Revoked,
    Forgotten,
}

impl Lease {
    pub fn lasting(secret: impl Into<SecretString>) -> Self {
        Self {
            secret: secret.into(),
            lifetime: None,
            receipt: None,
        }
    }
}

#[async_trait]
pub trait Vault: Send + Sync {
    async fn lease(&self, request: &LeaseRequest) -> Result<Lease, VaultError>;

    async fn release(&self, _credential: &str, _lease: &Lease) -> Result<Release, VaultError> {
        Ok(Release::Forgotten)
    }

    fn standing_secrets(&self) -> Vec<SecretString> {
        Vec::new()
    }
}
