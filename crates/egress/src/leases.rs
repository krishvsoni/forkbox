use std::sync::Arc;
use std::time::{Duration, Instant};

use forkbox_core::event::HostEvent;
use forkbox_core::secrets::SecretScanner;
use forkbox_core::telemetry::Telemetry;
use secrecy::{ExposeSecret, SecretString};
use tokio::sync::Mutex;

use crate::credential::Credential;
use crate::vault::{Lease, LeaseRequest, Release, Vault, VaultError};

const LONGEST_MARGIN: Duration = Duration::from_secs(60);
const MARGIN_SHARE: u32 = 5;

struct Held {
    credential: String,
    repository: Option<String>,
    lease: Lease,
    renew_at: Option<Instant>,
}

#[derive(Default)]
struct Book {
    held: Vec<Held>,
    closed: bool,
}

pub struct Leases {
    vault: Arc<dyn Vault>,
    scanner: SecretScanner,
    telemetry: Telemetry,
    book: Mutex<Book>,
}

impl Leases {
    pub fn new(vault: Arc<dyn Vault>, scanner: SecretScanner, telemetry: Telemetry) -> Arc<Self> {
        Arc::new(Self {
            vault,
            scanner,
            telemetry,
            book: Mutex::default(),
        })
    }

    pub(crate) fn leaks_into(&self, bytes: &[u8]) -> bool {
        self.scanner.holds_known(bytes)
    }

    pub(crate) async fn obtain(
        self: &Arc<Self>,
        credential: &str,
        repository: Option<String>,
    ) -> Result<Credential, VaultError> {
        let leases = Arc::clone(self);
        let credential = credential.to_owned();
        tokio::spawn(async move { leases.find_or_lease(credential, repository).await })
            .await
            .unwrap_or(Err(VaultError::Unreachable))
    }

    async fn find_or_lease(
        &self,
        credential: String,
        repository: Option<String>,
    ) -> Result<Credential, VaultError> {
        let mut book = self.book.lock().await;
        if book.closed {
            return Err(VaultError::Closed);
        }
        let now = Instant::now();
        let usable = book.held.iter().find(|held| {
            held.credential == credential
                && held.repository == repository
                && held.renew_at.is_none_or(|renew_at| now < renew_at)
        });
        if let Some(held) = usable {
            return Ok(present(&held.lease.secret, repository.is_some()));
        }
        let request = LeaseRequest {
            credential,
            repository,
            identity: self.telemetry.identity(),
        };
        let lease = self.vault.lease(&request).await?;
        let ready = present(&lease.secret, request.repository.is_some());
        self.scanner.learn(&lease.secret);
        if let Credential::GitToken(_) = &ready {
            let header = ready.authorization();
            let encoded = header.expose_secret().trim_start_matches("Basic ");
            self.scanner.learn(&encoded.into());
        }
        self.telemetry.record(HostEvent::CredentialLeased {
            credential: request.credential.clone(),
            expires_in_secs: lease.lifetime.map(|lifetime| lifetime.as_secs()),
        });
        book.held.push(Held {
            credential: request.credential,
            repository: request.repository,
            renew_at: lease.lifetime.map(|lifetime| now + before_expiry(lifetime)),
            lease,
        });
        Ok(ready)
    }

    pub async fn release(&self) {
        let mut book = self.book.lock().await;
        book.closed = true;
        for held in book.held.drain(..) {
            let credential = held.credential;
            let released = self.vault.release(&credential, &held.lease).await;
            self.telemetry.record(match released {
                Ok(release) => HostEvent::CredentialReleased {
                    credential,
                    revoked: release == Release::Revoked,
                },
                Err(error) => HostEvent::CredentialNotRevoked {
                    credential,
                    reason: error.to_string(),
                },
            });
        }
    }
}

fn present(secret: &SecretString, for_git: bool) -> Credential {
    if for_git {
        Credential::GitToken(secret.clone())
    } else {
        Credential::Bearer(secret.clone())
    }
}

fn before_expiry(lifetime: Duration) -> Duration {
    lifetime.saturating_sub(LONGEST_MARGIN.min(lifetime / MARGIN_SHARE))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_is_replaced_before_it_expires() {
        let seconds = Duration::from_secs;
        assert_eq!(before_expiry(seconds(3600)), seconds(3540));
        assert_eq!(before_expiry(seconds(100)), seconds(80));
        assert_eq!(before_expiry(Duration::ZERO), Duration::ZERO);
    }
}
