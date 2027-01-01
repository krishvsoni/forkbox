use std::collections::BTreeMap;

use async_trait::async_trait;
use secrecy::SecretString;
use serde::Deserialize;

use super::github::{GithubApp, GithubSettings};
use super::hashicorp::{HashicorpVault, VaultSettings};
use super::{Lease, LeaseRequest, Release, Vault, VaultError};

#[derive(Debug, Clone, Deserialize)]
#[serde(
    untagged,
    expecting = "a host variable name, or a table with source = \"vault\" or \"github_app\" and its settings"
)]
pub enum Source {
    Variable(String),
    Service(Service),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum Service {
    Vault(VaultSettings),
    GithubApp(GithubSettings),
}

enum Backend {
    Standing(SecretString),
    Vault(HashicorpVault),
    Github(Box<GithubApp>),
}

pub struct Keyring {
    backends: BTreeMap<String, Backend>,
}

impl Keyring {
    pub fn load(sources: &BTreeMap<String, Source>) -> Result<Self, VaultError> {
        let backends = sources
            .iter()
            .map(|(credential, source)| Ok((credential.clone(), open(credential, source)?)))
            .collect::<Result<_, VaultError>>()?;
        Ok(Self { backends })
    }

    fn backend(&self, credential: &str) -> Result<&Backend, VaultError> {
        self.backends
            .get(credential)
            .ok_or_else(|| VaultError::Unknown(credential.to_owned()))
    }
}

#[async_trait]
impl Vault for Keyring {
    async fn lease(&self, request: &LeaseRequest) -> Result<Lease, VaultError> {
        match self.backend(&request.credential)? {
            Backend::Standing(secret) => Ok(Lease::lasting(secret.clone())),
            Backend::Vault(vault) => vault.lease().await,
            Backend::Github(app) => app.lease(request.repository.as_deref()).await,
        }
    }

    async fn release(&self, credential: &str, lease: &Lease) -> Result<Release, VaultError> {
        match self.backend(credential)? {
            Backend::Standing(_) => Ok(Release::Forgotten),
            Backend::Vault(vault) => vault.release(lease).await,
            Backend::Github(app) => app.release(lease).await,
        }
    }

    fn standing_secrets(&self) -> Vec<SecretString> {
        self.backends
            .values()
            .filter_map(|backend| match backend {
                Backend::Standing(secret) => Some(secret.clone()),
                Backend::Vault(vault) => Some(vault.token()),
                Backend::Github(_) => None,
            })
            .collect()
    }
}

fn open(credential: &str, source: &Source) -> Result<Backend, VaultError> {
    let wrong = |reason| VaultError::Settings {
        credential: credential.to_owned(),
        reason,
    };
    match source {
        Source::Variable(variable) => read(credential, variable).map(Backend::Standing),
        Source::Service(Service::Vault(settings)) => {
            let token = read(credential, &settings.token_variable)?;
            HashicorpVault::new(settings, token)
                .map(Backend::Vault)
                .map_err(wrong)
        }
        Source::Service(Service::GithubApp(settings)) => GithubApp::new(settings)
            .map(|app| Backend::Github(Box::new(app)))
            .map_err(wrong),
    }
}

fn read(credential: &str, variable: &str) -> Result<SecretString, VaultError> {
    match std::env::var(variable) {
        Ok(value) if !value.is_empty() => Ok(value.into()),
        _ => Err(VaultError::Unset {
            credential: credential.to_owned(),
            variable: variable.to_owned(),
        }),
    }
}
