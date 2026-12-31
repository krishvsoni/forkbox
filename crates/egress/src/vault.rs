use std::collections::BTreeMap;

use secrecy::SecretString;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("credential {credential} needs the host variable {variable}")]
    Unset {
        credential: String,
        variable: String,
    },
    #[error("credential {0} is not configured")]
    Unknown(String),
}

pub trait Vault: Send + Sync {
    fn reveal(&self, credential: &str) -> Result<SecretString, VaultError>;
}

pub struct EnvVault {
    secrets: BTreeMap<String, SecretString>,
}

impl EnvVault {
    pub fn load(variables: &BTreeMap<String, String>) -> Result<Self, VaultError> {
        let secrets = variables
            .iter()
            .map(|(credential, variable)| match std::env::var(variable) {
                Ok(value) if !value.is_empty() => Ok((credential.clone(), value.into())),
                _ => Err(VaultError::Unset {
                    credential: credential.clone(),
                    variable: variable.clone(),
                }),
            })
            .collect::<Result<_, _>>()?;
        Ok(Self { secrets })
    }
}

impl Vault for EnvVault {
    fn reveal(&self, credential: &str) -> Result<SecretString, VaultError> {
        self.secrets
            .get(credential)
            .cloned()
            .ok_or_else(|| VaultError::Unknown(credential.to_owned()))
    }
}
