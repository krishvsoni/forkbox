use std::path::PathBuf;
use std::time::Duration;

use reqwest::Method;
use secrecy::SecretString;
use serde::Deserialize;
use serde_json::{Value, json};

use super::api::Api;
use super::{Lease, Release, VaultError};

const TOKEN_HEADER: &str = "x-vault-token";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultSettings {
    pub address: String,
    pub path: String,
    pub field: String,
    #[serde(default = "token_variable")]
    pub token_variable: String,
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
}

pub(super) struct HashicorpVault {
    api: Api,
    path: String,
    field: String,
    token: SecretString,
}

impl HashicorpVault {
    pub(super) fn new(settings: &VaultSettings, token: SecretString) -> Result<Self, &'static str> {
        let legal = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.');
        let is_plain =
            |segment: &str| !matches!(segment, "" | "." | "..") && segment.bytes().all(legal);
        if !settings.path.split('/').all(is_plain) {
            return Err("the path must look like engine/creds/role");
        }
        Ok(Self {
            api: Api::new(&settings.address, settings.ca_file.as_deref())?,
            path: format!("v1/{}", settings.path),
            field: settings.field.clone(),
            token,
        })
    }

    pub(super) fn token(&self) -> SecretString {
        self.token.clone()
    }

    pub(super) async fn lease(&self) -> Result<Lease, VaultError> {
        let key = (TOKEN_HEADER, self.token.clone());
        let answer = self.api.call(Method::GET, &self.path, key, None).await?;
        parse(&answer, &self.field).ok_or(VaultError::Malformed)
    }

    pub(super) async fn release(&self, lease: &Lease) -> Result<Release, VaultError> {
        let Some(receipt) = &lease.receipt else {
            return Ok(Release::Forgotten);
        };
        let key = (TOKEN_HEADER, self.token.clone());
        let body = json!({ "lease_id": receipt, "sync": true });
        self.api
            .call(Method::PUT, "v1/sys/leases/revoke", key, Some(body))
            .await?;
        Ok(Release::Revoked)
    }
}

fn parse(answer: &Value, field: &str) -> Option<Lease> {
    let data = &answer["data"];
    let secret = data[field]
        .as_str()
        .or_else(|| data["data"][field].as_str())?;
    let receipt = answer["lease_id"].as_str().filter(|id| !id.is_empty());
    let lifetime = receipt
        .and(answer["lease_duration"].as_u64())
        .filter(|seconds| *seconds > 0);
    (!secret.is_empty()).then(|| Lease {
        secret: secret.into(),
        lifetime: lifetime.map(Duration::from_secs),
        receipt: receipt.map(ToOwned::to_owned),
    })
}

fn token_variable() -> String {
    "VAULT_TOKEN".into()
}

#[cfg(test)]
mod tests {
    use secrecy::ExposeSecret;

    use super::*;

    #[test]
    fn reads_leased_and_stored_secrets() {
        let leased = json!({
            "lease_id": "database/creds/reader/7", "lease_duration": 600,
            "data": { "password": "short" }
        });
        let lease = parse(&leased, "password").unwrap();
        assert_eq!(lease.secret.expose_secret(), "short");
        assert_eq!(lease.lifetime, Some(Duration::from_secs(600)));
        assert_eq!(lease.receipt.as_deref(), Some("database/creds/reader/7"));

        let stored = json!({
            "lease_id": "", "lease_duration": 2_764_800,
            "data": { "data": { "token": "standing" }, "metadata": {} }
        });
        let lease = parse(&stored, "token").unwrap();
        assert_eq!(lease.secret.expose_secret(), "standing");
        assert!(lease.lifetime.is_none() && lease.receipt.is_none());
        for answer in [Value::Null, json!({ "data": { "token": "" } })] {
            assert!(parse(&answer, "token").is_none());
        }
    }

    #[test]
    fn a_path_cannot_leave_its_engine() {
        let settings = |path: &str| VaultSettings {
            address: "https://vault.example.com".into(),
            path: path.into(),
            field: "token".into(),
            token_variable: token_variable(),
            ca_file: None,
        };
        let open = |path: &str| HashicorpVault::new(&settings(path), "t".into());
        assert!(open("database/creds/reader").is_ok());
        for path in ["", "/sys", "a/../sys", "a//b", "a?list=true", "a b"] {
            assert!(open(path).is_err(), "{path}");
        }
    }
}
