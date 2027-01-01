use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use reqwest::Method;
use ring::rand::SystemRandom;
use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio_rustls::rustls::pki_types::PrivateKeyDer;
use tokio_rustls::rustls::pki_types::pem::PemObject;

use super::api::Api;
use super::{Lease, Release, VaultError};

const LIFETIME: Duration = Duration::from_secs(3600);
const CLOCK_SKEW_SECS: u64 = 60;
const PROOF_SECS: u64 = 540;
const AUTHORIZATION: &str = "authorization";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GithubSettings {
    pub app_id: u64,
    pub installation_id: u64,
    pub key_file: PathBuf,
    #[serde(default = "public_api")]
    pub api: String,
}

pub(super) struct GithubApp {
    api: Api,
    app: u64,
    installation: u64,
    key: RsaKeyPair,
}

impl GithubApp {
    pub(super) fn new(settings: &GithubSettings) -> Result<Self, &'static str> {
        let pem = std::fs::read(&settings.key_file).map_err(|_| "key_file cannot be read")?;
        let key = match PrivateKeyDer::from_pem_slice(&pem) {
            Ok(PrivateKeyDer::Pkcs1(der)) => RsaKeyPair::from_der(der.secret_pkcs1_der()),
            Ok(PrivateKeyDer::Pkcs8(der)) => RsaKeyPair::from_pkcs8(der.secret_pkcs8_der()),
            _ => return Err("key_file is not a private key"),
        };
        Ok(Self {
            api: Api::new(&settings.api, None)?,
            app: settings.app_id,
            installation: settings.installation_id,
            key: key.map_err(|_| "key_file is not a usable RSA key")?,
        })
    }

    pub(super) async fn lease(&self, repository: Option<&str>) -> Result<Lease, VaultError> {
        let repository = repository
            .and_then(|path| path.rsplit('/').next())
            .ok_or(VaultError::NeedsRepository)?;
        let path = format!("app/installations/{}/access_tokens", self.installation);
        let body = json!({
            "repositories": [repository],
            "permissions": { "contents": "write" },
        });
        let proof = bearer(&self.proof()?);
        let answer = self
            .api
            .call(Method::POST, &path, (AUTHORIZATION, proof), Some(body))
            .await?;
        let secret = answer["token"].as_str().filter(|token| !token.is_empty());
        Ok(Lease {
            secret: secret.ok_or(VaultError::Malformed)?.into(),
            lifetime: Some(LIFETIME),
            receipt: None,
        })
    }

    pub(super) async fn release(&self, lease: &Lease) -> Result<Release, VaultError> {
        let key = (AUTHORIZATION, bearer(&lease.secret));
        self.api
            .call(Method::DELETE, "installation/token", key, None)
            .await?;
        Ok(Release::Revoked)
    }

    fn proof(&self) -> Result<SecretString, VaultError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        let claims = json!({
            "iat": now.saturating_sub(CLOCK_SKEW_SECS),
            "exp": now + PROOF_SECS,
            "iss": self.app.to_string(),
        });
        let part = |value: &Value| URL_SAFE_NO_PAD.encode(value.to_string());
        let header = json!({ "alg": "RS256", "typ": "JWT" });
        let signed = format!("{}.{}", part(&header), part(&claims));
        let mut signature = vec![0; self.key.public().modulus_len()];
        self.key
            .sign(
                &RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                signed.as_bytes(),
                &mut signature,
            )
            .map_err(|_| VaultError::Malformed)?;
        Ok(format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature)).into())
    }
}

fn bearer(secret: &SecretString) -> SecretString {
    format!("Bearer {}", secret.expose_secret()).into()
}

fn public_api() -> String {
    "https://api.github.com".into()
}
