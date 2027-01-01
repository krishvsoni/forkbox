use std::path::Path;
use std::time::Duration;

use reqwest::header::{HeaderName, HeaderValue};
use reqwest::{Certificate, Client, Method, redirect};
use secrecy::{ExposeSecret, SecretString};
use serde_json::Value;
use url::{Host, Url};

use super::VaultError;

const DEADLINE: Duration = Duration::from_secs(10);
const ANSWER_LIMIT: usize = 1024 * 1024;
const USER_AGENT: &str = "forkbox";

pub(super) struct Api {
    client: Client,
    base: String,
}

impl Api {
    pub(super) fn new(base: &str, authority: Option<&Path>) -> Result<Self, &'static str> {
        let url = Url::parse(base).map_err(|_| "the address is not a url")?;
        let anonymous = url.username().is_empty() && url.password().is_none();
        if !anonymous || url.query().is_some() || url.fragment().is_some() {
            return Err("the address must be a plain url");
        }
        if url.scheme() != "https" && !(url.scheme() == "http" && is_loopback(&url)) {
            return Err("the address must use https");
        }
        let mut builder = Client::builder()
            .no_proxy()
            .redirect(redirect::Policy::none())
            .user_agent(USER_AGENT)
            .timeout(DEADLINE);
        if let Some(path) = authority {
            let pem = std::fs::read(path).map_err(|_| "ca_file cannot be read")?;
            let certificate =
                Certificate::from_pem(&pem).map_err(|_| "ca_file is not a certificate")?;
            builder = builder.add_root_certificate(certificate);
        }
        Ok(Self {
            client: builder.build().map_err(|_| "TLS cannot be set up")?,
            base: url.as_str().trim_end_matches('/').to_owned(),
        })
    }

    pub(super) async fn call(
        &self,
        method: Method,
        path: &str,
        key: (&'static str, SecretString),
        body: Option<Value>,
    ) -> Result<Value, VaultError> {
        let (name, secret) = key;
        let mut value =
            HeaderValue::from_str(secret.expose_secret()).map_err(|_| VaultError::Malformed)?;
        value.set_sensitive(true);
        let mut request = self
            .client
            .request(method, format!("{}/{path}", self.base))
            .header("accept", "application/json")
            .header(HeaderName::from_static(name), value);
        if let Some(body) = body {
            request = request
                .header("content-type", "application/json")
                .body(body.to_string());
        }
        let unreachable = |_| VaultError::Unreachable;
        let mut response = request.send().await.map_err(unreachable)?;
        if !response.status().is_success() {
            return Err(VaultError::Refused(response.status().as_u16()));
        }
        let mut answer = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(unreachable)? {
            if answer.len() + chunk.len() > ANSWER_LIMIT {
                return Err(VaultError::Malformed);
            }
            answer.extend_from_slice(&chunk);
        }
        if answer.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&answer).map_err(|_| VaultError::Malformed)
    }
}

fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(name)) => name == "localhost",
        Some(Host::Ipv4(address)) => address.is_loopback(),
        Some(Host::Ipv6(address)) => address.is_loopback(),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_only_travel_encrypted_or_on_this_machine() {
        for base in [
            "https://vault.example.com",
            "https://10.0.0.8:8200",
            "http://127.0.0.1:8200",
            "http://[::1]:8200/",
            "http://localhost:8200",
        ] {
            assert!(Api::new(base, None).is_ok(), "{base}");
        }
        for base in [
            "http://vault.example.com",
            "http://10.0.0.8:8200",
            "http://localhost.evil.test",
            "https://user:pw@vault.example.com",
            "https://vault.example.com?x=1",
            "ftp://127.0.0.1",
            "vault",
        ] {
            assert!(Api::new(base, None).is_err(), "{base}");
        }
    }
}
