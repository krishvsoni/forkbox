use std::error::Error;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderName, HeaderValue};
use reqwest::{Client, Method, redirect};
use secrecy::ExposeSecret;
use thiserror::Error;
use url::{Host, Url};

use crate::address::is_public;
use crate::credential::Credential;

const CONNECT_DEADLINE: Duration = Duration::from_secs(10);
const REQUEST_DEADLINE: Duration = Duration::from_secs(60);

#[derive(Debug, Error)]
pub enum UpstreamError {
    #[error("destination resolves to a non-public address")]
    NonPublicAddress,
    #[error("request could not be built")]
    InvalidRequest,
    #[error("response is over the size limit")]
    TooLarge,
    #[error("upstream is unreachable")]
    Unreachable,
}

pub struct UpstreamRequest {
    pub method: String,
    pub url: Url,
    pub headers: Vec<(String, String)>,
    pub credential: Option<Credential>,
    pub body: Vec<u8>,
    pub response_limit: usize,
}

#[derive(Debug)]
pub struct UpstreamResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[async_trait]
pub trait Upstream: Send + Sync {
    async fn send(&self, request: UpstreamRequest) -> Result<UpstreamResponse, UpstreamError>;
}

pub struct HttpsUpstream {
    client: Client,
}

impl HttpsUpstream {
    pub fn new() -> Result<Self, reqwest::Error> {
        let client = Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(redirect::Policy::none())
            .dns_resolver(Arc::new(PublicResolver))
            .connect_timeout(CONNECT_DEADLINE)
            .timeout(REQUEST_DEADLINE)
            .build()?;
        Ok(Self { client })
    }
}

#[async_trait]
impl Upstream for HttpsUpstream {
    async fn send(&self, request: UpstreamRequest) -> Result<UpstreamResponse, UpstreamError> {
        if !matches!(request.url.host(), Some(Host::Domain(_))) {
            return Err(UpstreamError::NonPublicAddress);
        }
        let method = Method::from_bytes(request.method.as_bytes())
            .map_err(|_| UpstreamError::InvalidRequest)?;
        let headers = header_map(&request)?;
        let mut response = self
            .client
            .request(method, request.url)
            .headers(headers)
            .body(request.body)
            .send()
            .await
            .map_err(|error| classify(&error))?;
        let status = response.status().as_u16();
        let headers = response
            .headers()
            .iter()
            .filter_map(|(name, value)| Some((name.to_string(), value.to_str().ok()?.to_owned())))
            .collect();
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|error| classify(&error))? {
            if body.len() + chunk.len() > request.response_limit {
                return Err(UpstreamError::TooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(UpstreamResponse {
            status,
            headers,
            body,
        })
    }
}

fn header_map(request: &UpstreamRequest) -> Result<HeaderMap, UpstreamError> {
    let mut headers = HeaderMap::new();
    for (name, value) in &request.headers {
        let name = HeaderName::from_bytes(name.as_bytes());
        let value = HeaderValue::from_str(value);
        let (Ok(name), Ok(value)) = (name, value) else {
            return Err(UpstreamError::InvalidRequest);
        };
        headers.append(name, value);
    }
    if let Some(credential) = &request.credential {
        let mut value = HeaderValue::from_str(credential.authorization().expose_secret())
            .map_err(|_| UpstreamError::InvalidRequest)?;
        value.set_sensitive(true);
        headers.insert(AUTHORIZATION, value);
    }
    Ok(headers)
}

#[derive(Debug, Error)]
#[error("non-public address")]
struct NonPublicAddress;

struct PublicResolver;

impl Resolve for PublicResolver {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let resolved = tokio::net::lookup_host((name.as_str(), 0)).await?;
            Ok(Box::new(approve(resolved.collect())?.into_iter()) as Addrs)
        })
    }
}

fn approve(resolved: Vec<SocketAddr>) -> Result<Vec<SocketAddr>, NonPublicAddress> {
    if resolved.is_empty() || !resolved.iter().all(|address| is_public(address.ip())) {
        return Err(NonPublicAddress);
    }
    Ok(resolved)
}

fn classify(error: &reqwest::Error) -> UpstreamError {
    let mut source = error.source();
    while let Some(cause) = source {
        if cause.is::<NonPublicAddress>() {
            return UpstreamError::NonPublicAddress;
        }
        source = cause.source();
    }
    UpstreamError::Unreachable
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn refuses_private_destinations_by_name_and_by_address() {
        for url in [
            "https://localhost/",
            "https://127.0.0.1/",
            "https://169.254.169.254/",
            "https://[fd00:ec2::254]/",
        ] {
            let request = UpstreamRequest {
                method: "GET".into(),
                url: Url::parse(url).unwrap(),
                headers: vec![],
                credential: None,
                body: vec![],
                response_limit: 1024,
            };
            let sent = HttpsUpstream::new().unwrap().send(request).await;
            let error = sent.unwrap_err();
            assert!(matches!(error, UpstreamError::NonPublicAddress), "{error}");
        }
    }

    #[test]
    fn one_private_answer_spoils_the_whole_lookup() {
        let answer = |addresses: &[&str]| {
            let parsed = addresses.iter().map(|address| address.parse().unwrap());
            approve(parsed.collect())
        };
        let public = ["1.1.1.1:0", "[2606:4700::1111]:0"];
        assert_eq!(answer(&public).unwrap().len(), 2);
        assert!(answer(&["1.1.1.1:0", "10.0.0.5:0"]).is_err());
        assert!(answer(&["[fe80::1]:0"]).is_err());
        assert!(answer(&[]).is_err());
    }
}
