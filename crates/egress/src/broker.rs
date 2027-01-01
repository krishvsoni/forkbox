use std::collections::BTreeSet;
use std::sync::Arc;

use forkbox_core::event::HostEvent;
use forkbox_core::telemetry::Telemetry;
use forkbox_protocol::egress::{RESPONSE_BODY_LIMIT, Reply, Request};
use url::Url;

use crate::credential::Credential;
use crate::route::{EgressPolicy, Refusal, Route};
use crate::upstream::{Upstream, UpstreamRequest, UpstreamResponse};
use crate::vault::Vault;

const MAX_REDIRECTS: usize = 5;
const REQUEST_HEADERS: [&str; 6] = [
    "accept",
    "accept-encoding",
    "content-type",
    "git-protocol",
    "if-none-match",
    "user-agent",
];
const RESPONSE_HEADERS: [&str; 6] = [
    "cache-control",
    "content-encoding",
    "content-type",
    "etag",
    "last-modified",
    "vary",
];

pub struct Broker {
    policy: EgressPolicy,
    vault: Arc<dyn Vault>,
    upstream: Arc<dyn Upstream>,
    telemetry: Telemetry,
}

struct Denied {
    target: String,
    reason: String,
    status: u16,
}

impl Broker {
    pub fn new(
        policy: EgressPolicy,
        vault: Arc<dyn Vault>,
        upstream: Arc<dyn Upstream>,
        telemetry: Telemetry,
    ) -> Self {
        Self {
            policy,
            vault,
            upstream,
            telemetry,
        }
    }

    pub(crate) fn hosts(&self) -> Vec<String> {
        let hosts = self.policy.routes.iter().map(|route| route.host.clone());
        hosts.collect::<BTreeSet<_>>().into_iter().collect()
    }

    pub async fn handle(&self, request: Request) -> Reply {
        let sequence = request.sequence;
        let method: String = request.method.chars().take(16).collect();
        match self.forward(request).await {
            Ok(response) => Reply {
                sequence,
                status: response.status,
                headers: retain(response.headers, &RESPONSE_HEADERS),
                body: response.body,
            },
            Err(denied) => {
                self.telemetry.record(HostEvent::EgressDenied {
                    method,
                    target: denied.target,
                    reason: denied.reason,
                });
                refuse(sequence, denied.status)
            }
        }
    }

    async fn forward(&self, request: Request) -> Result<UpstreamResponse, Denied> {
        let headers = retain(request.headers, &REQUEST_HEADERS);
        let method = request.method;
        let (mut url, mut route) = self
            .policy
            .decide(&method, &request.url)
            .map_err(|refusal| Denied::by_policy(&request.url, &refusal))?;
        for _ in 0..=MAX_REDIRECTS {
            let response = self
                .send(&method, &url, route, headers.clone(), request.body.clone())
                .await?;
            let Some(location) = redirect_target(&response) else {
                return Ok(response);
            };
            if !matches!(method.as_str(), "GET" | "HEAD") {
                return Err(Denied::new(&url, "redirect of a request with side effects"));
            }
            let next = url
                .join(location)
                .map_err(|_| Denied::new(&url, "malformed redirect"))?;
            let target = next.to_string();
            (url, route) = self
                .policy
                .decide_url(&method, next)
                .map_err(|refusal| Denied::by_policy(&target, &refusal))?;
        }
        Err(Denied::new(&url, "too many redirects"))
    }

    async fn send(
        &self,
        method: &str,
        url: &Url,
        route: &Route,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> Result<UpstreamResponse, Denied> {
        route
            .admit(method, url, &body)
            .map_err(|refusal| Denied::by_policy(url.as_str(), &refusal))?;
        let secret = route
            .credential
            .as_deref()
            .map(|name| self.vault.reveal(name))
            .transpose()
            .map_err(|error| Denied::new(url, &error.to_string()))?;
        let credential = secret.map(if route.git.is_some() {
            Credential::GitToken
        } else {
            Credential::Bearer
        });
        let response = self
            .upstream
            .send(UpstreamRequest {
                method: method.to_owned(),
                url: url.clone(),
                headers,
                credential,
                body,
                response_limit: RESPONSE_BODY_LIMIT,
            })
            .await
            .map_err(|error| Denied {
                status: 502,
                ..Denied::new(url, &error.to_string())
            })?;
        self.telemetry.record(HostEvent::EgressForwarded {
            method: method.to_owned(),
            host: url.host_str().unwrap_or_default().to_owned(),
            path: url.path().to_owned(),
            status: response.status,
            credential: route.credential.clone(),
        });
        Ok(response)
    }
}

impl Denied {
    fn new(url: &Url, reason: &str) -> Self {
        Self {
            target: without_query(url.as_str()),
            reason: reason.to_owned(),
            status: 403,
        }
    }

    fn by_policy(target: &str, refusal: &Refusal) -> Self {
        Self {
            target: without_query(target),
            reason: refusal.to_string(),
            status: 403,
        }
    }
}

pub(crate) fn refuse(sequence: u64, status: u16) -> Reply {
    Reply {
        sequence,
        status,
        headers: vec![("content-type".into(), "text/plain".into())],
        body: b"refused by forkbox egress policy\n".to_vec(),
    }
}

fn redirect_target(response: &UpstreamResponse) -> Option<&str> {
    if !matches!(response.status, 301 | 302 | 303 | 307 | 308) {
        return None;
    }
    let location = |(name, _): &&(String, String)| name.eq_ignore_ascii_case("location");
    let found = response.headers.iter().find(location);
    found.map(|(_, value)| value.as_str())
}

fn retain(headers: Vec<(String, String)>, allowed: &[&str]) -> Vec<(String, String)> {
    headers
        .into_iter()
        .filter(|(name, _)| allowed.iter().any(|entry| name.eq_ignore_ascii_case(entry)))
        .collect()
}

fn without_query(target: &str) -> String {
    let end = target.find(['?', '#']).unwrap_or(target.len());
    target[..end].chars().take(256).collect()
}
