use std::collections::BTreeSet;
use std::sync::Arc;

use forkbox_core::denial::EgressDenial;
use forkbox_core::event::HostEvent;
use forkbox_core::telemetry::Telemetry;
use forkbox_protocol::egress::{RESPONSE_BODY_LIMIT, Reply, Request};
use url::Url;

use crate::leases::Leases;
use crate::route::{EgressPolicy, Refusal, Route};
use crate::upstream::{Upstream, UpstreamError, UpstreamRequest, UpstreamResponse};

const MAX_REDIRECTS: usize = 5;
const ENCODING: &str = "accept-encoding";
const REQUEST_HEADERS: [&str; 6] = [
    "accept",
    ENCODING,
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
    leases: Arc<Leases>,
    upstream: Arc<dyn Upstream>,
    telemetry: Telemetry,
}

struct Denied {
    kind: EgressDenial,
    target: String,
    reason: String,
    status: u16,
}

impl Broker {
    pub fn new(
        policy: EgressPolicy,
        leases: Arc<Leases>,
        upstream: Arc<dyn Upstream>,
        telemetry: Telemetry,
    ) -> Self {
        Self {
            policy,
            leases,
            upstream,
            telemetry,
        }
    }

    pub(crate) fn hosts(&self) -> Vec<String> {
        let hosts = self.policy.routes.iter().map(|route| route.host.clone());
        hosts.collect::<BTreeSet<_>>().into_iter().collect()
    }

    pub(crate) async fn release(&self) {
        self.leases.release().await;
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
                    kind: denied.kind,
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
                return Err(Denied::new(
                    &url,
                    EgressDenial::Redirect,
                    "redirect of a request with side effects",
                ));
            }
            let next = url
                .join(location)
                .map_err(|_| Denied::new(&url, EgressDenial::Redirect, "malformed redirect"))?;
            let target = next.to_string();
            (url, route) = self
                .policy
                .decide_url(&method, next)
                .map_err(|refusal| Denied {
                    kind: EgressDenial::Redirect,
                    ..Denied::by_policy(&target, &refusal)
                })?;
        }
        Err(Denied::new(
            &url,
            EgressDenial::Redirect,
            "too many redirects",
        ))
    }

    async fn send(
        &self,
        method: &str,
        url: &Url,
        route: &Route,
        mut headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> Result<UpstreamResponse, Denied> {
        route
            .admit(method, url, &body)
            .map_err(|refusal| Denied::by_policy(url.as_str(), &refusal))?;
        let credential = match &route.credential {
            Some(name) => {
                headers.retain(|(header, _)| !header.eq_ignore_ascii_case(ENCODING));
                let leased = self.leases.obtain(name, route.repository()).await;
                Some(leased.map_err(|error| {
                    Denied::new(url, EgressDenial::KeyUnavailable, &error.to_string())
                })?)
            }
            None => None,
        };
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
                ..Denied::new(url, failure(&error), &error.to_string())
            })?;
        self.telemetry.record(HostEvent::EgressForwarded {
            method: method.to_owned(),
            host: url.host_str().unwrap_or_default().to_owned(),
            path: url.path().to_owned(),
            status: response.status,
            credential: route.credential.clone(),
        });
        let mut values = response.headers.iter().map(|(_, value)| value.as_bytes());
        if self.leases.leaks_into(&response.body)
            || values.any(|value| self.leases.leaks_into(value))
        {
            return Err(Denied::new(
                url,
                EgressDenial::RepeatedKey,
                "the answer repeats a credential",
            ));
        }
        Ok(response)
    }
}

impl Denied {
    fn new(url: &Url, kind: EgressDenial, reason: &str) -> Self {
        Self {
            kind,
            target: without_query(url.as_str()),
            reason: reason.to_owned(),
            status: 403,
        }
    }

    fn by_policy(target: &str, refusal: &Refusal) -> Self {
        Self {
            kind: refusal.kind(),
            target: without_query(target),
            reason: refusal.to_string(),
            status: 403,
        }
    }
}

fn failure(error: &UpstreamError) -> EgressDenial {
    match error {
        UpstreamError::NonPublicAddress => EgressDenial::PrivateAddress,
        _ => EgressDenial::UpstreamFailed,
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
