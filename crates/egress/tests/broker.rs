#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use forkbox_core::identity::{OperatorId, RunIdentity, TenantId};
use forkbox_core::secrets::SecretScanner;
use forkbox_core::telemetry::Telemetry;
use forkbox_egress::{
    Broker, EgressPolicy, EgressSession, Lease, LeaseRequest, Leases, Route, Upstream,
    UpstreamError, UpstreamRequest, UpstreamResponse, Vault, VaultError,
};
use forkbox_protocol::egress::{Downbound, Grant, Request, Upbound};
use forkbox_protocol::frame::{EGRESS_FRAME_LIMIT, read_frame, write_frame};
use secrecy::ExposeSecret;

struct Seen {
    url: String,
    headers: Vec<(String, String)>,
    credential: Option<String>,
}

#[derive(Default)]
struct FakeUpstream {
    redirects: HashMap<String, String>,
    seen: Mutex<Vec<Seen>>,
}

#[async_trait]
impl Upstream for FakeUpstream {
    async fn send(&self, request: UpstreamRequest) -> Result<UpstreamResponse, UpstreamError> {
        let url = request.url.to_string();
        let location = self.redirects.get(&url).cloned();
        self.seen.lock().unwrap().push(Seen {
            url,
            headers: request.headers,
            credential: request
                .credential
                .map(|credential| credential.authorization().expose_secret().to_owned()),
        });
        let mut headers = vec![("set-cookie".to_owned(), "session=1".to_owned())];
        let status = if location.is_some() { 302 } else { 200 };
        headers.extend(location.map(|target| ("location".to_owned(), target)));
        Ok(UpstreamResponse {
            status,
            headers,
            body: b"ok".to_vec(),
        })
    }
}

struct FakeVault;

#[async_trait]
impl Vault for FakeVault {
    async fn lease(&self, request: &LeaseRequest) -> Result<Lease, VaultError> {
        Ok(Lease::lasting(format!("value-of-{}", request.credential)))
    }
}

struct Fixture {
    broker: Arc<Broker>,
    upstream: Arc<FakeUpstream>,
    telemetry: Telemetry,
    directory: tempfile::TempDir,
}

impl Fixture {
    fn new(redirects: &[(&str, &str)]) -> Self {
        let route = |host: &str, credential: Option<&str>| Route {
            host: host.into(),
            methods: vec!["GET".into()],
            path_prefix: "/".into(),
            credential: credential.map(Into::into),
            git: None,
        };
        let policy = EgressPolicy {
            routes: vec![
                route("mirror.example.com", Some("cred_pkg_ro")),
                route("cdn.example.com", None),
            ],
        };
        let upstream = Arc::new(FakeUpstream {
            redirects: redirects
                .iter()
                .map(|(from, to)| ((*from).to_owned(), (*to).to_owned()))
                .collect(),
            ..FakeUpstream::default()
        });
        let directory = tempfile::tempdir().unwrap();
        let identity = RunIdentity::new(
            TenantId::parse("t1").unwrap(),
            OperatorId::parse("dev_19").unwrap(),
        );
        let telemetry = Telemetry::create(&directory.path().join("host.jsonl"), identity).unwrap();
        let broker = Broker::new(
            policy,
            Leases::new(
                Arc::new(FakeVault),
                SecretScanner::new().unwrap(),
                telemetry.clone(),
            ),
            Arc::clone(&upstream) as Arc<dyn Upstream>,
            telemetry.clone(),
        );
        Self {
            broker: Arc::new(broker),
            upstream,
            telemetry,
            directory,
        }
    }

    fn ledger(&self) -> String {
        std::fs::read_to_string(self.directory.path().join("host.jsonl")).unwrap()
    }
}

fn request(token: &str, sequence: u64, url: &str) -> Request {
    Request {
        token: token.into(),
        sequence,
        method: "GET".into(),
        url: url.into(),
        headers: vec![
            ("Authorization".into(), "Bearer guest".into()),
            ("X-Forwarded-For".into(), "10.0.0.1".into()),
            ("Accept".into(), "*/*".into()),
        ],
        body: vec![],
    }
}

#[tokio::test]
async fn injects_the_credential_outbound_only() {
    let fixture = Fixture::new(&[]);
    let reply = fixture
        .broker
        .handle(request("", 1, "http://mirror.example.com/pkg"))
        .await;
    assert_eq!(reply.status, 200);
    assert!(reply.headers.is_empty());
    let seen = fixture.upstream.seen.lock().unwrap();
    assert_eq!(
        seen[0].credential.as_deref(),
        Some("Bearer value-of-cred_pkg_ro")
    );
    assert_eq!(seen[0].headers, [("Accept".to_owned(), "*/*".to_owned())]);
    assert!(!fixture.ledger().contains("value-of"));
}

#[tokio::test]
async fn drops_the_credential_on_a_cross_host_redirect() {
    let fixture = Fixture::new(&[(
        "https://mirror.example.com/pkg",
        "https://cdn.example.com/blob",
    )]);
    let reply = fixture
        .broker
        .handle(request("", 1, "http://mirror.example.com/pkg"))
        .await;
    assert_eq!(reply.status, 200);
    let seen = fixture.upstream.seen.lock().unwrap();
    assert_eq!(seen[1].url, "https://cdn.example.com/blob");
    assert_eq!(seen[1].credential, None);
}

#[tokio::test]
async fn rechecks_every_redirect_target() {
    for target in ["https://10.0.0.5/", "https://evil.test/"] {
        let fixture = Fixture::new(&[("https://mirror.example.com/pkg", target)]);
        let reply = fixture
            .broker
            .handle(request("", 1, "http://mirror.example.com/pkg"))
            .await;
        assert_eq!(reply.status, 403, "{target}");
        assert_eq!(fixture.upstream.seen.lock().unwrap().len(), 1);
        assert!(fixture.ledger().contains("egress_denied"));
    }
}

#[tokio::test]
async fn session_refuses_replay_and_dies_when_sealed() {
    let fixture = Fixture::new(&[]);
    let (host, mut guest) = tokio::io::duplex(1 << 16);
    let (reader, writer) = tokio::io::split(host);
    let session = EgressSession::start(
        reader,
        writer,
        Arc::clone(&fixture.broker),
        Duration::from_secs(60),
        fixture.telemetry.clone(),
    );
    let handshake = async {
        let grant: Grant = read_frame(&mut guest, EGRESS_FRAME_LIMIT).await.unwrap();
        write_frame(&mut guest, &Upbound::Ready, EGRESS_FRAME_LIMIT)
            .await
            .unwrap();
        grant
    };
    let (session, grant) = tokio::join!(session, handshake);
    let session = session.unwrap();

    for expected in [200, 403] {
        let frame = Upbound::Request(request(&grant.token, 1, "http://cdn.example.com/a"));
        write_frame(&mut guest, &frame, EGRESS_FRAME_LIMIT)
            .await
            .unwrap();
        let frame: Downbound = read_frame(&mut guest, EGRESS_FRAME_LIMIT).await.unwrap();
        let Downbound::Reply(reply) = frame else {
            panic!("expected a reply");
        };
        assert_eq!(reply.status, expected);
    }
    assert!(fixture.ledger().contains("capability_denied"));

    session.seal().await;
    let after = read_frame::<Downbound, _>(&mut guest, EGRESS_FRAME_LIMIT).await;
    assert!(after.is_err());
    assert_eq!(fixture.upstream.seen.lock().unwrap().len(), 1);
}
