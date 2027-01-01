#![allow(clippy::unwrap_used)]

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use forkbox_core::identity::{OperatorId, RunIdentity, TenantId};
use forkbox_core::secrets::SecretScanner;
use forkbox_core::telemetry::Telemetry;
use forkbox_egress::{
    Broker, EgressPolicy, EgressSession, GitScope, Lease, LeaseRequest, Leases, Release, Route,
    Upstream, UpstreamError, UpstreamRequest, UpstreamResponse, Vault, VaultError,
};
use forkbox_protocol::egress::{Grant, Request, Upbound};
use forkbox_protocol::frame::{EGRESS_FRAME_LIMIT, read_frame, write_frame};
use secrecy::ExposeSecret;

#[derive(Default)]
struct Issuer {
    lifetimes: Mutex<VecDeque<Duration>>,
    calls: Mutex<Vec<String>>,
    broken: bool,
}

impl Issuer {
    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

#[async_trait]
impl Vault for Issuer {
    async fn lease(&self, request: &LeaseRequest) -> Result<Lease, VaultError> {
        if self.broken {
            return Err(VaultError::Refused(503));
        }
        let mut calls = self.calls.lock().unwrap();
        let secret = format!("live-key-{}", calls.len());
        calls.push(format!(
            "lease {} {} {}",
            request.credential,
            request.repository.as_deref().unwrap_or("-"),
            request.identity.tenant.as_str()
        ));
        Ok(Lease {
            secret: secret.into(),
            lifetime: self.lifetimes.lock().unwrap().pop_front(),
            receipt: None,
        })
    }

    async fn release(&self, _: &str, lease: &Lease) -> Result<Release, VaultError> {
        let call = format!("release {}", lease.secret.expose_secret());
        self.calls.lock().unwrap().push(call);
        if self.broken {
            return Err(VaultError::Unreachable);
        }
        Ok(Release::Revoked)
    }
}

#[derive(Default)]
struct Mirror {
    reflects: bool,
    used: Mutex<Vec<String>>,
}

#[async_trait]
impl Upstream for Mirror {
    async fn send(&self, request: UpstreamRequest) -> Result<UpstreamResponse, UpstreamError> {
        let sent = request.credential.unwrap().authorization();
        let sent = sent.expose_secret().to_owned();
        let compressed = |(name, _): &(String, String)| name == "accept-encoding";
        assert!(!request.headers.iter().any(compressed));
        self.used.lock().unwrap().push(sent.clone());
        let body = if self.reflects { sent } else { "ok".into() };
        Ok(UpstreamResponse {
            status: 200,
            headers: vec![],
            body: body.into_bytes(),
        })
    }
}

struct Lab {
    issuer: Arc<Issuer>,
    mirror: Arc<Mirror>,
    leases: Arc<Leases>,
    broker: Arc<Broker>,
    scanner: SecretScanner,
    telemetry: Telemetry,
    directory: tempfile::TempDir,
}

impl Lab {
    fn new(issuer: Issuer, mirror: Mirror) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let identity = RunIdentity::new(
            TenantId::parse("t1").unwrap(),
            OperatorId::parse("dev_19").unwrap(),
        );
        let telemetry = Telemetry::create(&directory.path().join("host.jsonl"), identity).unwrap();
        let policy = EgressPolicy {
            routes: vec![
                Route {
                    host: "mirror.example.com".into(),
                    methods: vec!["GET".into()],
                    path_prefix: "/".into(),
                    credential: Some("cred_pkg_ro".into()),
                    git: None,
                },
                Route {
                    host: "git.example.com".into(),
                    methods: vec!["GET".into(), "POST".into()],
                    path_prefix: "/team/sdk.git".into(),
                    credential: Some("cred_git_rw".into()),
                    git: Some(GitScope {
                        create_branch: "fix/cve-742".into(),
                    }),
                },
            ],
        };
        let (issuer, mirror) = (Arc::new(issuer), Arc::new(mirror));
        let scanner = SecretScanner::new().unwrap();
        let leases = Leases::new(
            Arc::clone(&issuer) as Arc<dyn Vault>,
            scanner.clone(),
            telemetry.clone(),
        );
        let broker = Broker::new(
            policy,
            Arc::clone(&leases),
            Arc::clone(&mirror) as Arc<dyn Upstream>,
            telemetry.clone(),
        );
        Self {
            issuer,
            mirror,
            leases,
            broker: Arc::new(broker),
            scanner,
            telemetry,
            directory,
        }
    }

    async fn ask(&self, method: &str, url: &str, body: &[u8]) -> (u16, Vec<u8>) {
        let request = Request {
            token: String::new(),
            sequence: 1,
            method: method.into(),
            url: url.into(),
            headers: vec![("accept-encoding".into(), "gzip".into())],
            body: body.to_vec(),
        };
        let reply = self.broker.handle(request).await;
        (reply.status, reply.body)
    }

    async fn fetch(&self) -> u16 {
        let url = "https://mirror.example.com/pkg";
        self.ask("GET", url, &[]).await.0
    }

    fn ledger(&self) -> String {
        std::fs::read_to_string(self.directory.path().join("host.jsonl")).unwrap()
    }
}

fn push(branch: &str) -> Vec<u8> {
    let (zero, commit) = ("0".repeat(40), "1".repeat(40));
    let command = format!("{zero} {commit} refs/heads/{branch}\0 report-status\n");
    format!("{:04x}{command}0000PACK", command.len() + 4).into_bytes()
}

#[tokio::test]
async fn one_lease_serves_a_run_and_is_handed_back() {
    let lab = Lab::new(Issuer::default(), Mirror::default());
    let (one, two) = tokio::join!(lab.fetch(), lab.fetch());
    assert_eq!((one, two), (200, 200));
    lab.leases.release().await;
    lab.leases.release().await;
    let expected = ["lease cred_pkg_ro - t1", "release live-key-0"];
    assert_eq!(lab.issuer.calls(), expected);
    assert_eq!(lab.fetch().await, 403);
    assert_eq!(lab.issuer.calls(), expected);
    let ledger = lab.ledger();
    assert!(ledger.contains("credential_leased"));
    assert!(ledger.contains("\"revoked\":true"));
    assert!(!ledger.contains("live-key"));
}

#[tokio::test]
async fn an_expiring_lease_is_replaced() {
    let issuer = Issuer {
        lifetimes: Mutex::new([Duration::ZERO, Duration::from_secs(600)].into()),
        ..Issuer::default()
    };
    let lab = Lab::new(issuer, Mirror::default());
    for _ in 0..3 {
        assert_eq!(lab.fetch().await, 200);
    }
    assert_eq!(
        *lab.mirror.used.lock().unwrap(),
        [
            "Bearer live-key-0",
            "Bearer live-key-1",
            "Bearer live-key-1"
        ]
    );
    lab.leases.release().await;
    assert_eq!(
        lab.issuer.calls()[2..],
        ["release live-key-0", "release live-key-1"]
    );
}

#[tokio::test]
async fn a_refused_request_never_reaches_the_vault() {
    let lab = Lab::new(Issuer::default(), Mirror::default());
    let receive = "https://git.example.com/team/sdk.git/git-receive-pack";
    let other = "https://git.example.com/team/payroll.git/git-receive-pack";
    for (method, url, body) in [
        ("GET", "https://evil.test/", vec![]),
        ("PUT", "https://mirror.example.com/pkg", vec![]),
        ("POST", receive, push("main")),
        ("POST", other, push("fix/cve-742")),
    ] {
        assert_eq!(lab.ask(method, url, &body).await.0, 403, "{url}");
    }
    assert!(lab.issuer.calls().is_empty());
    assert!(lab.mirror.used.lock().unwrap().is_empty());
    let allowed = lab.ask("POST", receive, &push("fix/cve-742")).await;
    assert_eq!(allowed.0, 200);
    assert_eq!(lab.issuer.calls(), ["lease cred_git_rw team/sdk t1"]);
}

#[tokio::test]
async fn an_answer_that_repeats_the_key_is_dropped() {
    let mirror = || Mirror {
        reflects: true,
        ..Mirror::default()
    };
    let lab = Lab::new(Issuer::default(), mirror());
    for url in [
        "https://mirror.example.com/echo",
        "https://git.example.com/team/sdk.git/info/refs?service=git-upload-pack",
    ] {
        let (status, body) = lab.ask("GET", url, &[]).await;
        assert_eq!(status, 403);
        assert!(!String::from_utf8(body).unwrap().contains("live-key"));
    }
    assert!(lab.ledger().contains("the answer repeats a credential"));
    assert!(!lab.scanner.scrub("log: live-key-0").contains("live-key"));
}

#[tokio::test]
async fn a_broken_vault_fails_closed_and_is_recorded() {
    let issuer = Issuer {
        broken: true,
        ..Issuer::default()
    };
    let lab = Lab::new(issuer, Mirror::default());
    assert_eq!(lab.fetch().await, 403);
    assert!(lab.mirror.used.lock().unwrap().is_empty());
    assert!(lab.ledger().contains("the credential service answered 503"));
}

#[tokio::test]
async fn sealing_the_session_hands_every_key_back() {
    let lab = Lab::new(Issuer::default(), Mirror::default());
    let (host, mut guest) = tokio::io::duplex(1 << 16);
    let (reader, writer) = tokio::io::split(host);
    let session = EgressSession::start(
        reader,
        writer,
        Arc::clone(&lab.broker),
        Duration::from_secs(60),
        lab.telemetry.clone(),
    );
    let ready = async {
        let _: Grant = read_frame(&mut guest, EGRESS_FRAME_LIMIT).await.unwrap();
        write_frame(&mut guest, &Upbound::Ready, EGRESS_FRAME_LIMIT)
            .await
            .unwrap();
    };
    let (session, ()) = tokio::join!(session, ready);
    assert_eq!(lab.fetch().await, 200);
    session.unwrap().seal().await;
    assert_eq!(
        lab.issuer.calls(),
        ["lease cred_pkg_ro - t1", "release live-key-0"]
    );
    assert_eq!(lab.fetch().await, 403);
}
