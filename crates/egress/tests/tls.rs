#![allow(clippy::unwrap_used)]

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
use forkbox_protocol::egress::{Downbound, Grant, Upbound};
use forkbox_protocol::frame::{EGRESS_FRAME_LIMIT, read_frame, write_frame};
use secrecy::ExposeSecret;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf, duplex, split};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::crypto::ring;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

const HOST: &str = "mirror.example.com";

#[derive(Default)]
struct Recorder(Mutex<Vec<(String, Option<String>)>>);

#[async_trait]
impl Upstream for Recorder {
    async fn send(&self, request: UpstreamRequest) -> Result<UpstreamResponse, UpstreamError> {
        assert!(request.headers.is_empty());
        let key = request
            .credential
            .map(|credential| credential.authorization());
        let key = key.map(|key| key.expose_secret().to_owned());
        self.0.lock().unwrap().push((request.url.into(), key));
        Ok(UpstreamResponse {
            status: 200,
            headers: vec![],
            body: vec![b'x'; 100_000],
        })
    }
}

struct Planted;

#[async_trait]
impl Vault for Planted {
    async fn lease(&self, _: &LeaseRequest) -> Result<Lease, VaultError> {
        Ok(Lease::lasting("planted"))
    }
}

struct Guest {
    grant: Grant,
    session: EgressSession,
    reader: ReadHalf<DuplexStream>,
    writer: WriteHalf<DuplexStream>,
    upstream: Arc<Recorder>,
    directory: tempfile::TempDir,
}

impl Guest {
    async fn start() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let identity = RunIdentity::new(
            TenantId::parse("t1").unwrap(),
            OperatorId::parse("dev_19").unwrap(),
        );
        let telemetry = Telemetry::create(&directory.path().join("host.jsonl"), identity).unwrap();
        let policy = EgressPolicy {
            routes: vec![Route {
                host: HOST.into(),
                methods: vec!["GET".into()],
                path_prefix: "/".into(),
                credential: Some("cred_pkg_ro".into()),
                git: None,
            }],
        };
        let upstream = Arc::new(Recorder::default());
        let broker = Broker::new(
            policy,
            Leases::new(
                Arc::new(Planted),
                SecretScanner::new().unwrap(),
                telemetry.clone(),
            ),
            Arc::clone(&upstream) as Arc<dyn Upstream>,
            telemetry.clone(),
        );
        let (host, guest) = duplex(1 << 16);
        let (host_reader, host_writer) = split(host);
        let (mut reader, mut writer) = split(guest);
        let lifetime = Duration::from_secs(60);
        let session = EgressSession::start(
            host_reader,
            host_writer,
            Arc::new(broker),
            lifetime,
            telemetry,
        );
        let handshake = async {
            let grant = read_frame(&mut reader, EGRESS_FRAME_LIMIT).await.unwrap();
            write_frame(&mut writer, &Upbound::Ready, EGRESS_FRAME_LIMIT)
                .await
                .unwrap();
            grant
        };
        let (session, grant) = tokio::join!(session, handshake);
        Self {
            grant,
            session: session.unwrap(),
            reader,
            writer,
            upstream,
            directory,
        }
    }

    async fn push(&mut self, frame: Upbound) {
        write_frame(&mut self.writer, &frame, EGRESS_FRAME_LIMIT)
            .await
            .unwrap();
    }

    async fn carry(&mut self, connection: u64, stream: DuplexStream) {
        let (mut reader, mut writer) = split(stream);
        self.push(Upbound::TlsOpened {
            token: self.grant.token.clone(),
            sequence: connection,
        })
        .await;
        let outward = async {
            let mut chunk = [0; 4096];
            while let Ok(read @ 1..) = reader.read(&mut chunk).await {
                let bytes = chunk[..read].to_vec();
                let frame = Upbound::TlsData { connection, bytes };
                write_frame(&mut self.writer, &frame, EGRESS_FRAME_LIMIT)
                    .await
                    .unwrap();
            }
            let frame = Upbound::TlsClosed { connection };
            write_frame(&mut self.writer, &frame, EGRESS_FRAME_LIMIT)
                .await
                .unwrap();
        };
        let inward = async {
            while let Downbound::TlsData { bytes, .. } =
                read_frame(&mut self.reader, EGRESS_FRAME_LIMIT)
                    .await
                    .unwrap()
            {
                let _ = writer.write_all(&bytes).await;
            }
            let _ = writer.shutdown().await;
        };
        tokio::join!(outward, inward);
    }

    async fn https(&mut self, connection: u64, name: &str, request: &str) -> Option<String> {
        let connector = connector(&self.grant.authority);
        let name = ServerName::try_from(name.to_owned()).unwrap();
        let (near, far) = duplex(1 << 16);
        let client = async {
            let mut stream = connector.connect(name, near).await.ok()?;
            stream.write_all(request.as_bytes()).await.unwrap();
            let mut response = Vec::new();
            stream.read_to_end(&mut response).await.unwrap();
            Some(String::from_utf8(response).unwrap())
        };
        tokio::join!(client, self.carry(connection, far)).0
    }

    fn ledger(&self) -> String {
        std::fs::read_to_string(self.directory.path().join("host.jsonl")).unwrap()
    }
}

#[allow(deprecated)]
fn connector(authority: &str) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(authority.as_bytes()).unwrap())
        .unwrap();
    let config = ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    TlsConnector::from(Arc::new(config))
}

fn request(line: &str, host: &str) -> String {
    format!(
        "{line} HTTP/1.1\r\nhost: {host}\r\nauthorization: Bearer guest\r\nconnection: close\r\n\r\n"
    )
}

#[tokio::test]
async fn https_is_opened_checked_and_given_the_key_outside() {
    let mut guest = Guest::start().await;
    assert_eq!(guest.grant.hosts, [HOST]);
    assert!(!guest.grant.authority.contains("PRIVATE KEY"));
    let reply = guest.https(1, HOST, &request("GET /pkg?v=1", HOST)).await;
    let reply = reply.unwrap();
    assert!(reply.starts_with("HTTP/1.1 200") && reply.len() > 100_000);
    assert!(!reply.contains("planted"));
    assert_eq!(
        *guest.upstream.0.lock().unwrap(),
        [(
            "https://mirror.example.com/pkg?v=1".to_owned(),
            Some("Bearer planted".to_owned())
        )]
    );
}

#[tokio::test]
async fn encryption_hides_nothing_from_the_allowlist() {
    let mut guest = Guest::start().await;
    let attempts = [
        request("POST /pkg", HOST),
        request("GET /", "evil.test"),
        request("GET /", "169.254.169.254"),
        request("GET /", "user@mirror.example.com"),
        request("GET http://evil.test/", HOST),
        request("CONNECT evil.test:443", HOST),
    ];
    for (connection, attempt) in (1..).zip(&attempts) {
        let reply = guest.https(connection, HOST, attempt).await.unwrap();
        assert!(reply.starts_with("HTTP/1.1 403"), "{attempt}\n{reply}");
    }
    assert!(guest.upstream.0.lock().unwrap().is_empty());
    let denied = guest.ledger().matches("egress_denied").count();
    assert_eq!(denied, attempts.len());
}

#[tokio::test]
async fn the_certificate_covers_only_allowed_hosts() {
    let mut guest = Guest::start().await;
    let reply = guest.https(1, "evil.test", "").await;
    assert_eq!(reply, None);
}

#[tokio::test]
async fn traffic_that_cannot_be_inspected_is_dropped() {
    let mut guest = Guest::start().await;
    let (mut near, far) = duplex(1 << 16);
    let client = async {
        near.write_all(b"SSH-2.0-tunnel\r\n").await.unwrap();
        near.shutdown().await.unwrap();
        let mut reply = Vec::new();
        near.read_to_end(&mut reply).await.unwrap();
        reply
    };
    let (reply, ()) = tokio::join!(client, guest.carry(1, far));
    assert!(!String::from_utf8_lossy(&reply).contains("SSH"));
    assert!(guest.ledger().contains("could not open this connection"));
}

#[tokio::test]
async fn a_connection_needs_a_fresh_ticket_and_dies_when_sealed() {
    let mut guest = Guest::start().await;
    let token = guest.grant.token.clone();
    for (token, sequence) in [("stolen", 1), (&token, 1), (&token, 1)] {
        let token = token.to_owned();
        guest.push(Upbound::TlsOpened { token, sequence }).await;
    }
    for _ in 0..2 {
        let frame = read_frame(&mut guest.reader, EGRESS_FRAME_LIMIT).await;
        assert!(matches!(
            frame.unwrap(),
            Downbound::TlsClosed { connection: 1 }
        ));
    }
    assert_eq!(guest.ledger().matches("capability_denied").count(), 2);
    guest.session.seal().await;
    let after = read_frame::<Downbound, _>(&mut guest.reader, EGRESS_FRAME_LIMIT).await;
    assert!(after.is_err());
}

#[tokio::test]
async fn open_connections_are_capped() {
    let mut guest = Guest::start().await;
    for sequence in 1..=65 {
        let token = guest.grant.token.clone();
        guest.push(Upbound::TlsOpened { token, sequence }).await;
    }
    let frame = read_frame(&mut guest.reader, EGRESS_FRAME_LIMIT).await;
    assert!(matches!(
        frame.unwrap(),
        Downbound::TlsClosed { connection: 65 }
    ));
}
