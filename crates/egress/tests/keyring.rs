#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use forkbox_core::identity::{OperatorId, RunIdentity, TenantId};
use forkbox_egress::{
    GithubSettings, Keyring, LeaseRequest, Release, Service, Source, Vault, VaultError,
    VaultSettings,
};
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use ring::signature::{RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};
use secrecy::ExposeSecret;
use serde_json::{Value, json};
use tokio::net::TcpListener;

const ROOT_TOKEN_VARIABLE: &str = "CARGO_PKG_NAME";

struct Call {
    line: String,
    key: String,
    body: Value,
}

struct Server {
    address: String,
    calls: Arc<Mutex<Vec<Call>>>,
}

impl Server {
    async fn start(status: u16, answer: Value) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        let calls = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&calls);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (seen, answer) = (Arc::clone(&seen), answer.clone());
                let service = service_fn(move |request: Request<Incoming>| {
                    let (seen, answer) = (Arc::clone(&seen), answer.clone());
                    async move {
                        record(request, &seen).await;
                        let body = Full::new(Bytes::from(answer.to_string()));
                        let response = Response::builder()
                            .status(status)
                            .header("location", "/stolen");
                        Ok::<_, Infallible>(response.body(body).unwrap())
                    }
                });
                tokio::spawn(http1::Builder::new().serve_connection(TokioIo::new(stream), service));
            }
        });
        Self { address, calls }
    }
}

async fn record(request: Request<Incoming>, seen: &Mutex<Vec<Call>>) {
    let (parts, body) = request.into_parts();
    let body = body.collect().await.unwrap().to_bytes();
    let key = ["x-vault-token", "authorization"]
        .iter()
        .find_map(|name| parts.headers.get(*name))
        .unwrap();
    seen.lock().unwrap().push(Call {
        line: format!("{} {}", parts.method, parts.uri),
        key: key.to_str().unwrap().to_owned(),
        body: serde_json::from_slice(&body).unwrap_or_default(),
    });
}

fn request(repository: Option<&str>) -> LeaseRequest {
    LeaseRequest {
        credential: "cred".into(),
        repository: repository.map(Into::into),
        identity: RunIdentity::new(
            TenantId::parse("t1").unwrap(),
            OperatorId::parse("dev_19").unwrap(),
        ),
    }
}

fn keyring(service: Service) -> Keyring {
    Keyring::load(&BTreeMap::from([("cred".into(), Source::Service(service))])).unwrap()
}

fn vault(address: &str) -> Keyring {
    keyring(Service::Vault(VaultSettings {
        address: address.into(),
        path: "database/creds/reader".into(),
        field: "password".into(),
        token_variable: ROOT_TOKEN_VARIABLE.into(),
        ca_file: None,
    }))
}

fn fixture(name: &str) -> std::path::PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    root.join("tests/fixtures").join(name)
}

fn github(address: &str) -> Keyring {
    keyring(Service::GithubApp(GithubSettings {
        app_id: 7,
        installation_id: 42,
        key_file: fixture("throwaway-app.pem"),
        api: address.into(),
    }))
}

#[tokio::test]
async fn a_vault_lease_is_read_and_revoked() {
    let answer = json!({
        "lease_id": "database/creds/reader/abc", "lease_duration": 300,
        "data": { "password": "issued-now" }
    });
    let server = Server::start(200, answer).await;
    let keyring = vault(&server.address);
    let lease = keyring.lease(&request(None)).await.unwrap();
    assert_eq!(lease.secret.expose_secret(), "issued-now");
    assert_eq!(lease.lifetime, Some(Duration::from_secs(300)));
    let released = keyring.release("cred", &lease).await.unwrap();
    assert_eq!(released, Release::Revoked);

    let calls = server.calls.lock().unwrap();
    assert_eq!(calls[0].line, "GET /v1/database/creds/reader");
    assert_eq!(calls[1].line, "PUT /v1/sys/leases/revoke");
    assert_eq!(calls[1].body["lease_id"], "database/creds/reader/abc");
    let token = std::env::var(ROOT_TOKEN_VARIABLE).unwrap();
    assert!(calls.iter().all(|call| call.key == token));
    let standing = keyring.standing_secrets();
    assert_eq!(standing[0].expose_secret(), token);
}

#[tokio::test]
async fn a_github_key_covers_one_repository() {
    let server = Server::start(201, json!({ "token": "ghs_issued" })).await;
    let keyring = github(&server.address);
    let lease = keyring.lease(&request(Some("team/sdk"))).await.unwrap();
    assert_eq!(lease.secret.expose_secret(), "ghs_issued");
    assert_eq!(lease.lifetime, Some(Duration::from_secs(3600)));
    keyring.release("cred", &lease).await.unwrap();
    let refused = keyring.lease(&request(None)).await;
    assert!(matches!(refused, Err(VaultError::NeedsRepository)));

    let calls = server.calls.lock().unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].line, "POST /app/installations/42/access_tokens");
    assert_eq!(
        calls[0].body,
        json!({ "repositories": ["sdk"], "permissions": { "contents": "write" } })
    );
    assert_eq!(calls[1].line, "DELETE /installation/token");
    assert_eq!(calls[1].key, "Bearer ghs_issued");
    assert_signed_proof(calls[0].key.strip_prefix("Bearer ").unwrap());
}

fn assert_signed_proof(proof: &str) {
    let (signed, signature) = proof.rsplit_once('.').unwrap();
    let public = std::fs::read(fixture("throwaway-app.pub.der")).unwrap();
    UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, public)
        .verify(
            signed.as_bytes(),
            &URL_SAFE_NO_PAD.decode(signature).unwrap(),
        )
        .unwrap();
    let (_, claims) = signed.split_once('.').unwrap();
    let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(claims).unwrap()).unwrap();
    assert_eq!(claims["iss"], "7");
    let lasts = claims["exp"].as_u64().unwrap() - claims["iat"].as_u64().unwrap();
    assert!(lasts <= 600);
}

#[tokio::test]
async fn refusals_redirects_and_empty_answers_give_no_key() {
    for status in [307, 403, 500] {
        let server = Server::start(status, json!({ "data": { "password": "no" } })).await;
        let refused = vault(&server.address).lease(&request(None)).await;
        assert!(matches!(refused, Err(VaultError::Refused(code)) if code == status));
        assert_eq!(server.calls.lock().unwrap().len(), 1);
    }
    let server = Server::start(200, json!({})).await;
    let empty = vault(&server.address).lease(&request(None)).await;
    assert!(matches!(empty, Err(VaultError::Malformed)));
    let empty = github(&server.address).lease(&request(Some("a/b"))).await;
    assert!(matches!(empty, Err(VaultError::Malformed)));
}

#[tokio::test]
async fn a_key_from_a_variable_is_only_forgotten() {
    let source = Source::Variable(ROOT_TOKEN_VARIABLE.into());
    let keyring = Keyring::load(&BTreeMap::from([("cred".into(), source)])).unwrap();
    let lease = keyring.lease(&request(None)).await.unwrap();
    assert!(lease.lifetime.is_none());
    let released = keyring.release("cred", &lease).await.unwrap();
    assert_eq!(released, Release::Forgotten);
    let missing = Source::Variable("FORKBOX_TEST_UNSET".into());
    let missing = Keyring::load(&BTreeMap::from([("cred".into(), missing)]));
    assert!(matches!(missing, Err(VaultError::Unset { .. })));
}

#[tokio::test]
#[ignore = "needs VAULT_ADDR and VAULT_TOKEN for an OpenBao or Vault server with database/creds/reader"]
async fn a_real_vault_issues_and_revokes() {
    let keyring = keyring(Service::Vault(VaultSettings {
        address: std::env::var("VAULT_ADDR").unwrap(),
        path: "database/creds/reader".into(),
        field: "password".into(),
        token_variable: "VAULT_TOKEN".into(),
        ca_file: None,
    }));
    let first = keyring.lease(&request(None)).await.unwrap();
    let second = keyring.lease(&request(None)).await.unwrap();
    assert_ne!(first.secret.expose_secret(), second.secret.expose_secret());
    assert!(first.lifetime.is_some());
    for lease in [first, second] {
        let released = keyring.release("cred", &lease).await.unwrap();
        assert_eq!(released, Release::Revoked);
    }
}
