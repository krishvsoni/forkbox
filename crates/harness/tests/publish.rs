#![allow(clippy::unwrap_used, clippy::panic)]

use std::future::pending;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use forkbox_core::identity::{OperatorId, TenantId};
use forkbox_core::isolation::Trust;
use forkbox_egress::{
    Lease, LeaseRequest, Release, Upstream, UpstreamError, UpstreamRequest, UpstreamResponse,
    Vault, VaultError,
};
use forkbox_harness::{
    Backends, Config, GIT_CREDENTIAL, Publication, PublishTarget, RunPlan, RunReport,
    ScriptedPlanner, SkillLibrary, Workflow, execute,
};
use forkbox_policy::{IsolationPolicy, PatchPolicy};
use forkbox_sandbox::{IsolationDriver, LocalDriver, Wall};
use secrecy::ExposeSecret;
use tokio::io::AsyncWriteExt;

const TOKEN: &str = "planted-git-token";
const AUTHORIZATION: &str = "Basic eC1hY2Nlc3MtdG9rZW46cGxhbnRlZC1naXQtdG9rZW4=";

fn harness_root() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../harness"))
}

#[derive(Default)]
struct PlantedVault {
    calls: Mutex<Vec<String>>,
}

#[async_trait]
impl Vault for PlantedVault {
    async fn lease(&self, request: &LeaseRequest) -> Result<Lease, VaultError> {
        assert_eq!(request.credential, GIT_CREDENTIAL);
        let repository = request.repository.as_deref().unwrap();
        self.calls
            .lock()
            .unwrap()
            .push(format!("lease {repository}"));
        Ok(Lease::lasting(TOKEN))
    }

    async fn release(&self, credential: &str, _: &Lease) -> Result<Release, VaultError> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("release {credential}"));
        Ok(Release::Revoked)
    }
}

struct GitServer {
    root: PathBuf,
    seen: Mutex<Vec<(String, Option<String>)>>,
}

#[async_trait]
impl Upstream for GitServer {
    async fn send(&self, request: UpstreamRequest) -> Result<UpstreamResponse, UpstreamError> {
        let authorization = request
            .credential
            .map(|credential| credential.authorization().expose_secret().to_owned());
        let line = format!("{} {}", request.method, request.url);
        self.seen.lock().unwrap().push((line, authorization));
        let header = |wanted: &str| {
            let found = request
                .headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(wanted));
            found.map(|(_, value)| value.clone()).unwrap_or_default()
        };
        let mut server = tokio::process::Command::new("git")
            .arg("http-backend")
            .env("GIT_PROJECT_ROOT", &self.root)
            .env("GIT_HTTP_EXPORT_ALL", "1")
            .env("REMOTE_USER", "robot")
            .env("PATH_INFO", request.url.path())
            .env("QUERY_STRING", request.url.query().unwrap_or_default())
            .env("REQUEST_METHOD", &request.method)
            .env("CONTENT_TYPE", header("content-type"))
            .env("CONTENT_LENGTH", request.body.len().to_string())
            .env("GIT_PROTOCOL", header("git-protocol"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = server.stdin.take().unwrap();
        stdin.write_all(&request.body).await.unwrap();
        drop(stdin);
        let output = server.wait_with_output().await.unwrap().stdout;
        let end = output
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .unwrap();
        let head = String::from_utf8_lossy(&output[..end]).into_owned();
        let headers: Vec<(String, String)> = head
            .lines()
            .filter_map(|line| line.split_once(": "))
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .collect();
        let status = headers.iter().find(|(name, _)| name == "Status");
        Ok(UpstreamResponse {
            status: status.map_or(200, |(_, value)| value[..3].parse().unwrap()),
            headers,
            body: output[end + 4..].to_vec(),
        })
    }
}

fn git(directory: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .current_dir(directory)
        .args(["-c", "core.autocrlf=false", "-c", "user.name=owner"])
        .args(["-c", "user.email=owner@example.com"])
        .args(args)
        .output()
        .unwrap();
    assert!(output.status.success(), "{args:?} {output:?}");
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

fn seed(scratch: &Path, source: &Path) -> PathBuf {
    let server = scratch.join("server");
    let repository = server.join("team/sdk.git");
    std::fs::create_dir_all(&repository).unwrap();
    git(&repository, &["init", "--quiet", "--bare", "-b", "main"]);
    git(&repository, &["config", "http.receivepack", "true"]);
    let work = scratch.join("work");
    for entry in walkdir::WalkDir::new(source) {
        let entry = entry.unwrap();
        let target = work.join(entry.path().strip_prefix(source).unwrap());
        if entry.file_type().is_dir() {
            std::fs::create_dir_all(target).unwrap();
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
    git(&work, &["init", "--quiet", "-b", "main"]);
    git(&work, &["add", "--all"]);
    git(&work, &["commit", "--quiet", "-m", "base"]);
    let remote = repository.to_str().unwrap();
    git(&work, &["push", "--quiet", remote, "main"]);
    server
}

async fn repair(
    vault: &Arc<PlantedVault>,
    server: &Arc<GitServer>,
    records: &Path,
    source: &Path,
) -> RunReport {
    let root = harness_root();
    let config = Config::load(&root.join("policies/default.toml")).unwrap();
    let driver = LocalDriver::new(&config.isolation, Wall::MicroVm);
    let plan = RunPlan {
        workflow: Workflow::load(&root.join("workflows/patch.toml")).unwrap(),
        skills: SkillLibrary::load(&root.join("skills")).unwrap(),
        tenant: TenantId::parse("local").unwrap(),
        operator: OperatorId::parse("dev_19").unwrap(),
        trust: Trust::Hostile,
        source: source.to_owned(),
        isolation: IsolationPolicy::parse(
            "isolation.rego",
            std::fs::read_to_string(root.join("policies/isolation.rego")).unwrap(),
        )
        .unwrap(),
        patches: PatchPolicy::parse(
            "patch.rego",
            std::fs::read_to_string(root.join("policies/patch.rego")).unwrap(),
        )
        .unwrap(),
        output_root: records.to_owned(),
        publish: PublishTarget::parse("https://git.example.com/team/sdk", "main", "fix/cents").ok(),
        config,
    };
    let script = r#"[
        [{"action":"run_command","program":"git","args":["apply","-"],"stdin":"--- a/src/amount.js\n+++ b/src/amount.js\n@@ -1,3 +1,3 @@\n export function toCents(amount) {\n-  return Math.floor(amount * 100);\n+  return Math.round(amount * 100);\n }\n"}],
        [{"action":"finish","summary":"fixed"}]
    ]"#;
    let mut planner = ScriptedPlanner::parse(script).unwrap();
    let backends = Backends {
        drivers: vec![&driver as &dyn IsolationDriver],
        planner: &mut planner,
        vault: Arc::clone(vault) as Arc<dyn Vault>,
        upstream: Arc::clone(server) as Arc<dyn Upstream>,
    };
    execute(&plan, backends, pending()).await.unwrap()
}

#[tokio::test]
#[ignore = "needs KVM, git with http-backend, and the files from guest/install.sh"]
async fn a_checked_patch_becomes_one_new_branch_and_the_key_stays_outside() {
    let scratch = tempfile::tempdir().unwrap();
    let source = harness_root().join("../examples/hostile-pr");
    let server = Arc::new(GitServer {
        root: seed(scratch.path(), &source),
        seen: Mutex::default(),
    });
    let repository = server.root.join("team/sdk.git");
    let main = git(&repository, &["rev-parse", "main"]);
    let records = scratch.path().join("runs");

    let vault = Arc::new(PlantedVault::default());
    let report = repair(&vault, &server, &records, &source).await;
    let log = |name: &str| std::fs::read_to_string(report.directory.join(name)).unwrap();
    assert!(
        matches!(report.publication, Some(Publication::Pushed { .. })),
        "{report:?}\n{}\n{}",
        log("publish.host.jsonl"),
        log("publish.guest.untrusted.jsonl")
    );
    assert_eq!(git(&repository, &["rev-parse", "main"]), main);
    assert_eq!(git(&repository, &["rev-parse", "fix/cents~1"]), main);
    let fixed = git(&repository, &["show", "fix/cents:src/amount.js"]);
    assert!(fixed.contains("Math.round"), "{fixed}");
    let changed = git(&repository, &["diff", "--name-only", "main", "fix/cents"]);
    assert_eq!(changed, "src/amount.js");

    let seen = std::mem::take(&mut *server.seen.lock().unwrap());
    let keyed: Vec<_> = seen.iter().filter(|(_, key)| key.is_some()).collect();
    assert!(!keyed.is_empty());
    for (request, key) in keyed {
        assert!(
            request.contains("git.example.com/team/sdk.git/"),
            "{request}"
        );
        assert_eq!(key.as_deref(), Some(AUTHORIZATION));
    }
    let encoded = AUTHORIZATION.trim_start_matches("Basic ");
    for entry in std::fs::read_dir(&report.directory).unwrap() {
        let text = std::fs::read_to_string(entry.unwrap().path()).unwrap();
        assert!(!text.contains(TOKEN) && !text.contains(encoded));
    }
    assert!(log("publish.host.jsonl").contains("branch_published"));
    assert!(log("publish.host.jsonl").contains("credential_released"));
    assert_eq!(
        *vault.calls.lock().unwrap(),
        ["lease team/sdk", "release cred_git_rw"]
    );

    let tip = git(&repository, &["rev-parse", "fix/cents"]);
    let again = repair(&vault, &server, &records, &source).await;
    assert!(matches!(
        again.publication,
        Some(Publication::Failed { .. })
    ));
    assert_eq!(git(&repository, &["rev-parse", "fix/cents"]), tip);
}
