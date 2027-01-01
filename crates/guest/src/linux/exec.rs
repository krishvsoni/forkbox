use std::io;
use std::path::Path;
use std::process::{ExitStatus, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use forkbox_protocol::control::{CommandOutput, LimitSignals, RunCmd};
use forkbox_protocol::egress::{AUTHORITY_FILE, GUEST_PROXY_PORT};
use rustix::process::{Pid, Signal, kill_process_group};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, Command};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use super::signals::{DescriptorWatch, Signals};
use super::{HOME, REPOSITORY};

const TRUST_VARIABLES: [&str; 7] = [
    "CARGO_HTTP_CAINFO",
    "CURL_CA_BUNDLE",
    "GIT_SSL_CAINFO",
    "NODE_EXTRA_CA_CERTS",
    "PIP_CERT",
    "REQUESTS_CA_BUNDLE",
    "SSL_CERT_FILE",
];
const DRAIN_DEADLINE: Duration = Duration::from_millis(500);

#[derive(Default)]
struct Captured {
    bytes: Vec<u8>,
    truncated: bool,
}

struct Capture {
    captured: Arc<Mutex<Captured>>,
    task: JoinHandle<()>,
}

pub(super) async fn run(request: RunCmd, signals: &mut Signals) -> io::Result<CommandOutput> {
    let descriptors = DescriptorWatch::start();
    let mut child = spawn(&request)?;
    let group = child.id().and_then(|id| Pid::from_raw(id.cast_signed()));
    let stdout = child
        .stdout
        .take()
        .map(|pipe| capture(pipe, request.output_limit));
    let stderr = child
        .stderr
        .take()
        .map(|pipe| capture(pipe, request.output_limit));
    let feeder = child
        .stdin
        .take()
        .zip(request.stdin)
        .map(|(mut pipe, input)| {
            tokio::spawn(async move { pipe.write_all(input.as_bytes()).await })
        });

    let deadline = Duration::from_millis(request.timeout_ms);
    let status: Option<ExitStatus> = match timeout(deadline, child.wait()).await {
        Ok(status) => Some(status?),
        Err(_) => None,
    };
    if let Some(group) = group {
        let _ = kill_process_group(group, Signal::KILL);
    }
    if status.is_none() {
        child.wait().await?;
    }
    if let Some(feeder) = feeder {
        feeder.abort();
    }
    let (stdout, stdout_truncated) = finish(stdout).await;
    let (stderr, stderr_truncated) = finish(stderr).await;
    Ok(CommandOutput {
        exit_code: status.and_then(|status| status.code()),
        stdout,
        stderr,
        truncated: stdout_truncated || stderr_truncated,
        timed_out: status.is_none(),
        signals: LimitSignals {
            open_file_limit: descriptors.finish(),
            ..signals.take()
        },
    })
}

fn spawn(request: &RunCmd) -> io::Result<Child> {
    let proxy = format!("http://127.0.0.1:{GUEST_PROXY_PORT}");
    let stdin = if request.stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    };
    let trust = TRUST_VARIABLES.map(|variable| (variable, AUTHORITY_FILE));
    Command::new(&request.program)
        .args(&request.args)
        .current_dir(Path::new(REPOSITORY).join(&request.cwd))
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("HOME", HOME)
        .env("LANG", "C.UTF-8")
        .env("CI", "1")
        .env("HTTP_PROXY", &proxy)
        .env("http_proxy", &proxy)
        .envs(trust)
        .env("npm_config_registry", "http://registry.npmjs.org/")
        .env("npm_config_audit", "false")
        .env("npm_config_fund", "false")
        .env("npm_config_update_notifier", "false")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "forkbox")
        .env("GIT_AUTHOR_EMAIL", "sandbox@forkbox.invalid")
        .env("GIT_COMMITTER_NAME", "forkbox")
        .env("GIT_COMMITTER_EMAIL", "sandbox@forkbox.invalid")
        .stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .kill_on_drop(true)
        .spawn()
}

fn capture<R>(mut pipe: R, limit: usize) -> Capture
where
    R: AsyncRead + Unpin + Send + 'static,
{
    let captured = Arc::new(Mutex::new(Captured::default()));
    let sink = Arc::clone(&captured);
    let task = tokio::spawn(async move {
        let mut chunk = [0u8; 8192];
        while let Ok(read) = pipe.read(&mut chunk).await {
            if read == 0 {
                return;
            }
            let mut sink = sink.lock().unwrap_or_else(PoisonError::into_inner);
            let room = limit.saturating_sub(sink.bytes.len()).min(read);
            sink.bytes.extend_from_slice(&chunk[..room]);
            sink.truncated |= room < read;
        }
    });
    Capture { captured, task }
}

async fn finish(capture: Option<Capture>) -> (String, bool) {
    let Some(Capture { captured, mut task }) = capture else {
        return (String::new(), false);
    };
    if timeout(DRAIN_DEADLINE, &mut task).await.is_err() {
        task.abort();
    }
    let captured = captured.lock().unwrap_or_else(PoisonError::into_inner);
    let text = String::from_utf8_lossy(&captured.bytes).into_owned();
    (text, captured.truncated)
}
