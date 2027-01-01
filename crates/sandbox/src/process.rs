use std::process::Stdio;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::time::timeout;

use crate::driver::{Channel, SandboxError};

const INHERITED: [&str; 14] = [
    "APPDATA",
    "FORKBOX_CONSOLE",
    "HOME",
    "LOCALAPPDATA",
    "PATH",
    "PROGRAMDATA",
    "SYSTEMDRIVE",
    "SYSTEMROOT",
    "TEMP",
    "TMP",
    "TMPDIR",
    "USERNAME",
    "USERPROFILE",
    "WINDIR",
];

#[derive(Debug, Clone)]
pub(crate) struct Launcher {
    program: String,
    prefix: Vec<String>,
}

impl Launcher {
    pub(crate) fn new(program: &str, prefix: Vec<String>) -> Self {
        Self {
            program: program.to_owned(),
            prefix,
        }
    }

    pub(crate) async fn run(
        &self,
        operation: &'static str,
        args: &[String],
        deadline: Duration,
    ) -> Result<String, SandboxError> {
        self.run_with_input(operation, args, &[], deadline).await
    }

    pub(crate) async fn run_with_input(
        &self,
        operation: &'static str,
        args: &[String],
        input: &[u8],
        deadline: Duration,
    ) -> Result<String, SandboxError> {
        let backend = |detail: String| SandboxError::Backend { operation, detail };
        let mut child = self
            .command(args)
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| backend(error.to_string()))?;
        let stdin = child.stdin.take();
        let feed = async move {
            if let Some(mut stdin) = stdin {
                stdin.write_all(input).await?;
                stdin.shutdown().await?;
            }
            Ok::<_, std::io::Error>(())
        };
        let run = async { tokio::join!(feed, child.wait_with_output()) };
        let (fed, output) = timeout(deadline, run)
            .await
            .map_err(|_| SandboxError::Timeout(operation))?;
        let output = output.map_err(|error| backend(error.to_string()))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(backend(stderr.trim().chars().take(500).collect()));
        }
        fed.map_err(|error| backend(error.to_string()))?;
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
    }

    pub(crate) fn attach(
        &self,
        operation: &'static str,
        args: &[String],
    ) -> Result<Channel, SandboxError> {
        let failed = |detail: String| SandboxError::Backend { operation, detail };
        let mut process = self
            .command(args)
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| failed(error.to_string()))?;
        let pipes = process.stdout.take().zip(process.stdin.take());
        let (reader, writer) = pipes.ok_or_else(|| failed("client has no pipes".into()))?;
        Ok(Channel {
            reader: Box::new(reader),
            writer: Box::new(writer),
            carrier: Some(process),
        })
    }

    fn command(&self, args: &[String]) -> Command {
        let mut command = Command::new(&self.program);
        command
            .args(&self.prefix)
            .args(args)
            .env_clear()
            .envs(
                INHERITED
                    .iter()
                    .filter_map(|name| Some((name, std::env::var_os(name)?))),
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true);
        command
    }
}

pub(crate) fn owned(args: &[&str]) -> Vec<String> {
    args.iter().map(|arg| (*arg).to_owned()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn host_variables_stop_at_the_launcher() {
        assert!(std::env::var_os("CARGO_PKG_NAME").is_some());
        let (program, prefix) = if cfg!(windows) {
            ("cmd.exe", owned(&["/c", "set"]))
        } else {
            ("env", Vec::new())
        };
        let printed = Launcher::new(program, prefix)
            .run("list variables", &[], Duration::from_secs(20))
            .await
            .unwrap();
        assert!(printed.to_ascii_uppercase().contains("PATH="));
        assert!(!printed.contains("CARGO_"), "{printed}");
    }
}
