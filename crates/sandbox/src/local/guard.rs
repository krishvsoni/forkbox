use std::time::Duration;

use forkbox_protocol::sandbox::{DESTROY_ORDER, QUOTA_HELD, TeardownStep};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::time::timeout;

use crate::driver::{Channel, ChannelReader, ChannelWriter, SandboxError};

const HOLD_DEADLINE: Duration = Duration::from_secs(120);
const TEARDOWN_DEADLINE: Duration = Duration::from_secs(60);
const MAX_ANSWER: u64 = 1024;
const MAX_COMPLAINT: u64 = 500;
const OPERATION: &str = "sandbox quota";

pub(super) struct Guard {
    reader: BufReader<tokio::io::Take<ChannelReader>>,
    writer: ChannelWriter,
    carrier: Option<tokio::process::Child>,
    orphans: usize,
}

impl Guard {
    pub(super) async fn take(channel: Channel) -> Result<Self, SandboxError> {
        let mut guard = Self {
            reader: BufReader::new(channel.reader.take(MAX_ANSWER)),
            writer: channel.writer,
            carrier: channel.carrier,
            orphans: 0,
        };
        let mut line = String::new();
        let answered = timeout(HOLD_DEADLINE, guard.reader.read_line(&mut line)).await;
        match (answered, held(&line)) {
            (Ok(Ok(_)), Some(orphans)) => {
                guard.orphans = orphans;
                Ok(guard)
            }
            (Ok(_), _) => Err(SandboxError::Backend {
                operation: OPERATION,
                detail: complaint(guard.carrier).await,
            }),
            (Err(_), _) => Err(SandboxError::Timeout(OPERATION)),
        }
    }

    pub(super) fn orphans(&self) -> usize {
        self.orphans
    }

    pub(super) async fn destroy(
        mut self,
        report: &(dyn Fn(TeardownStep) + Send + Sync),
    ) -> Result<(), SandboxError> {
        let order = format!("{DESTROY_ORDER}\n");
        let work = async {
            let sent = async {
                self.writer.write_all(order.as_bytes()).await?;
                self.writer.flush().await
            };
            sent.await.is_ok() && follow(&mut self.reader, report).await
        };
        if timeout(TEARDOWN_DEADLINE, work).await.unwrap_or(false) {
            return Ok(());
        }
        Err(SandboxError::Backend {
            operation: "sandbox cleanup",
            detail: complaint(self.carrier).await,
        })
    }
}

fn held(line: &str) -> Option<usize> {
    line.strip_prefix(QUOTA_HELD)?.trim().parse().ok()
}

pub(super) async fn follow(
    reader: &mut (impl AsyncBufRead + Unpin),
    report: &(dyn Fn(TeardownStep) + Send + Sync),
) -> bool {
    for expected in TeardownStep::ALL {
        let mut line = String::new();
        let read = reader.read_line(&mut line).await;
        if read.is_err() || line.trim() != expected.name() {
            return false;
        }
        report(expected);
    }
    true
}

pub(super) async fn complaint(carrier: Option<tokio::process::Child>) -> String {
    let mut text = String::new();
    if let Some(stderr) = carrier.and_then(|mut helper| helper.stderr.take()) {
        let mut stderr = stderr.take(MAX_COMPLAINT);
        let _ = timeout(Duration::from_secs(15), stderr.read_to_string(&mut text)).await;
    }
    if text.trim().is_empty() {
        "helper exited without a reason".into()
    } else {
        text.trim().to_owned()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    async fn steps(mut output: &[u8]) -> (bool, Vec<TeardownStep>) {
        let seen = Mutex::new(Vec::new());
        let finished = follow(&mut output, &|step| seen.lock().unwrap().push(step)).await;
        (finished, seen.into_inner().unwrap())
    }

    #[tokio::test]
    async fn quota_is_only_released_after_every_earlier_step() {
        let all = b"terminated\nwiped\nconfirmed\nreleased\n";
        assert_eq!(steps(all).await, (true, TeardownStep::ALL.to_vec()));
        let skipped = b"terminated\nreleased\n";
        assert_eq!(
            steps(skipped).await,
            (false, vec![TeardownStep::Terminated])
        );
        let cut = b"terminated\nwiped\n";
        assert!(!steps(cut).await.0);
    }
}
