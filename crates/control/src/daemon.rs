use std::time::{Duration, Instant};

use forkbox_core::denial::{RpcDenial, Witness};
use forkbox_core::event::HostEvent;
use forkbox_core::identity::SessionId;
use forkbox_core::telemetry::Telemetry;
use forkbox_core::trust::Untrusted;
use forkbox_policy::{Approved, HostAction};
use forkbox_protocol::control::{Call, CommandOutput, Hello, Outcome, Request, Response};
use forkbox_protocol::frame::{CONTROL_FRAME_LIMIT, FrameError, read_frame, write_frame};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::timeout;

use crate::validate::{InvalidCall, validate};

const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(20);
const STOP_DEADLINE: Duration = Duration::from_secs(2);
const GUEST_GRACE: Duration = Duration::from_secs(3);

#[derive(Debug, Error)]
pub enum RpcError {
    #[error("approved action is not a guest command")]
    NotACommand,
    #[error("invalid call: {0}")]
    Invalid(#[from] InvalidCall),
    #[error("guest broke the protocol: {0}")]
    Protocol(String),
    #[error("guest missed the host deadline")]
    Deadline,
    #[error("control session is closed after an earlier failure")]
    Poisoned,
}

pub struct ControlDaemon<R, W> {
    reader: R,
    writer: W,
    session: SessionId,
    next_id: u64,
    poisoned: bool,
    telemetry: Telemetry,
}

impl<R, W> ControlDaemon<R, W>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    pub async fn connect(reader: R, writer: W, telemetry: Telemetry) -> Result<Self, RpcError> {
        let mut daemon = Self {
            reader,
            writer,
            session: SessionId::generate(),
            next_id: 0,
            poisoned: false,
            telemetry,
        };
        let hello = Hello {
            session: daemon.session.to_string(),
        };
        write_frame(&mut daemon.writer, &hello, CONTROL_FRAME_LIMIT)
            .await
            .map_err(|error| RpcError::Protocol(error.to_string()))?;
        match daemon.exchange(Call::Status, HANDSHAKE_DEADLINE).await? {
            Outcome::Ready => Ok(daemon),
            _ => Err(daemon.poison(RpcError::Protocol("unexpected handshake outcome".into()))),
        }
    }

    pub async fn run(
        &mut self,
        action: Approved<HostAction>,
    ) -> Result<Untrusted<CommandOutput>, RpcError> {
        let HostAction::RunCommand(command) = action.into_inner() else {
            return Err(RpcError::NotACommand);
        };
        if let Err(invalid) = validate(&command) {
            self.telemetry.record(HostEvent::RpcRejected {
                kind: RpcDenial::InvalidCall,
                reason: invalid.to_string(),
            });
            return Err(invalid.into());
        }
        let program = command.program.clone();
        let output_limit = command.output_limit;
        let deadline = Duration::from_millis(command.timeout_ms) + GUEST_GRACE;
        let started = Instant::now();
        let output = match self.exchange(Call::RunCmd(command), deadline).await? {
            Outcome::Completed(output) => output,
            Outcome::Failed { reason } => CommandOutput {
                stderr: reason,
                ..CommandOutput::default()
            },
            _ => {
                let error = RpcError::Protocol("unexpected command outcome".into());
                return Err(self.poison(error));
            }
        };
        if output.stdout.len().max(output.stderr.len()) > output_limit.saturating_mul(3) {
            let error = RpcError::Protocol("output exceeds the negotiated limit".into());
            return Err(self.poison(error));
        }
        self.telemetry.record(HostEvent::CommandFinished {
            program,
            exit_code: output.exit_code,
            timed_out: output.timed_out,
            elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        });
        let signals = output.signals;
        if !signals.is_quiet() {
            self.telemetry.record(HostEvent::LimitsHit {
                witness: Witness::Guest,
                blocked_calls: signals.blocked_calls,
                process_limit: signals.process_limit,
                memory_kills: signals.memory_kills,
                open_file_limit: signals.open_file_limit,
                calls_uncounted: signals.calls_uncounted,
            });
        }
        Ok(Untrusted::new(output))
    }

    pub async fn stop(&mut self) -> Result<(), RpcError> {
        match self.exchange(Call::Stop, STOP_DEADLINE).await? {
            Outcome::Stopping => Ok(()),
            _ => Err(self.poison(RpcError::Protocol("unexpected stop outcome".into()))),
        }
    }

    async fn exchange(&mut self, call: Call, deadline: Duration) -> Result<Outcome, RpcError> {
        if self.poisoned {
            return Err(RpcError::Poisoned);
        }
        self.poisoned = true;
        self.next_id += 1;
        let request = Request {
            session: self.session.to_string(),
            id: self.next_id,
            call,
        };
        let round_trip = async {
            write_frame(&mut self.writer, &request, CONTROL_FRAME_LIMIT).await?;
            read_frame::<Response, _>(&mut self.reader, CONTROL_FRAME_LIMIT).await
        };
        let result: Result<Result<Response, FrameError>, _> = timeout(deadline, round_trip).await;
        let response = match result {
            Err(_) => return Err(self.poison(RpcError::Deadline)),
            Ok(Err(error)) => return Err(self.poison(RpcError::Protocol(error.to_string()))),
            Ok(Ok(response)) => response,
        };
        if response.session != request.session || response.id != request.id {
            let error = RpcError::Protocol("response is bound to another call".into());
            return Err(self.poison(error));
        }
        self.poisoned = false;
        Ok(response.outcome)
    }

    fn poison(&mut self, error: RpcError) -> RpcError {
        self.poisoned = true;
        self.telemetry.record(HostEvent::RpcRejected {
            kind: match error {
                RpcError::Deadline => RpcDenial::MissedDeadline,
                _ => RpcDenial::BrokenProtocol,
            },
            reason: error.to_string(),
        });
        error
    }
}
