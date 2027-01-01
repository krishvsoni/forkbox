use forkbox_protocol::control::{Call, Hello, Outcome, Request, Response};
use forkbox_protocol::frame::{CONTROL_FRAME_LIMIT, FrameError, read_frame, write_frame};

use super::GuestError;
use super::exec::run;
use super::leftovers;
use super::signals::Signals;

pub(super) async fn serve(mut signals: Signals) -> Result<(), GuestError> {
    let mut reader = tokio::io::stdin();
    let mut writer = tokio::io::stdout();
    leftovers::adopt()?;
    let hello: Hello = read_frame(&mut reader, CONTROL_FRAME_LIMIT).await?;
    loop {
        let request: Request = match read_frame(&mut reader, CONTROL_FRAME_LIMIT).await {
            Ok(request) => request,
            Err(FrameError::Closed) => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        let stopping = matches!(request.call, Call::Stop);
        let outcome = if request.session != hello.session {
            Outcome::Failed {
                reason: "unknown session".into(),
            }
        } else {
            match request.call {
                Call::RunCmd(command) => {
                    let finished = run(command, &mut signals).await;
                    leftovers::kill_all().await?;
                    match finished {
                        Ok(output) => Outcome::Completed(output),
                        Err(error) => Outcome::Failed {
                            reason: error.to_string(),
                        },
                    }
                }
                Call::Status => Outcome::Ready,
                Call::Stop => {
                    rustix::fs::sync();
                    Outcome::Stopping
                }
            }
        };
        let response = Response {
            session: request.session,
            id: request.id,
            outcome,
        };
        write_frame(&mut writer, &response, CONTROL_FRAME_LIMIT).await?;
        if stopping {
            return Ok(());
        }
    }
}
