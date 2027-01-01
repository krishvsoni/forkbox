#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::BTreeSet;

use forkbox_control::{ControlDaemon, InvalidCall, RpcError};
use forkbox_core::identity::{OperatorId, RunIdentity, TenantId};
use forkbox_core::telemetry::Telemetry;
use forkbox_policy::{Approved, CommandProposal, HostAction, Phase, PolicyGate, Proposal};
use forkbox_protocol::control::{Call, CommandOutput, Hello, Outcome, Request, Response};
use forkbox_protocol::frame::{CONTROL_FRAME_LIMIT, read_frame, write_frame};
use tokio::io::{DuplexStream, duplex, split};

type Tamper = fn(Response) -> Response;

fn telemetry(directory: &tempfile::TempDir) -> Telemetry {
    let identity = RunIdentity::new(
        TenantId::parse("t1").unwrap(),
        OperatorId::parse("dev_19").unwrap(),
    );
    Telemetry::create(&directory.path().join("host.jsonl"), identity).unwrap()
}

fn approve(program: &str, timeout_secs: u64) -> Approved<HostAction> {
    let policy = format!(
        "timeout_secs = {timeout_secs}\noutput_limit_bytes = 64\nmax_args = 8\n\
         max_arg_bytes = 64\nmax_stdin_bytes = 8\n\
         rules = [{{ program = \"{program}\", phases = [\"test\"] }}]"
    );
    let gate = PolicyGate::new(toml::from_str(&policy).unwrap(), BTreeSet::new());
    let proposal = Proposal::RunCommand(CommandProposal {
        program: program.to_owned(),
        args: vec![],
        cwd: String::new(),
        stdin: None,
    });
    gate.authorize(Phase::Test, proposal).unwrap()
}

async fn guest(mut stream: DuplexStream, tamper: Tamper) {
    let hello: Hello = read_frame(&mut stream, CONTROL_FRAME_LIMIT).await.unwrap();
    while let Ok(request) = read_frame::<Request, _>(&mut stream, CONTROL_FRAME_LIMIT).await {
        let (outcome, honest) = match request.call {
            Call::Status => (Outcome::Ready, true),
            Call::Stop => (Outcome::Stopping, true),
            Call::RunCmd(_) => (
                Outcome::Completed(CommandOutput {
                    exit_code: Some(0),
                    ..CommandOutput::default()
                }),
                false,
            ),
        };
        let response = Response {
            session: hello.session.clone(),
            id: request.id,
            outcome,
        };
        let response = if honest { response } else { tamper(response) };
        if write_frame(&mut stream, &response, CONTROL_FRAME_LIMIT)
            .await
            .is_err()
        {
            return;
        }
    }
}

async fn run_against(tamper: Tamper) -> Result<(), RpcError> {
    let directory = tempfile::tempdir().unwrap();
    let (host, remote) = duplex(4096);
    tokio::spawn(guest(remote, tamper));
    let (reader, writer) = split(host);
    let mut daemon = ControlDaemon::connect(reader, writer, telemetry(&directory)).await?;
    let result = daemon.run(approve("node", 5)).await.map(|_| ());
    if matches!(result, Err(RpcError::Protocol(_))) {
        let retry = daemon.run(approve("node", 5)).await;
        assert!(matches!(retry, Err(RpcError::Poisoned)));
    }
    result
}

#[tokio::test]
async fn accepts_a_bound_response() {
    run_against(|response| response).await.unwrap();
}

#[tokio::test]
async fn rejects_responses_bound_to_another_session_or_call() {
    let forged_session = run_against(|response| Response {
        session: "ses_forged".into(),
        ..response
    });
    assert!(matches!(forged_session.await, Err(RpcError::Protocol(_))));
    let forged_id = run_against(|response| Response {
        id: response.id + 1,
        ..response
    });
    assert!(matches!(forged_id.await, Err(RpcError::Protocol(_))));
}

#[tokio::test]
async fn rejects_output_over_the_limit() {
    let result = run_against(|response| Response {
        outcome: Outcome::Completed(CommandOutput {
            stdout: "x".repeat(1024),
            ..CommandOutput::default()
        }),
        ..response
    });
    assert!(matches!(result.await, Err(RpcError::Protocol(_))));
}

#[tokio::test]
async fn revalidates_calls_the_policy_already_approved() {
    let directory = tempfile::tempdir().unwrap();
    let (host, remote) = duplex(4096);
    tokio::spawn(guest(remote, |response| response));
    let (reader, writer) = split(host);
    let mut daemon = ControlDaemon::connect(reader, writer, telemetry(&directory))
        .await
        .unwrap();
    let path = daemon.run(approve("../bin/node", 5)).await;
    assert!(matches!(path, Err(RpcError::Invalid(InvalidCall::Program))));
    let timeout = daemon.run(approve("node", 86_400)).await;
    assert!(matches!(
        timeout,
        Err(RpcError::Invalid(InvalidCall::Timeout))
    ));
    daemon.stop().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn host_deadline_fires_when_the_guest_goes_silent() {
    let directory = tempfile::tempdir().unwrap();
    let (host, mut remote) = duplex(4096);
    tokio::spawn(async move {
        let hello: Hello = read_frame(&mut remote, CONTROL_FRAME_LIMIT).await.unwrap();
        let request: Request = read_frame(&mut remote, CONTROL_FRAME_LIMIT).await.unwrap();
        let ready = Response {
            session: hello.session,
            id: request.id,
            outcome: Outcome::Ready,
        };
        write_frame(&mut remote, &ready, CONTROL_FRAME_LIMIT)
            .await
            .unwrap();
        std::future::pending::<()>().await;
    });
    let (reader, writer) = split(host);
    let mut daemon = ControlDaemon::connect(reader, writer, telemetry(&directory))
        .await
        .unwrap();
    let result = daemon.run(approve("node", 60)).await;
    assert!(matches!(result, Err(RpcError::Deadline)));
}
