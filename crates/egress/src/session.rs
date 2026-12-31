use std::sync::Arc;
use std::time::Duration;

use forkbox_core::event::HostEvent;
use forkbox_core::telemetry::Telemetry;
use forkbox_protocol::egress::{Grant, Reply, Upbound};
use forkbox_protocol::frame::{EGRESS_FRAME_LIMIT, FrameError, read_frame, write_frame};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;

use crate::broker::{Broker, refuse};
use crate::capability::Capability;

const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(20);
const MAX_IN_FLIGHT: usize = 16;

#[derive(Debug, Error)]
pub enum EgressError {
    #[error("egress channel failed: {0}")]
    Channel(#[from] FrameError),
    #[error("guest egress agent did not become ready")]
    NotReady,
}

pub struct EgressSession {
    capability: Arc<Capability>,
    task: JoinHandle<()>,
}

impl EgressSession {
    pub async fn start<R, W>(
        mut reader: R,
        mut writer: W,
        broker: Arc<Broker>,
        lifetime: Duration,
        telemetry: Telemetry,
    ) -> Result<Self, EgressError>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let capability = Arc::new(Capability::mint(lifetime));
        let grant = Grant {
            token: capability.token().to_owned(),
        };
        write_frame(&mut writer, &grant, EGRESS_FRAME_LIMIT).await?;
        let ready = read_frame::<Upbound, _>(&mut reader, EGRESS_FRAME_LIMIT);
        match timeout(HANDSHAKE_DEADLINE, ready).await {
            Ok(Ok(Upbound::Ready)) => {}
            Ok(Err(error)) => return Err(error.into()),
            _ => return Err(EgressError::NotReady),
        }
        let gate = Arc::clone(&capability);
        let task = tokio::spawn(async move {
            let (replies, outbox) = mpsc::channel(MAX_IN_FLIGHT);
            tokio::join!(
                receive(reader, broker, gate, telemetry, replies),
                deliver(writer, outbox)
            );
        });
        Ok(Self { capability, task })
    }

    pub async fn seal(self) {
        self.capability.revoke();
        self.task.abort();
        let _ = self.task.await;
    }
}

async fn receive<R>(
    mut reader: R,
    broker: Arc<Broker>,
    capability: Arc<Capability>,
    telemetry: Telemetry,
    replies: mpsc::Sender<Reply>,
) where
    R: AsyncRead + Unpin,
{
    let mut in_flight = JoinSet::new();
    loop {
        while in_flight.len() >= MAX_IN_FLIGHT {
            in_flight.join_next().await;
        }
        let request = match read_frame::<Upbound, _>(&mut reader, EGRESS_FRAME_LIMIT).await {
            Ok(Upbound::Request(request)) => request,
            Ok(Upbound::Ready) | Err(FrameError::Closed) => return,
            Err(error) => {
                telemetry.record(HostEvent::RpcRejected {
                    reason: format!("egress channel: {error}"),
                });
                return;
            }
        };
        if let Err(error) = capability.redeem(&request.token, request.sequence) {
            telemetry.record(HostEvent::CapabilityDenied {
                reason: error.to_string(),
            });
            if replies.send(refuse(request.sequence, 403)).await.is_err() {
                return;
            }
            continue;
        }
        let broker = Arc::clone(&broker);
        let replies = replies.clone();
        in_flight.spawn(async move {
            let _ = replies.send(broker.handle(request).await).await;
        });
    }
}

async fn deliver<W: AsyncWrite + Unpin>(mut writer: W, mut outbox: mpsc::Receiver<Reply>) {
    while let Some(reply) = outbox.recv().await {
        if write_frame(&mut writer, &reply, EGRESS_FRAME_LIMIT)
            .await
            .is_err()
        {
            return;
        }
    }
}
