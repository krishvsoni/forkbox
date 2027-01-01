use std::sync::Arc;
use std::time::Duration;

use forkbox_core::denial::RpcDenial;
use forkbox_core::event::HostEvent;
use forkbox_core::telemetry::Telemetry;
use forkbox_protocol::egress::{Downbound, Grant, Upbound};
use forkbox_protocol::frame::{EGRESS_FRAME_LIMIT, FrameError, read_frame, write_frame};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;

use crate::authority::{Authority, AuthorityError};
use crate::broker::{Broker, refuse};
use crate::capability::Capability;
use crate::tunnels::{Gateway, Tunnels};

const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(20);
const MAX_IN_FLIGHT: usize = 16;

#[derive(Debug, Error)]
pub enum EgressError {
    #[error("egress channel failed: {0}")]
    Channel(#[from] FrameError),
    #[error("guest egress agent did not become ready")]
    NotReady,
    #[error(transparent)]
    Authority(#[from] AuthorityError),
}

pub struct EgressSession {
    capability: Arc<Capability>,
    broker: Arc<Broker>,
    task: JoinHandle<()>,
    telemetry: Telemetry,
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
        let hosts = broker.hosts();
        let authority = Authority::mint(&hosts)?;
        let grant = Grant {
            token: capability.token().to_owned(),
            authority: authority.certificate.clone(),
            hosts,
        };
        write_frame(&mut writer, &grant, EGRESS_FRAME_LIMIT).await?;
        let ready = read_frame::<Upbound, _>(&mut reader, EGRESS_FRAME_LIMIT);
        match timeout(HANDSHAKE_DEADLINE, ready).await {
            Ok(Ok(Upbound::Ready)) => {}
            Ok(Err(error)) => return Err(error.into()),
            _ => return Err(EgressError::NotReady),
        }
        let gateway = Arc::new(Gateway {
            authority,
            broker: Arc::clone(&broker),
            capability: Arc::clone(&capability),
            telemetry: telemetry.clone(),
        });
        let task = tokio::spawn(async move {
            let (replies, outbox) = mpsc::channel(MAX_IN_FLIGHT);
            tokio::join!(receive(reader, gateway, replies), deliver(writer, outbox));
        });
        Ok(Self {
            capability,
            broker,
            task,
            telemetry,
        })
    }

    pub async fn seal(self) {
        self.capability.revoke();
        self.task.abort();
        let _ = self.task.await;
        self.telemetry.record(HostEvent::CapabilityRevoked);
        self.broker.release().await;
    }
}

async fn receive<R>(mut reader: R, gateway: Arc<Gateway>, outbox: mpsc::Sender<Downbound>)
where
    R: AsyncRead + Unpin,
{
    let mut in_flight = JoinSet::new();
    let mut tunnels = Tunnels::new(Arc::clone(&gateway), outbox.clone());
    loop {
        while in_flight.len() >= MAX_IN_FLIGHT {
            in_flight.join_next().await;
        }
        let refused = match read_frame::<Upbound, _>(&mut reader, EGRESS_FRAME_LIMIT).await {
            Ok(Upbound::Request(request)) => {
                if gateway.redeem(&request.token, request.sequence) {
                    let gateway = Arc::clone(&gateway);
                    let outbox = outbox.clone();
                    in_flight.spawn(async move {
                        let reply = gateway.broker.handle(request).await;
                        let _ = outbox.send(Downbound::Reply(reply)).await;
                    });
                    continue;
                }
                Downbound::Reply(refuse(request.sequence, 403))
            }
            Ok(Upbound::TlsOpened { token, sequence }) => {
                if gateway.redeem(&token, sequence) && tunnels.open(sequence) {
                    continue;
                }
                Downbound::TlsClosed {
                    connection: sequence,
                }
            }
            Ok(Upbound::TlsData { connection, bytes }) => {
                tunnels.feed(connection, bytes);
                continue;
            }
            Ok(Upbound::TlsClosed { connection }) => {
                tunnels.close(connection);
                continue;
            }
            Ok(Upbound::Ready) | Err(FrameError::Closed) => return,
            Err(error) => {
                gateway.telemetry.record(HostEvent::RpcRejected {
                    kind: RpcDenial::BrokenProtocol,
                    reason: format!("egress channel: {error}"),
                });
                return;
            }
        };
        if outbox.send(refused).await.is_err() {
            return;
        }
    }
}

async fn deliver<W: AsyncWrite + Unpin>(mut writer: W, mut outbox: mpsc::Receiver<Downbound>) {
    while let Some(frame) = outbox.recv().await {
        if write_frame(&mut writer, &frame, EGRESS_FRAME_LIMIT)
            .await
            .is_err()
        {
            return;
        }
    }
}
