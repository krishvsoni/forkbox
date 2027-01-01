use std::collections::HashMap;
use std::future::pending;
use std::sync::Arc;

use forkbox_core::event::HostEvent;
use forkbox_core::telemetry::Telemetry;
use forkbox_protocol::egress::{Downbound, TLS_CHUNK_LIMIT};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex, split};
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use crate::authority::Authority;
use crate::broker::Broker;
use crate::capability::Capability;
use crate::terminate::serve;

const MAX_CONNECTIONS: usize = 64;
const MAX_WAITING_CHUNKS: usize = 128;

pub(crate) struct Gateway {
    pub authority: Authority,
    pub broker: Arc<Broker>,
    pub capability: Arc<Capability>,
    pub telemetry: Telemetry,
}

impl Gateway {
    pub(crate) fn redeem(&self, token: &str, sequence: u64) -> bool {
        let redeemed = self.capability.redeem(token, sequence);
        if let Err(error) = &redeemed {
            self.telemetry.record(HostEvent::CapabilityDenied {
                kind: error.kind(),
                reason: error.to_string(),
            });
        }
        redeemed.is_ok()
    }
}

pub(crate) struct Tunnels {
    gateway: Arc<Gateway>,
    outbox: mpsc::Sender<Downbound>,
    open: HashMap<u64, mpsc::Sender<Vec<u8>>>,
    running: JoinSet<u64>,
}

impl Tunnels {
    pub(crate) fn new(gateway: Arc<Gateway>, outbox: mpsc::Sender<Downbound>) -> Self {
        Self {
            gateway,
            outbox,
            open: HashMap::new(),
            running: JoinSet::new(),
        }
    }

    pub(crate) fn open(&mut self, connection: u64) -> bool {
        while let Some(finished) = self.running.try_join_next() {
            if let Ok(connection) = finished {
                self.open.remove(&connection);
            }
        }
        if self.running.len() >= MAX_CONNECTIONS {
            return false;
        }
        let (sender, inbox) = mpsc::channel(MAX_WAITING_CHUNKS);
        self.open.insert(connection, sender);
        let gateway = Arc::clone(&self.gateway);
        let outbox = self.outbox.clone();
        self.running.spawn(async move {
            let (near, far) = duplex(TLS_CHUNK_LIMIT);
            tokio::join!(
                serve(far, &gateway),
                relay(connection, near, inbox, &outbox)
            );
            let _ = outbox.send(Downbound::TlsClosed { connection }).await;
            connection
        });
        true
    }

    pub(crate) fn feed(&mut self, connection: u64, bytes: Vec<u8>) {
        let Some(inbox) = self.open.get(&connection) else {
            return;
        };
        if bytes.len() > TLS_CHUNK_LIMIT || inbox.try_send(bytes).is_err() {
            self.close(connection);
        }
    }

    pub(crate) fn close(&mut self, connection: u64) {
        self.open.remove(&connection);
    }
}

async fn relay(
    connection: u64,
    stream: DuplexStream,
    mut inbox: mpsc::Receiver<Vec<u8>>,
    outbox: &mpsc::Sender<Downbound>,
) {
    let (mut reader, mut writer) = split(stream);
    let inward = async {
        while let Some(bytes) = inbox.recv().await {
            if writer.write_all(&bytes).await.is_err() {
                break;
            }
        }
        let _ = writer.shutdown().await;
        pending::<()>().await;
    };
    let outward = async {
        let mut chunk = vec![0; TLS_CHUNK_LIMIT];
        while let Ok(read @ 1..) = reader.read(&mut chunk).await {
            let bytes = chunk[..read].to_vec();
            let frame = Downbound::TlsData { connection, bytes };
            if outbox.send(frame).await.is_err() {
                break;
            }
        }
    };
    tokio::select! {
        () = inward => {}
        () = outward => {}
    }
}
