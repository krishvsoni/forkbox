use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use forkbox_protocol::egress::{Downbound, Reply, Request, Upbound};
use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot};

pub(super) struct Gone;

pub(super) struct Uplink {
    token: String,
    frames: mpsc::Sender<Upbound>,
    sequence: AsyncMutex<u64>,
    replies: Mutex<HashMap<u64, oneshot::Sender<Reply>>>,
    tunnels: Mutex<HashMap<u64, mpsc::UnboundedSender<Vec<u8>>>>,
}

impl Uplink {
    pub(super) fn new(token: String, frames: mpsc::Sender<Upbound>) -> Self {
        Self {
            token,
            frames,
            sequence: AsyncMutex::new(0),
            replies: Mutex::default(),
            tunnels: Mutex::default(),
        }
    }

    pub(super) async fn request(&self, mut request: Request) -> Result<Reply, Gone> {
        let (sender, receiver) = oneshot::channel();
        request.token.clone_from(&self.token);
        self.number(|sequence| {
            request.sequence = sequence;
            lock(&self.replies).insert(sequence, sender);
            Upbound::Request(request)
        })
        .await?;
        receiver.await.map_err(|_| Gone)
    }

    pub(super) async fn open(&self) -> Result<(u64, mpsc::UnboundedReceiver<Vec<u8>>), Gone> {
        let (sender, receiver) = mpsc::unbounded_channel();
        let token = self.token.clone();
        let connection = self
            .number(|sequence| {
                lock(&self.tunnels).insert(sequence, sender);
                Upbound::TlsOpened { token, sequence }
            })
            .await?;
        Ok((connection, receiver))
    }

    pub(super) async fn push(&self, frame: Upbound) -> Result<(), Gone> {
        self.frames.send(frame).await.map_err(|_| Gone)
    }

    pub(super) fn settle(&self, frame: Downbound) {
        match frame {
            Downbound::Reply(reply) => {
                if let Some(sender) = lock(&self.replies).remove(&reply.sequence) {
                    let _ = sender.send(reply);
                }
            }
            Downbound::TlsData { connection, bytes } => {
                if let Some(sender) = lock(&self.tunnels).get(&connection) {
                    let _ = sender.send(bytes);
                }
            }
            Downbound::TlsClosed { connection } => {
                lock(&self.tunnels).remove(&connection);
            }
        }
    }

    async fn number(&self, frame: impl FnOnce(u64) -> Upbound) -> Result<u64, Gone> {
        let mut sequence = self.sequence.lock().await;
        *sequence += 1;
        self.push(frame(*sequence)).await?;
        Ok(*sequence)
    }
}

fn lock<T>(shared: &Mutex<T>) -> MutexGuard<'_, T> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}
