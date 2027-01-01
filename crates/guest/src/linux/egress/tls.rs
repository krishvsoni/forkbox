use std::future::pending;
use std::sync::Arc;

use forkbox_protocol::egress::{TLS_CHUNK_LIMIT, Upbound};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::uplink::Uplink;

pub(super) async fn accept(listener: TcpListener, uplink: Arc<Uplink>) {
    while let Ok((stream, _)) = listener.accept().await {
        let uplink = Arc::clone(&uplink);
        tokio::spawn(async move { relay(stream, &uplink).await });
    }
}

async fn relay(stream: TcpStream, uplink: &Uplink) {
    let Ok((connection, mut inbox)) = uplink.open().await else {
        return;
    };
    let (mut reader, mut writer) = stream.into_split();
    let outward = async {
        let mut chunk = vec![0; TLS_CHUNK_LIMIT];
        while let Ok(read @ 1..) = reader.read(&mut chunk).await {
            let bytes = chunk[..read].to_vec();
            let frame = Upbound::TlsData { connection, bytes };
            if uplink.push(frame).await.is_err() {
                return;
            }
        }
        let _ = uplink.push(Upbound::TlsClosed { connection }).await;
        pending::<()>().await;
    };
    let inward = async {
        while let Some(bytes) = inbox.recv().await {
            if writer.write_all(&bytes).await.is_err() {
                break;
            }
        }
        let _ = writer.shutdown().await;
    };
    tokio::select! {
        () = outward => {}
        () = inward => {}
    }
    let _ = uplink.push(Upbound::TlsClosed { connection }).await;
}
