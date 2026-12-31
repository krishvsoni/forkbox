use std::path::Path;

use anyhow::{Context, bail};
use forkbox_protocol::sandbox::IMPORT_PORT;
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy};
use tokio::net::UnixStream;
use tokio::net::unix::OwnedReadHalf;

const MAX_GREETING: usize = 32;

pub(crate) async fn connect(socket: &Path, port: u32) -> anyhow::Result<UnixStream> {
    let mut stream = UnixStream::connect(socket)
        .await
        .context("machine has no vsock")?;
    stream
        .write_all(format!("CONNECT {port}\n").as_bytes())
        .await?;
    let mut greeting = Vec::new();
    loop {
        let byte = stream.read_u8().await.context("guest refused the port")?;
        if byte == b'\n' {
            break;
        }
        greeting.push(byte);
        if greeting.len() > MAX_GREETING {
            bail!("malformed vsock greeting");
        }
    }
    if !greeting.starts_with(b"OK ") {
        bail!("unexpected vsock greeting");
    }
    Ok(stream)
}

pub(crate) async fn stdio(socket: &Path, port: u32) -> anyhow::Result<()> {
    let (mut from_guest, mut to_guest) = connect(socket, port).await?.into_split();
    let send = async {
        let _ = copy(&mut tokio::io::stdin(), &mut to_guest).await;
        if port == IMPORT_PORT {
            std::future::pending::<()>().await;
        }
    };
    tokio::select! {
        () = send => Ok(()),
        received = receive(&mut from_guest) => received,
    }
}

async fn receive(from_guest: &mut OwnedReadHalf) -> anyhow::Result<()> {
    let mut stdout = tokio::io::stdout();
    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        let read = from_guest.read(&mut chunk).await?;
        if read == 0 {
            return Ok(());
        }
        stdout.write_all(&chunk[..read]).await?;
        stdout.flush().await?;
    }
}
