mod tls;
mod uplink;

use std::convert::Infallible;
use std::net::Ipv4Addr;
use std::sync::Arc;

use forkbox_protocol::egress::{
    AUTHORITY_FILE, Downbound, GUEST_PROXY_PORT, GUEST_TLS_PORT, Grant, HOSTS_FILE,
    REQUEST_BODY_LIMIT, Reply, Request, Upbound,
};
use forkbox_protocol::frame::{EGRESS_FRAME_LIMIT, FrameError, read_frame, write_frame};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::io::Stdout;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use uplink::Uplink;

use super::GuestError;

const MAX_WAITING_FRAMES: usize = 16;

type HttpResponse = hyper::Response<Full<Bytes>>;

pub(super) async fn serve() -> Result<(), GuestError> {
    let mut reader = tokio::io::stdin();
    let grant: Grant = read_frame(&mut reader, EGRESS_FRAME_LIMIT).await?;
    let plain = TcpListener::bind((Ipv4Addr::LOCALHOST, GUEST_PROXY_PORT)).await?;
    let secure = TcpListener::bind((Ipv4Addr::LOCALHOST, GUEST_TLS_PORT)).await?;
    std::fs::write(AUTHORITY_FILE, &grant.authority)?;
    std::fs::write(HOSTS_FILE, hosts_file(&grant.hosts))?;

    let (frames, queue) = mpsc::channel(MAX_WAITING_FRAMES);
    let uplink = Arc::new(Uplink::new(grant.token, frames));
    let writing = tokio::spawn(write(tokio::io::stdout(), queue));
    if uplink.push(Upbound::Ready).await.is_err() {
        return Err(FrameError::Closed.into());
    }
    let accepting = [
        tokio::spawn(accept(plain, Arc::clone(&uplink))),
        tokio::spawn(tls::accept(secure, Arc::clone(&uplink))),
    ];
    let result = loop {
        match read_frame::<Downbound, _>(&mut reader, EGRESS_FRAME_LIMIT).await {
            Ok(frame) => uplink.settle(frame),
            Err(FrameError::Closed) => break Ok(()),
            Err(error) => break Err(error.into()),
        }
    };
    for task in accepting {
        task.abort();
    }
    writing.abort();
    result
}

fn hosts_file(hosts: &[String]) -> String {
    format!("127.0.0.1 localhost {}\n", hosts.join(" "))
}

async fn write(mut writer: Stdout, mut queue: mpsc::Receiver<Upbound>) {
    while let Some(frame) = queue.recv().await {
        if write_frame(&mut writer, &frame, EGRESS_FRAME_LIMIT)
            .await
            .is_err()
        {
            return;
        }
    }
}

async fn accept(listener: TcpListener, uplink: Arc<Uplink>) {
    while let Ok((stream, _)) = listener.accept().await {
        let uplink = Arc::clone(&uplink);
        tokio::spawn(async move {
            let service = service_fn(move |request| {
                let uplink = Arc::clone(&uplink);
                async move { Ok::<_, Infallible>(forward(request, &uplink).await) }
            });
            let _ = http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
    }
}

async fn forward(request: hyper::Request<Incoming>, uplink: &Uplink) -> HttpResponse {
    let (parts, body) = request.into_parts();
    let Ok(body) = Limited::new(body, REQUEST_BODY_LIMIT).collect().await else {
        return plain(413, "request body rejected");
    };
    let headers = parts
        .headers
        .iter()
        .filter_map(|(name, value)| Some((name.to_string(), value.to_str().ok()?.to_owned())))
        .collect();
    let request = Request {
        token: String::new(),
        sequence: 0,
        method: parts.method.to_string(),
        url: parts.uri.to_string(),
        headers,
        body: body.to_bytes().to_vec(),
    };
    match uplink.request(request).await {
        Ok(reply) => render(reply),
        Err(uplink::Gone) => plain(502, "egress channel is gone"),
    }
}

fn render(reply: Reply) -> HttpResponse {
    let mut builder = hyper::Response::builder().status(reply.status);
    for (name, value) in reply.headers {
        builder = builder.header(name, value);
    }
    builder
        .body(Full::new(Bytes::from(reply.body)))
        .unwrap_or_else(|_| plain(502, "malformed upstream response"))
}

fn plain(status: u16, message: &'static str) -> HttpResponse {
    let mut response = hyper::Response::new(Full::new(Bytes::from_static(message.as_bytes())));
    *response.status_mut() =
        hyper::StatusCode::from_u16(status).unwrap_or(hyper::StatusCode::BAD_GATEWAY);
    response
}
