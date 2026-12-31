use std::collections::HashMap;
use std::convert::Infallible;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex, PoisonError};

use forkbox_protocol::egress::{
    GUEST_PROXY_PORT, Grant, REQUEST_BODY_LIMIT, Reply, Request, Upbound,
};
use forkbox_protocol::frame::{EGRESS_FRAME_LIMIT, FrameError, read_frame, write_frame};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::io::Stdout;
use tokio::net::TcpListener;
use tokio::sync::{Mutex as AsyncMutex, oneshot};

use super::GuestError;

type HttpResponse = hyper::Response<Full<Bytes>>;

struct Uplink {
    writer: Stdout,
    sequence: u64,
}

struct Forwarder {
    grant: Grant,
    uplink: AsyncMutex<Uplink>,
    waiting: Mutex<HashMap<u64, oneshot::Sender<Reply>>>,
}

pub(super) async fn serve() -> Result<(), GuestError> {
    let mut reader = tokio::io::stdin();
    let grant: Grant = read_frame(&mut reader, EGRESS_FRAME_LIMIT).await?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, GUEST_PROXY_PORT)).await?;
    let mut writer = tokio::io::stdout();
    write_frame(&mut writer, &Upbound::Ready, EGRESS_FRAME_LIMIT).await?;
    let forwarder = Arc::new(Forwarder {
        grant,
        uplink: AsyncMutex::new(Uplink {
            writer,
            sequence: 0,
        }),
        waiting: Mutex::default(),
    });
    let accepting = tokio::spawn(accept(listener, Arc::clone(&forwarder)));
    let result = loop {
        match read_frame::<Reply, _>(&mut reader, EGRESS_FRAME_LIMIT).await {
            Ok(reply) => forwarder.settle(reply),
            Err(FrameError::Closed) => break Ok(()),
            Err(error) => break Err(error.into()),
        }
    };
    accepting.abort();
    result
}

async fn accept(listener: TcpListener, forwarder: Arc<Forwarder>) {
    while let Ok((stream, _)) = listener.accept().await {
        let forwarder = Arc::clone(&forwarder);
        tokio::spawn(async move {
            let service = service_fn(move |request| {
                let forwarder = Arc::clone(&forwarder);
                async move { Ok::<_, Infallible>(forwarder.handle(request).await) }
            });
            let _ = http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
    }
}

impl Forwarder {
    async fn handle(&self, request: hyper::Request<Incoming>) -> HttpResponse {
        let (parts, body) = request.into_parts();
        let Ok(body) = Limited::new(body, REQUEST_BODY_LIMIT).collect().await else {
            return plain(413, "request body rejected");
        };
        let headers = parts
            .headers
            .iter()
            .filter_map(|(name, value)| Some((name.to_string(), value.to_str().ok()?.to_owned())))
            .collect();
        let sent = self
            .send(Request {
                token: self.grant.token.clone(),
                sequence: 0,
                method: parts.method.to_string(),
                url: parts.uri.to_string(),
                headers,
                body: body.to_bytes().to_vec(),
            })
            .await;
        let Ok(receiver) = sent else {
            return plain(502, "egress channel is gone");
        };
        match receiver.await {
            Ok(reply) => render(reply),
            Err(_) => plain(502, "egress channel closed"),
        }
    }

    async fn send(&self, mut request: Request) -> Result<oneshot::Receiver<Reply>, FrameError> {
        let mut uplink = self.uplink.lock().await;
        uplink.sequence += 1;
        request.sequence = uplink.sequence;
        let (sender, receiver) = oneshot::channel();
        self.waiting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(request.sequence, sender);
        write_frame(
            &mut uplink.writer,
            &Upbound::Request(request),
            EGRESS_FRAME_LIMIT,
        )
        .await?;
        Ok(receiver)
    }

    fn settle(&self, reply: Reply) {
        let sender = self
            .waiting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&reply.sequence);
        if let Some(sender) = sender {
            let _ = sender.send(reply);
        }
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
