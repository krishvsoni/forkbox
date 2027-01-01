use std::convert::Infallible;
use std::time::Duration;

use forkbox_core::denial::EgressDenial;
use forkbox_core::event::HostEvent;
use forkbox_protocol::egress::{REQUEST_BODY_LIMIT, Reply, Request};
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::header::HOST;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::io::DuplexStream;
use tokio::time::timeout;

use crate::broker::refuse;
use crate::tunnels::Gateway;

const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(10);

pub(crate) async fn serve(stream: DuplexStream, gateway: &Gateway) {
    let handshake = timeout(
        HANDSHAKE_DEADLINE,
        gateway.authority.acceptor.accept(stream),
    );
    let Ok(Ok(stream)) = handshake.await else {
        gateway.telemetry.record(HostEvent::EgressDenied {
            kind: EgressDenial::Uninspectable,
            method: "TLS".into(),
            target: "unknown".into(),
            reason: "the proxy could not open this connection to inspect it".into(),
        });
        return;
    };
    let service =
        service_fn(|request| async { Ok::<_, Infallible>(render(answer(request, gateway).await)) });
    let _ = http1::Builder::new()
        .serve_connection(TokioIo::new(stream), service)
        .await;
}

async fn answer(request: hyper::Request<Incoming>, gateway: &Gateway) -> Reply {
    if let Err(error) = gateway.capability.check() {
        gateway.telemetry.record(HostEvent::CapabilityDenied {
            kind: error.kind(),
            reason: error.to_string(),
        });
        return refuse(0, 403);
    }
    let (parts, body) = request.into_parts();
    let text = |value: &hyper::header::HeaderValue| value.to_str().ok().map(str::to_owned);
    let url = if parts.uri.authority().is_some() {
        parts.uri.to_string()
    } else {
        let host = parts.headers.get(HOST).and_then(text).unwrap_or_default();
        format!("https://{host}{}", parts.uri)
    };
    let body = match Limited::new(body, REQUEST_BODY_LIMIT).collect().await {
        Ok(body) => body,
        Err(error) => {
            if error.is::<LengthLimitError>() {
                let host = parts.headers.get(HOST).and_then(text).unwrap_or_default();
                gateway.telemetry.record(HostEvent::EgressDenied {
                    kind: EgressDenial::Oversized,
                    method: parts.method.as_str().chars().take(16).collect(),
                    target: host.chars().take(256).collect(),
                    reason: "request body is over the size limit".into(),
                });
            }
            return refuse(0, 413);
        }
    };
    let headers = parts
        .headers
        .iter()
        .filter_map(|(name, value)| Some((name.to_string(), text(value)?)))
        .collect();
    gateway
        .broker
        .handle(Request {
            token: String::new(),
            sequence: 0,
            method: parts.method.to_string(),
            url,
            headers,
            body: body.to_bytes().to_vec(),
        })
        .await
}

fn render(reply: Reply) -> Response<Full<Bytes>> {
    let mut builder = Response::builder().status(reply.status);
    for (name, value) in reply.headers {
        builder = builder.header(name, value);
    }
    builder
        .body(Full::new(Bytes::from(reply.body)))
        .unwrap_or_else(|_| {
            let mut response = Response::default();
            *response.status_mut() = StatusCode::BAD_GATEWAY;
            response
        })
}
