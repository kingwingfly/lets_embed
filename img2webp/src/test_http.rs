//! HTTP/1 connections to the queue and S3 fixtures, entirely in memory.
use std::{
    collections::HashMap,
    sync::{
        LazyLock, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use anyhow::Context;
use bytes::Bytes;
use http::{Request, Response};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use opendal::{Buffer, HttpBody, HttpTransport};
use tokio::{io::DuplexStream, sync::mpsc};

static NEXT: AtomicUsize = AtomicUsize::new(0);
static SERVERS: LazyLock<Mutex<HashMap<String, mpsc::UnboundedSender<DuplexStream>>>> =
    LazyLock::new(Mutex::default);

pub(super) fn listener() -> (mpsc::UnboundedReceiver<DuplexStream>, String) {
    let host = format!("fixture-{}.test", NEXT.fetch_add(1, Ordering::Relaxed));
    let (tx, rx) = mpsc::unbounded_channel();
    let mut servers = SERVERS.lock().unwrap();
    servers.retain(|_, tx| !tx.is_closed());
    servers.insert(host.clone(), tx);
    (rx, format!("http://{host}"))
}

async fn send(mut request: Request<Bytes>) -> anyhow::Result<Response<Bytes>> {
    let (client, server) = tokio::io::duplex(64 * 1024);
    SERVERS
        .lock()
        .unwrap()
        .get(request.uri().host().context("missing mock host")?)
        .context("unknown mock host")?
        .send(server)
        .context("mock listener closed")?;
    *request.uri_mut() = request
        .uri()
        .path_and_query()
        .context("missing request path")?
        .as_str()
        .parse()?;
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(TokioIo::new(client)).await?;
    tokio::spawn(connection);
    let (parts, body) = sender
        .send_request(request.map(Full::new))
        .await?
        .into_parts();
    Ok(Response::from_parts(
        parts,
        body.collect().await?.to_bytes(),
    ))
}

pub(super) async fn send_queue_request(
    request: reqwest::RequestBuilder,
) -> anyhow::Result<reqwest::Response> {
    let request: Request<reqwest::Body> = request.build()?.try_into()?;
    let response =
        send(request.map(|body| Bytes::copy_from_slice(body.as_bytes().unwrap()))).await?;
    Ok(response.into())
}

pub(super) struct Transport;

impl HttpTransport for Transport {
    async fn fetch(&self, request: Request<Buffer>) -> opendal::Result<Response<HttpBody>> {
        let response = send(request.map(|body| body.to_bytes()))
            .await
            .map_err(|e| {
                opendal::Error::new(opendal::ErrorKind::Unexpected, "mock HTTP request failed")
                    .set_source(e)
            })?;
        Ok(response.map(|bytes| {
            let len = bytes.len() as u64;
            HttpBody::new(futures::stream::iter([Ok(Buffer::from(bytes))]), Some(len))
        }))
    }
}
