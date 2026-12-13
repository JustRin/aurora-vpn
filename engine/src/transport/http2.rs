//! Общий пул HTTP/2 и двунаправленный поток для XHTTP, HTTP и gRPC.
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{ready, Context, Poll};

use bytes::{Buf, Bytes};
use h2::client::{ResponseFuture, SendRequest};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Mutex;

use super::grpc;
use crate::common::{other, BoxStream};

/// Потоков на одно HTTP/2-соединение до открытия следующего.
const H2_STREAMS_PER_CONN: usize = 64;
const WRITE_CHUNK: usize = 16 * 1024;

pub type DialBaseFn = Arc<dyn Fn() -> Pin<Box<dyn Future<Output = io::Result<BoxStream>> + Send>> + Send + Sync>;

pub(super) fn format_authority(host: &str, port: u16, is_tls: bool) -> String {
    let trimmed = host.trim();
    if trimmed.contains(':') && !trimmed.starts_with('[') && trimmed.parse::<std::net::Ipv6Addr>().is_ok() {
        if (is_tls && port == 443) || (!is_tls && port == 80) {
            return format!("[{trimmed}]");
        }
        return format!("[{trimmed}]:{port}");
    }
    // Если порт уже задан явно (например `example.com:8443`), не дублируем.
    if trimmed.rsplit_once(':').is_some_and(|(h, p)| !h.contains(':') && p.parse::<u16>().is_ok()) {
        return trimmed.to_string();
    }
    if (is_tls && port == 443) || (!is_tls && port == 80) {
        trimmed.to_string()
    } else {
        format!("{trimmed}:{port}")
    }
}

pub(super) struct PooledH2 {
    send: SendRequest<Bytes>,
    dead: Arc<AtomicBool>,
    streams: Arc<AtomicUsize>,
    gen: u64,
}

impl PooledH2 {
    fn usable(&self, gen: u64) -> bool {
        !self.dead.load(Ordering::Relaxed) && self.gen == gen
    }
}

pub(super) async fn get_h2_conn(
    pool: &Mutex<Vec<PooledH2>>,
    dial_base: &DialBaseFn,
) -> io::Result<(SendRequest<Bytes>, Arc<AtomicBool>, Arc<AtomicUsize>)> {
    let gen = crate::common::network_generation();
    let mut guard = pool.lock().await;
    guard.retain(|c| c.usable(gen));
    if let Some(c) = guard.iter().find(|c| c.streams.load(Ordering::Relaxed) < H2_STREAMS_PER_CONN) {
        return Ok((c.send.clone(), c.dead.clone(), c.streams.clone()));
    }
    let io = dial_base().await?;
    let (send, conn) = h2::client::Builder::new()
        .header_table_size(65536)
        .enable_push(false)
        .initial_window_size(4 * 1024 * 1024)
        .initial_connection_window_size(10 * 1024 * 1024)
        .max_frame_size(16384)
        .handshake::<_, Bytes>(io)
        .await
        .map_err(|e| other(format!("http/2: рукопожатие HTTP/2: {e}")))?;
    let dead = Arc::new(AtomicBool::new(false));
    let flag = dead.clone();
    tokio::spawn(async move {
        let _ = conn.await;
        flag.store(true, Ordering::Relaxed);
    });
    let streams = Arc::new(AtomicUsize::new(0));
    guard.push(PooledH2 { send: send.clone(), dead: dead.clone(), streams: streams.clone(), gen });
    Ok((send, dead, streams))
}

pub(super) fn h2_err(e: h2::Error) -> io::Error {
    let msg = format!("http/2: {e}");
    if let Some(io) = e.into_io() {
        return io;
    }
    io::Error::new(io::ErrorKind::BrokenPipe, msg)
}

pub(super) struct StreamGuard(Arc<AtomicUsize>);

impl StreamGuard {
    pub(super) fn new(counter: &Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self(counter.clone())
    }
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

enum H2RecvState {
    Waiting(ResponseFuture),
    Streaming(h2::RecvStream),
    Done,
}

pub(super) struct H2Recv {
    state: H2RecvState,
    buf: Bytes,
    grpc: Option<grpc::Decoder>,
    _guard: StreamGuard,
}

impl H2Recv {
    pub(super) fn new(fut: ResponseFuture, guard: StreamGuard) -> Self {
        Self { state: H2RecvState::Waiting(fut), buf: Bytes::new(), grpc: None, _guard: guard }
    }

    pub(super) fn poll_read_inner(&mut self, cx: &mut Context<'_>, out: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            if !self.buf.is_empty() {
                let n = out.remaining().min(self.buf.len());
                out.put_slice(&self.buf[..n]);
                self.buf.advance(n);
                return Poll::Ready(Ok(()));
            }
            if let Some(decoder) = &mut self.grpc {
                if let Some(data) = decoder.next()? {
                    self.buf = data;
                    continue;
                }
            }
            match &mut self.state {
                H2RecvState::Waiting(fut) => {
                    let resp = match ready!(Pin::new(fut).poll(cx)) {
                        Ok(r) => r,
                        Err(e) => {
                            self.state = H2RecvState::Done;
                            return Poll::Ready(Err(h2_err(e)));
                        }
                    };
                    // Больше не опрашивать завершившийся ResponseFuture даже при
                    // ошибке в заголовках gRPC.
                    self.state = H2RecvState::Done;
                    if !resp.status().is_success() {
                        return Poll::Ready(Err(other(format!("http/2: сервер ответил {}", resp.status()))));
                    }
                    if self.grpc.is_some() {
                        grpc::check_status(resp.headers())?;
                        if !resp
                            .headers()
                            .get("content-type")
                            .is_some_and(|v| v.as_bytes().starts_with(b"application/grpc"))
                        {
                            return Poll::Ready(Err(other("grpc: неверный Content-Type")));
                        }
                    }
                    self.state = H2RecvState::Streaming(resp.into_body());
                }
                H2RecvState::Streaming(body) => match ready!(body.poll_data(cx)) {
                    Some(Ok(chunk)) => {
                        if chunk.is_empty() {
                            continue;
                        }
                        body.flow_control().release_capacity(chunk.len()).map_err(h2_err)?;
                        if let Some(decoder) = &mut self.grpc {
                            decoder.pending.extend_from_slice(&chunk);
                        } else {
                            self.buf = chunk;
                        }
                    }
                    Some(Err(e)) => {
                        self.state = H2RecvState::Done;
                        return Poll::Ready(Err(h2_err(e)));
                    }
                    None => {
                        if let Some(decoder) = &self.grpc {
                            if !decoder.pending.is_empty() {
                                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                            }
                            if let Some(trailers) = ready!(body.poll_trailers(cx)).map_err(h2_err)? {
                                grpc::check_status(&trailers)?;
                            }
                        }
                        self.state = H2RecvState::Done;
                        return Poll::Ready(Ok(()));
                    }
                },
                H2RecvState::Done => return Poll::Ready(Ok(())),
            }
        }
    }
}

pub(super) struct H2BidiStream {
    recv: H2Recv,
    tx: h2::SendStream<Bytes>,
    closed: bool,
}

impl H2BidiStream {
    pub(super) fn with_grpc(mut self) -> Self {
        self.recv.grpc = Some(grpc::Decoder::default());
        self
    }

    pub(super) fn new(resp: ResponseFuture, tx: h2::SendStream<Bytes>, guard: StreamGuard) -> Self {
        Self { recv: H2Recv::new(resp, guard), tx, closed: false }
    }
}

impl AsyncRead for H2BidiStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        self.recv.poll_read_inner(cx, buf)
    }
}

impl AsyncWrite for H2BidiStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let want = data.len().min(WRITE_CHUNK);
        self.tx.reserve_capacity(want);
        match ready!(self.tx.poll_capacity(cx)) {
            Some(Ok(cap)) => {
                let n = cap.min(want);
                // h2 сам дробит DATA. Если окно совсем мало, в очереди сверх
                // выделенной ёмкости останется не больше одного заголовка.
                let chunk = if self.recv.grpc.is_some() {
                    grpc::encode(&data[..n])
                } else {
                    Bytes::copy_from_slice(&data[..n])
                };
                self.tx.send_data(chunk, false).map_err(h2_err)?;
                Poll::Ready(Ok(n))
            }
            Some(Err(e)) => Poll::Ready(Err(h2_err(e))),
            None => Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "http/2: поток закрыт"))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.closed {
            self.closed = true;
            let _ = self.tx.send_data(Bytes::new(), true);
        }
        Poll::Ready(Ok(()))
    }
}
