//! HTTP V2Ray без TLS передаёт поток после заголовков HTTP/1.1.
//! С TLS используется HTTP/2. Для gRPC нужен HTTP/2 и на открытом TCP.
use std::io;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::task::{ready, Context, Poll};

use http::{Method, Request, Uri};
use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, BufReader, ReadBuf};
use tokio::sync::Mutex;

use super::http2::{format_authority, get_h2_conn, h2_err, DialBaseFn, H2BidiStream, PooledH2, StreamGuard};
use super::{grpc, EarlyWrite, Upstream};
use crate::common::{invalid, other, BoxStream};
use crate::config::TransportOpts;

#[derive(Clone)]
pub struct Options {
    grpc: bool,
    host: String,
    path: String,
    method: Method,
    headers: Vec<(String, String)>,
    pool: Arc<Mutex<Vec<PooledH2>>>,
}

impl Options {
    pub fn new(opts: &TransportOpts, host: String, headers: Vec<(String, String)>) -> Result<Self, String> {
        let grpc = opts.kind == "grpc";
        let (path, method) = if grpc {
            if !matches!(opts.mode.as_str(), "" | "gun") {
                return Err(format!("grpc: режим {} не поддержан", opts.mode));
            }
            (grpc::path(&opts.service_name), Method::POST)
        } else {
            let path = if opts.path.starts_with('/') { opts.path.clone() } else { format!("/{}", opts.path) };
            let method = if opts.method.is_empty() {
                Method::PUT
            } else {
                opts.method.parse().map_err(|_| "http: неверный метод")?
            };
            (path, method)
        };
        Ok(Self { grpc, host, path, method, headers, pool: Default::default() })
    }

    fn request(&self, up: &Upstream) -> io::Result<Request<()>> {
        let tls = up.tls.is_some();
        let authority = if !self.host.is_empty() {
            self.host.clone()
        } else if self.grpc {
            let host = up.tls.as_ref().map_or(up.server.as_str(), |t| &t.sni);
            format_authority(host, up.port, tls)
        } else if tls {
            "www.example.com".into()
        } else {
            format_authority(&up.server, 80, false)
        };
        let uri = Uri::builder()
            .scheme(if tls { "https" } else { "http" })
            .authority(authority)
            .path_and_query(self.path.as_str())
            .build()
            .map_err(|e| invalid(format!("http: неверный адрес: {e}")))?;
        let mut req = Request::builder().method(self.method.clone()).uri(uri);
        if self.grpc {
            req = req
                .header("content-type", "application/grpc")
                .header("te", "trailers")
                .header("user-agent", "grpc-go/1.48.0");
        }
        for (k, v) in &self.headers {
            if matches!(
                k.to_ascii_lowercase().as_str(),
                "connection" | "transfer-encoding" | "content-length" | "upgrade" | "keep-alive" | "te"
            ) {
                continue;
            }
            req = req.header(k, v);
        }
        req.body(()).map_err(|e| invalid(format!("http: неверный запрос: {e}")))
    }

    pub async fn connect(&self, up: &Upstream, dial: DialBaseFn) -> io::Result<BoxStream> {
        let req = self.request(up)?;
        if !self.grpc && up.tls.is_none() {
            let mut head =
                format!("{} {} HTTP/1.1\r\nHost: {}\r\n", req.method(), self.path, req.uri().authority().unwrap())
                    .into_bytes();
            for (name, value) in req.headers() {
                head.extend_from_slice(name.as_str().as_bytes());
                head.extend_from_slice(b": ");
                head.extend_from_slice(value.as_bytes());
                head.extend_from_slice(b"\r\n");
            }
            head.extend_from_slice(b"\r\n");
            let io = BufReader::new(dial().await?);
            return Ok(Box::new(EarlyWrite::new(Http1 { io, head: Some(Vec::new()) }, head)));
        }

        // Ответ может прийти лишь после первого пакета VLESS/VMess/Trojan.
        // Повторяем только открытие потока, пока не отправили данные.
        for attempt in 0..2 {
            let (send, dead, streams) = get_h2_conn(&self.pool, &dial).await?;
            match send.ready().await.and_then(|mut s| s.send_request(req.clone(), false)) {
                Ok((resp, tx)) => {
                    let stream = H2BidiStream::new(resp, tx, StreamGuard::new(&streams));
                    return Ok(Box::new(if self.grpc { stream.with_grpc() } else { stream }));
                }
                Err(e) => {
                    dead.store(true, Ordering::Relaxed);
                    if attempt != 0 {
                        return Err(h2_err(e));
                    }
                }
            }
        }
        unreachable!()
    }
}

struct Http1 {
    io: BufReader<BoxStream>,
    head: Option<Vec<u8>>,
}

impl AsyncRead for Http1 {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, out: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while let Some(head) = &mut this.head {
            let buf = ready!(Pin::new(&mut this.io).poll_fill_buf(cx))?;
            if buf.is_empty() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            let mut used = 0;
            for &b in buf {
                head.push(b);
                used += 1;
                if head.len() > 16384 {
                    return Poll::Ready(Err(invalid("http: слишком большой заголовок")));
                }
                if head.ends_with(b"\r\n\r\n") {
                    let line = String::from_utf8_lossy(head);
                    let mut parts = line.split_ascii_whitespace();
                    if !matches!(parts.next(), Some("HTTP/1.1" | "HTTP/1.0")) || parts.next() != Some("200") {
                        return Poll::Ready(Err(other("http: ожидался ответ 200")));
                    }
                    this.head = None;
                    break;
                }
            }
            Pin::new(&mut this.io).consume(used);
        }
        Pin::new(&mut this.io).poll_read(cx, out)
    }
}

impl AsyncWrite for Http1 {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::OutboundOpts;
    use crate::transport::Transport;
    use serde_json::json;
    use tokio::io::AsyncReadExt;

    #[test]
    fn config_to_http2_request() {
        for kind in ["grpc", "http"] {
            let config: OutboundOpts = serde_json::from_value(json!({
                "server": "127.0.0.1", "server_port": 8443,
                "tls": {"enabled": true, "server_name": "example.org", "alpn": ["http/1.1", "h2"]},
                "transport": if kind == "grpc" {
                    json!({"type": "grpc", "service_name": "test"})
                } else {
                    json!({"type": "http", "host": ["foo.test"], "path": "api?q=1", "headers": {"X-Test": ["value"]}})
                }
            }))
            .unwrap();
            let up = Upstream::from_opts(&config).unwrap();
            let Transport::Http(opts) = &up.transport else { panic!("HTTP") };
            assert_eq!(up.tls.as_ref().unwrap().alpn, ["h2"]);
            let req = opts.request(&up).unwrap();
            if kind == "grpc" {
                assert_eq!(req.method(), Method::POST);
                assert_eq!(req.uri(), "https://example.org:8443/test/Tun");
                assert_eq!(req.headers()["te"], "trailers");
            } else {
                assert_eq!(req.method(), Method::PUT);
                assert_eq!(req.uri(), "https://foo.test/api?q=1");
                assert_eq!(req.headers()["x-test"], "value");
            }
        }
    }

    #[tokio::test]
    async fn http1_preserves_payload_and_rejects_bad_response() {
        for (status, success) in [("200", true), ("403", false)] {
            let data = format!("HTTP/1.1 {status} test\r\nX-Test: ok\r\n\r\ndata");
            let io = BufReader::with_capacity(3, Box::new(std::io::Cursor::new(data.into_bytes())) as BoxStream);
            let mut http = Http1 { io, head: Some(Vec::new()) };
            let mut result = Vec::new();
            assert_eq!(http.read_to_end(&mut result).await.is_ok(), success);
            if success {
                assert_eq!(result, b"data");
            } else {
                assert!(result.is_empty());
            }
        }
    }
}
