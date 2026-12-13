//! Потоковые методы Shadowsocks. Только явный выбор, без отката с AEAD.
//! TCP использует отдельный IV в каждом направлении, UDP — новый на каждую датаграмму.
use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use aes::cipher::{KeyInit, KeyIvInit, StreamCipher};
use async_trait::async_trait;
use md5::{Digest, Md5};
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;

use super::{derive_key, Outbound, MAX_WRITE_BATCH};
use crate::common::{invalid, other, tcp_connect_any, udp_socket, BoxStream, PacketConn, Target};
use crate::config::OutboundOpts;
use crate::metrics::TrackedTcpStream;

#[derive(Clone, Copy)]
enum Method {
    Aes256Cfb,
    ChaCha20Ietf,
    Rc4Md5,
}

const METHODS: [(&str, Method); 3] =
    [("aes-256-cfb", Method::Aes256Cfb), ("chacha20-ietf", Method::ChaCha20Ietf), ("rc4-md5", Method::Rc4Md5)];

fn parse(name: &str) -> Option<(&'static str, Method)> {
    METHODS.into_iter().find(|(method, _)| method.eq_ignore_ascii_case(name.trim()))
}

/// Имя устаревшего метода для предупреждения в интерфейсе и журнале.
pub fn legacy_shadowsocks_method(name: &str) -> Option<&'static str> {
    parse(name).map(|(name, _)| name)
}

#[derive(Clone)]
struct Key {
    method: Method,
    master: Vec<u8>,
}

impl Key {
    fn new(method: Method, password: &str) -> Self {
        let len = if matches!(method, Method::Rc4Md5) { 16 } else { 32 };
        Self { method, master: derive_key(password, len) }
    }

    fn iv_len(&self) -> usize {
        if matches!(self.method, Method::ChaCha20Ietf) {
            12
        } else {
            16
        }
    }

    fn iv(&self) -> Vec<u8> {
        let mut iv = vec![0; self.iv_len()];
        rand::thread_rng().fill_bytes(&mut iv);
        iv
    }

    fn cipher(&self, iv: &[u8], encrypt: bool) -> io::Result<Cipher> {
        let bad_key = |_| invalid("shadowsocks: неверная длина ключа или IV");
        Ok(match self.method {
            Method::Aes256Cfb if encrypt => {
                Cipher::Encrypt(cfb_mode::BufEncryptor::new_from_slices(&self.master, iv).map_err(bad_key)?)
            }
            Method::Aes256Cfb => {
                Cipher::Decrypt(cfb_mode::BufDecryptor::new_from_slices(&self.master, iv).map_err(bad_key)?)
            }
            Method::ChaCha20Ietf => {
                Cipher::ChaCha(chacha20::ChaCha20::new_from_slices(&self.master, iv).map_err(bad_key)?)
            }
            Method::Rc4Md5 => {
                let key = Md5::new().chain_update(&self.master).chain_update(iv).finalize();
                Cipher::Rc4(rc4::Rc4::new(&key))
            }
        })
    }
}

enum Cipher {
    Encrypt(cfb_mode::BufEncryptor<aes::Aes256>),
    Decrypt(cfb_mode::BufDecryptor<aes::Aes256>),
    ChaCha(chacha20::ChaCha20),
    Rc4(rc4::Rc4<rc4::consts::U16>),
}

impl Cipher {
    fn apply(&mut self, data: &mut [u8]) -> io::Result<()> {
        match self {
            Self::Encrypt(c) => c.encrypt(data),
            Self::Decrypt(c) => c.decrypt(data),
            Self::ChaCha(c) => {
                c.try_apply_keystream(data).map_err(|_| invalid("shadowsocks: исчерпан счётчик ChaCha20"))?
            }
            Self::Rc4(c) => c.try_apply_keystream(data).map_err(|_| invalid("shadowsocks: ошибка RC4"))?,
        }
        Ok(())
    }
}

pub(super) struct Legacy {
    tag: String,
    server: String,
    port: u16,
    key: Key,
}

impl Legacy {
    pub(super) fn new(o: &OutboundOpts) -> Option<Self> {
        let (_, method) = parse(&o.method)?;
        Some(Self {
            tag: o.tag.clone(),
            server: o.server.clone(),
            port: o.server_port,
            key: Key::new(method, &o.password),
        })
    }
}

#[async_trait]
impl Outbound for Legacy {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn kind(&self) -> &'static str {
        "shadowsocks"
    }

    async fn dial(&self, target: &Target) -> io::Result<BoxStream> {
        let addrs = crate::dns::resolve_server(&self.server, self.port).await?;
        let io = Box::new(TrackedTcpStream::new(tcp_connect_any(addrs).await?));
        Ok(Box::new(Stream::new(io, self.key.clone(), target)?))
    }

    async fn dial_udp(&self, _: &Target) -> io::Result<Box<dyn PacketConn>> {
        let server = crate::dns::resolve_server(&self.server, self.port)
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| other("shadowsocks: нет адреса"))?;
        let socket = udp_socket(server.is_ipv6())?;
        socket.connect(server).await?;
        Ok(Box::new(Packet { socket, key: self.key.clone() }))
    }
}

struct Stream {
    io: BoxStream,
    key: Key,
    tx: Cipher,
    rx: Option<Cipher>,
    iv: [u8; 16],
    filled: usize,
    pending: Vec<u8>,
    pos: usize,
}

impl Stream {
    fn new(io: BoxStream, key: Key, target: &Target) -> io::Result<Self> {
        let mut pending = key.iv();
        let mut tx = key.cipher(&pending, true)?;
        target.write_socks(&mut pending);
        tx.apply(&mut pending[key.iv_len()..])?;
        Ok(Self { io, key, tx, rx: None, iv: [0; 16], filled: 0, pending, pos: 0 })
    }

    // Шифруем ровно один раз, даже если сокет принял только часть данных.
    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.pos < self.pending.len() {
            let n = ready!(Pin::new(&mut self.io).poll_write(cx, &self.pending[self.pos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.pos += n;
        }
        self.pending.clear();
        self.pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let s = self.get_mut();
        ready!(s.drain(cx))?;
        let n = data.len().min(MAX_WRITE_BATCH);
        s.pending.extend_from_slice(&data[..n]);
        if let Err(e) = s.tx.apply(&mut s.pending) {
            s.pending.clear();
            return Poll::Ready(Err(e));
        }
        if let Poll::Ready(Err(e)) = s.drain(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

impl AsyncRead for Stream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, out: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Poll::Ready(Err(e)) = s.drain(cx) {
            return Poll::Ready(Err(e));
        }
        let len = s.key.iv_len();
        while s.filled < len {
            let mut iv = ReadBuf::new(&mut s.iv[s.filled..len]);
            ready!(Pin::new(&mut s.io).poll_read(cx, &mut iv))?;
            if iv.filled().is_empty() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            s.filled += iv.filled().len();
        }
        if s.rx.is_none() {
            s.rx = Some(s.key.cipher(&s.iv[..len], false)?);
        }
        let before = out.filled().len();
        ready!(Pin::new(&mut s.io).poll_read(cx, out))?;
        s.rx.as_mut().unwrap().apply(&mut out.filled_mut()[before..])?;
        Poll::Ready(Ok(()))
    }
}

struct Packet {
    socket: UdpSocket,
    key: Key,
}

#[async_trait]
impl PacketConn for Packet {
    async fn send(&self, data: &[u8], to: &Target) -> io::Result<()> {
        let mut packet = self.key.iv();
        let mut cipher = self.key.cipher(&packet, true)?;
        to.write_socks(&mut packet);
        packet.extend_from_slice(data);
        cipher.apply(&mut packet[self.key.iv_len()..])?;
        self.socket.send(&packet).await?;
        Ok(())
    }

    async fn recv(&self, buf: &mut [u8]) -> io::Result<(usize, Target)> {
        let len = self.key.iv_len();
        loop {
            let n = self.socket.recv(buf).await?;
            if n <= len {
                continue;
            }
            let (iv, body) = buf[..n].split_at_mut(len);
            self.key.cipher(iv, false)?.apply(body)?;
            let Some((from, used)) = Target::read_socks(body) else { continue };
            buf.copy_within(len + used..n, 0);
            return Ok((n - len - used, from));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn fragmented_streams_match_openssl_vectors() {
        for (method, expected) in [
            (Method::Aes256Cfb, "b13e0e429e2cb04d091b766e9277aaea9308848e2d8f05e676bfc1ea4ff585f51f"),
            (Method::Rc4Md5, "56f1e51aaf1f65b1b75fef4a084cd458ccfd15c7dba0ea824f30d74cd8182acf60"),
            (Method::ChaCha20Ietf, "d77e6a091484083f7704fdf1b5dc885ccf825d3ee328ddf020de42463b629f2104"),
        ] {
            let key = Key::new(method, "test-password");
            let iv: Vec<u8> = (0..key.iv_len() as u8).collect();
            let mut tx = key.cipher(&iv, true).unwrap();
            let mut rx = key.cipher(&iv, false).unwrap();
            let msg = b"fragmented stream test 0123456789";
            let mut data = *msg;
            for part in data.chunks_mut(3) {
                tx.apply(part).unwrap();
            }
            let hex: String = data.iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(hex, expected);
            for part in data.chunks_mut(7) {
                rx.apply(part).unwrap();
            }
            assert_eq!(&data, msg);
        }
    }

    #[tokio::test]
    async fn partial_writes_and_fragmented_iv() {
        for (_, method) in METHODS {
            let (client, mut server) = tokio::io::duplex(3);
            let key = Key::new(method, "password");
            let target = Target::new("example.org", 443);
            let mut stream = Stream::new(Box::new(client), key.clone(), &target).unwrap();
            let ((), ()) = tokio::join!(
                async {
                    stream.write_all(b"request").await.unwrap();
                    stream.flush().await.unwrap();
                    let mut reply = [0; 5];
                    stream.read_exact(&mut reply).await.unwrap();
                    assert_eq!(&reply, b"reply");
                },
                async {
                    let mut iv = vec![0; key.iv_len()];
                    server.read_exact(&mut iv).await.unwrap();
                    let mut expect = Vec::new();
                    target.write_socks(&mut expect);
                    expect.extend_from_slice(b"request");
                    let mut data = vec![0; expect.len()];
                    server.read_exact(&mut data).await.unwrap();
                    key.cipher(&iv, false).unwrap().apply(&mut data).unwrap();
                    assert_eq!(data, expect);
                    let iv = key.iv();
                    server.write_all(&iv).await.unwrap();
                    let mut reply = *b"reply";
                    key.cipher(&iv, true).unwrap().apply(&mut reply).unwrap();
                    server.write_all(&reply).await.unwrap();
                }
            );
        }
    }
}
