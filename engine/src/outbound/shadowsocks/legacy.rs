//! Потоковые методы Shadowsocks. Только явный выбор, без отката с AEAD.
//! TCP использует отдельный IV в каждом направлении, UDP — новый на каждую датаграмму.
use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use aes::cipher::{BlockEncrypt, KeyInit, KeyIvInit, StreamCipher};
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
    Aes128Cfb,
    Aes192Cfb,
    Aes256Cfb,
    Aes128Ctr,
    Aes192Ctr,
    Aes256Ctr,
    ChaCha20Ietf,
    XChaCha20,
    Rc4Md5,
}

const METHODS: [(&str, Method); 9] = [
    ("aes-128-cfb", Method::Aes128Cfb),
    ("aes-192-cfb", Method::Aes192Cfb),
    ("aes-256-cfb", Method::Aes256Cfb),
    ("aes-128-ctr", Method::Aes128Ctr),
    ("aes-192-ctr", Method::Aes192Ctr),
    ("aes-256-ctr", Method::Aes256Ctr),
    ("chacha20-ietf", Method::ChaCha20Ietf),
    ("xchacha20", Method::XChaCha20),
    ("rc4-md5", Method::Rc4Md5),
];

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
        let len = match method {
            Method::Aes128Cfb | Method::Aes128Ctr | Method::Rc4Md5 => 16,
            Method::Aes192Cfb | Method::Aes192Ctr => 24,
            Method::Aes256Cfb | Method::Aes256Ctr | Method::ChaCha20Ietf | Method::XChaCha20 => 32,
        };
        Self { method, master: derive_key(password, len) }
    }

    fn iv_len(&self) -> usize {
        match self.method {
            Method::ChaCha20Ietf => 12,
            Method::XChaCha20 => 24,
            _ => 16,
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
            Method::Aes128Cfb if encrypt => {
                Cipher::Cfb128Enc(cfb_mode::BufEncryptor::new_from_slices(&self.master, iv).map_err(bad_key)?)
            }
            Method::Aes128Cfb => {
                Cipher::Cfb128Dec(cfb_mode::BufDecryptor::new_from_slices(&self.master, iv).map_err(bad_key)?)
            }
            Method::Aes192Cfb if encrypt => {
                Cipher::Cfb192Enc(cfb_mode::BufEncryptor::new_from_slices(&self.master, iv).map_err(bad_key)?)
            }
            Method::Aes192Cfb => {
                Cipher::Cfb192Dec(cfb_mode::BufDecryptor::new_from_slices(&self.master, iv).map_err(bad_key)?)
            }
            Method::Aes256Cfb if encrypt => {
                Cipher::Cfb256Enc(cfb_mode::BufEncryptor::new_from_slices(&self.master, iv).map_err(bad_key)?)
            }
            Method::Aes256Cfb => {
                Cipher::Cfb256Dec(cfb_mode::BufDecryptor::new_from_slices(&self.master, iv).map_err(bad_key)?)
            }
            Method::Aes128Ctr => {
                Cipher::Ctr128(AesCtr::new(aes::Aes128::new_from_slice(&self.master).map_err(bad_key)?, iv)?)
            }
            Method::Aes192Ctr => {
                Cipher::Ctr192(AesCtr::new(aes::Aes192::new_from_slice(&self.master).map_err(bad_key)?, iv)?)
            }
            Method::Aes256Ctr => {
                Cipher::Ctr256(AesCtr::new(aes::Aes256::new_from_slice(&self.master).map_err(bad_key)?, iv)?)
            }
            Method::ChaCha20Ietf => {
                Cipher::ChaCha(chacha20::ChaCha20::new_from_slices(&self.master, iv).map_err(bad_key)?)
            }
            Method::XChaCha20 => {
                Cipher::XChaCha(chacha20::XChaCha20::new_from_slices(&self.master, iv).map_err(bad_key)?)
            }
            Method::Rc4Md5 => {
                let key = Md5::new().chain_update(&self.master).chain_update(iv).finalize();
                Cipher::Rc4(rc4::Rc4::new(&key))
            }
        })
    }
}

struct AesCtr<C> {
    cipher: C,
    counter: u128,
    keystream: [u8; 16],
    pos: usize,
}

impl<C: BlockEncrypt<BlockSize = aes::cipher::consts::U16>> AesCtr<C> {
    fn new(cipher: C, iv: &[u8]) -> io::Result<Self> {
        let bytes: [u8; 16] = iv.try_into().map_err(|_| invalid("shadowsocks: неверная длина ключа или IV"))?;
        Ok(Self { cipher, counter: u128::from_be_bytes(bytes), keystream: [0; 16], pos: 16 })
    }

    fn apply(&mut self, data: &mut [u8]) {
        for byte in data {
            if self.pos == 16 {
                self.keystream = self.counter.to_be_bytes();
                self.cipher.encrypt_block(aes::Block::from_mut_slice(&mut self.keystream));
                self.counter = self.counter.wrapping_add(1);
                self.pos = 0;
            }
            *byte ^= self.keystream[self.pos];
            self.pos += 1;
        }
    }
}

enum Cipher {
    Cfb128Enc(cfb_mode::BufEncryptor<aes::Aes128>),
    Cfb128Dec(cfb_mode::BufDecryptor<aes::Aes128>),
    Cfb192Enc(cfb_mode::BufEncryptor<aes::Aes192>),
    Cfb192Dec(cfb_mode::BufDecryptor<aes::Aes192>),
    Cfb256Enc(cfb_mode::BufEncryptor<aes::Aes256>),
    Cfb256Dec(cfb_mode::BufDecryptor<aes::Aes256>),
    Ctr128(AesCtr<aes::Aes128>),
    Ctr192(AesCtr<aes::Aes192>),
    Ctr256(AesCtr<aes::Aes256>),
    ChaCha(chacha20::ChaCha20),
    XChaCha(chacha20::XChaCha20),
    Rc4(rc4::Rc4<rc4::consts::U16>),
}

impl Cipher {
    fn apply(&mut self, data: &mut [u8]) -> io::Result<()> {
        match self {
            Self::Cfb128Enc(c) => c.encrypt(data),
            Self::Cfb128Dec(c) => c.decrypt(data),
            Self::Cfb192Enc(c) => c.encrypt(data),
            Self::Cfb192Dec(c) => c.decrypt(data),
            Self::Cfb256Enc(c) => c.encrypt(data),
            Self::Cfb256Dec(c) => c.decrypt(data),
            Self::Ctr128(c) => c.apply(data),
            Self::Ctr192(c) => c.apply(data),
            Self::Ctr256(c) => c.apply(data),
            Self::ChaCha(c) => {
                c.try_apply_keystream(data).map_err(|_| invalid("shadowsocks: исчерпан счётчик ChaCha20"))?
            }
            Self::XChaCha(c) => {
                c.try_apply_keystream(data).map_err(|_| invalid("shadowsocks: исчерпан счётчик XChaCha20"))?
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
    iv: [u8; 24],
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
        Ok(Self { io, key, tx, rx: None, iv: [0; 24], filled: 0, pending, pos: 0 })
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
            (Method::Aes128Cfb, "2dd157274ca4592d196a8969b80782a9fd4504ac10abb41a06d5828180bd799a48"),
            (Method::Aes192Cfb, "99ff532b514ca6a0c8dbce2fafb2dea11b3934785802f854ac5f9d2165518b1056"),
            (Method::Aes256Cfb, "b13e0e429e2cb04d091b766e9277aaea9308848e2d8f05e676bfc1ea4ff585f51f"),
            (Method::Aes128Ctr, "2dd157274ca4592d196a8969b80782a92beb0cbb054dbdaec8c6ba89d630537133"),
            (Method::Aes192Ctr, "99ff532b514ca6a0c8dbce2fafb2dea1aa0a0b9c46b6829ed0c4ff431f881ae413"),
            (Method::Aes256Ctr, "b13e0e429e2cb04d091b766e9277aaea7eb090ba02d59cc8fe492a650799ee500c"),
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
