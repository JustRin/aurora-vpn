//! Shadowsocks AEAD и Shadowsocks 2022 (AES-GCM, ChaCha20-Poly1305, цепочки ключей EIH).
//! Потоковые шифры без аутентификации изолированы в legacy.

mod legacy;
mod sip022;

pub use legacy::legacy_shadowsocks_method;

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use async_trait::async_trait;
use md5::{Digest, Md5};
use rand::RngCore;
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hmac;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;

use super::Outbound;
use crate::common::{invalid, other, tcp_connect_any, udp_socket, BoxStream, PacketConn, Target};
use crate::config::OutboundOpts;

const TAG: usize = 16;
const MAX_CHUNK: usize = 0x3fff;
const MAX_WRITE_BATCH: usize = 64 * 1024;

#[derive(Clone, Copy)]
pub(super) struct Cipher {
    alg: &'static aead::Algorithm,
    pub(super) key_len: usize,
    sip022: bool,
    pub(super) chacha: bool,
}

fn cipher_for(method: &str) -> Option<Cipher> {
    let sip022 = method.starts_with("2022-blake3-");
    Some(match method {
        "chacha20-ietf-poly1305" | "chacha20-poly1305" | "2022-blake3-chacha20-poly1305" => {
            Cipher { alg: &aead::CHACHA20_POLY1305, key_len: 32, sip022, chacha: true }
        }
        "aes-256-gcm" | "2022-blake3-aes-256-gcm" => {
            Cipher { alg: &aead::AES_256_GCM, key_len: 32, sip022, chacha: false }
        }
        "aes-128-gcm" | "2022-blake3-aes-128-gcm" => {
            Cipher { alg: &aead::AES_128_GCM, key_len: 16, sip022, chacha: false }
        }
        _ => return None,
    })
}

/// EVP_BytesToKey(MD5) — историческая форма ключа Shadowsocks.
fn derive_key(password: &str, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 16);
    let mut prev: Vec<u8> = Vec::new();
    while out.len() < len {
        let mut hasher = Md5::new();
        hasher.update(&prev);
        hasher.update(password.as_bytes());
        prev = hasher.finalize().to_vec();
        out.extend_from_slice(&prev);
    }
    out.truncate(len);
    out
}

fn subkey(cipher: Cipher, master: &[u8], salt: &[u8]) -> io::Result<LessSafeKey> {
    if cipher.sip022 {
        let key = blake3::derive_key("shadowsocks 2022 session subkey", &[master, salt].concat());
        let key = UnboundKey::new(cipher.alg, &key[..cipher.key_len]).map_err(|_| invalid("ss2022: ключ"))?;
        return Ok(LessSafeKey::new(key));
    }
    let prk = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, salt), master);
    let expander = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, prk.as_ref());
    let mut okm = Vec::with_capacity(cipher.key_len + 20);
    let mut block: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while okm.len() < cipher.key_len {
        let mut ctx = hmac::Context::with_key(&expander);
        ctx.update(&block);
        ctx.update(b"ss-subkey");
        ctx.update(&[counter]);
        block = ctx.sign().as_ref().to_vec();
        okm.extend_from_slice(&block);
        counter += 1;
    }
    okm.truncate(cipher.key_len);
    let key = UnboundKey::new(cipher.alg, &okm).map_err(|_| invalid("shadowsocks: ключ"))?;
    Ok(LessSafeKey::new(key))
}

struct Sealer {
    key: LessSafeKey,
    nonce: u64,
}

impl Sealer {
    fn next(&mut self) -> Nonce {
        let mut n = [0u8; 12];
        n[..8].copy_from_slice(&self.nonce.to_le_bytes());
        self.nonce += 1;
        Nonce::assume_unique_for_key(n)
    }

    fn seal_chunk(&mut self, plain: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        self.seal(&(plain.len() as u16).to_be_bytes(), out)?;
        self.seal(plain, out)
    }

    fn seal(&mut self, plain: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        let err = |_| invalid("shadowsocks: шифрование");
        let body = out.len();
        out.extend_from_slice(plain);
        let nonce = self.next();
        let tag = self.key.seal_in_place_separate_tag(nonce, Aad::empty(), &mut out[body..]).map_err(err)?;
        out.extend_from_slice(tag.as_ref());
        Ok(())
    }
}

pub(super) fn build(o: &OutboundOpts) -> Result<std::sync::Arc<dyn Outbound>, String> {
    if let Some(legacy) = legacy::Legacy::new(o) {
        return Ok(std::sync::Arc::new(legacy));
    }
    Ok(std::sync::Arc::new(Shadowsocks::new(o)?))
}

struct Shadowsocks {
    tag: String,
    server: String,
    port: u16,
    cipher: Cipher,
    master: Vec<u8>,
    eih: Vec<sip022::IdentityKey>,
}

impl Shadowsocks {
    pub fn new(o: &OutboundOpts) -> Result<Self, String> {
        let cipher = cipher_for(&o.method).ok_or_else(|| format!("shadowsocks: метод {} не поддержан", o.method))?;
        let (master, eih) = if cipher.sip022 {
            sip022::decode_keys(&o.password, cipher)?
        } else {
            (derive_key(&o.password, cipher.key_len), Vec::new())
        };
        Ok(Self {
            tag: o.tag.clone(),
            server: o.server.clone(),
            port: o.server_port,
            cipher,
            master,
            eih,
        })
    }

    async fn addr(&self) -> io::Result<SocketAddr> {
        let addrs = crate::dns::resolve_server(&self.server, self.port).await?;
        addrs.first().copied().ok_or_else(|| other("shadowsocks: нет адреса"))
    }
}

#[async_trait]
impl Outbound for Shadowsocks {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn kind(&self) -> &'static str {
        "shadowsocks"
    }

    async fn dial(&self, target: &Target) -> io::Result<BoxStream> {
        let addrs = crate::dns::resolve_server(&self.server, self.port).await?;
        let stream = tcp_connect_any(addrs).await?;
        let mut salt = vec![0u8; self.cipher.key_len];
        rand::thread_rng().fill_bytes(&mut salt);
        let sealer = Sealer { key: subkey(self.cipher, &self.master, &salt)?, nonce: 0 };

        let mut address = Vec::with_capacity(32);
        target.write_socks(&mut address);

        Ok(Box::new(SsStream {
            io: Box::new(crate::metrics::TrackedTcpStream::new(stream)),
            cipher: self.cipher,
            master: self.master.clone(),
            eih: self.eih.clone(),
            sealer,
            salt_out: salt,
            address: Some(address),
            wbuf: Vec::new(),
            wpos: 0,
            opener: None,
            rbuf: vec![0u8; crate::common::INITIAL_READ],
            rpos: 0,
            rend: 0,
            need_payload: None,
            plain: (0, 0),
        }))
    }

    async fn dial_udp(&self, _: &Target) -> io::Result<Box<dyn PacketConn>> {
        let server = self.addr().await?;
        if self.cipher.sip022 {
            return Ok(Box::new(sip022::Session::new(
                server,
                self.cipher,
                self.master.clone(),
                self.eih.clone(),
            )?));
        }
        Ok(Box::new(SsPacket {
            socket: udp_socket(server.is_ipv6())?,
            server,
            cipher: self.cipher,
            master: self.master.clone(),
        }))
    }
}

struct SsStream {
    io: BoxStream,
    cipher: Cipher,
    master: Vec<u8>,
    eih: Vec<sip022::IdentityKey>,
    sealer: Sealer,
    salt_out: Vec<u8>,
    address: Option<Vec<u8>>,
    wbuf: Vec<u8>,
    wpos: usize,
    opener: Option<Sealer>,
    rbuf: Vec<u8>,
    rpos: usize,
    rend: usize,
    need_payload: Option<usize>,
    /// Открытый текст текущего куска внутри `rbuf`.
    plain: (usize, usize),
}

impl SsStream {
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.wpos < self.wbuf.len() {
            let n = ready!(Pin::new(&mut self.io).poll_write(cx, &self.wbuf[self.wpos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.wpos += n;
        }
        self.wbuf.clear();
        self.wpos = 0;
        Poll::Ready(Ok(()))
    }

    /// Заголовок с адресом обязан уйти, даже если клиент ждёт, что сервер заговорит первым.
    fn prepare_first(&mut self, data: &[u8]) -> io::Result<usize> {
        let Some(address) = self.address.take() else {
            return Ok(0);
        };
        self.wbuf.extend_from_slice(&self.salt_out);
        if self.cipher.sip022 {
            sip022::write_tcp_eih(&self.eih, &self.salt_out, &mut self.wbuf);
            return sip022::request(&mut self.sealer, address, data, &mut self.wbuf);
        }
        let room = MAX_CHUNK - address.len();
        let n = data.len().min(room);
        let mut first = address;
        first.extend_from_slice(&data[..n]);
        self.sealer.seal_chunk(&first, &mut self.wbuf)?;
        Ok(n)
    }
}

impl AsyncRead for SsStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.address.is_some() {
            this.prepare_first(&[])?;
        }
        if let Poll::Ready(Err(e)) = this.poll_drain(cx) {
            return Poll::Ready(Err(e));
        }
        loop {
            if this.plain.0 < this.plain.1 {
                let n = buf.remaining().min(this.plain.1 - this.plain.0);
                buf.put_slice(&this.rbuf[this.plain.0..this.plain.0 + n]);
                this.plain.0 += n;
                return Poll::Ready(Ok(()));
            }

            let avail = this.rend - this.rpos;
            let needed = if this.opener.is_none() {
                this.cipher.key_len
            } else if this.cipher.sip022 && this.opener.as_ref().is_some_and(|o| o.nonce == 0) {
                11 + this.cipher.key_len + TAG
            } else if let Some(len) = this.need_payload {
                len + TAG
            } else {
                2 + TAG
            };
            if avail >= needed {
                let start = this.rpos;
                match (&mut this.opener, this.need_payload) {
                    (None, _) => {
                        let salt = this.rbuf[start..start + needed].to_vec();
                        this.opener = Some(Sealer { key: subkey(this.cipher, &this.master, &salt)?, nonce: 0 });
                        this.rpos += needed;
                    }
                    (Some(opener), None) => {
                        let nonce = opener.next();
                        let plain = opener
                            .key
                            .open_in_place(nonce, Aad::empty(), &mut this.rbuf[start..start + needed])
                            .map_err(|_| invalid("shadowsocks: длина не прошла проверку (неверный пароль?)"))?;
                        let len = if !this.cipher.sip022 {
                            u16::from_be_bytes([plain[0], plain[1]]) as usize & MAX_CHUNK
                        } else if opener.nonce == 1 {
                            sip022::response_len(plain, &this.salt_out)?
                        } else {
                            u16::from_be_bytes([plain[0], plain[1]]) as usize
                        };
                        this.need_payload = Some(len);
                        this.rpos += needed;
                    }
                    (Some(opener), Some(len)) => {
                        let nonce = opener.next();
                        opener
                            .key
                            .open_in_place(nonce, Aad::empty(), &mut this.rbuf[start..start + needed])
                            .map_err(|_| invalid("shadowsocks: данные не прошли проверку"))?;
                        this.need_payload = None;
                        this.plain = (start, start + len);
                        this.rpos += needed;
                    }
                }
                continue;
            }

            if needed > 65536 && this.rbuf.len() < needed {
                this.rbuf.resize(needed, 0);
            }
            let space = crate::common::record_space(&mut this.rbuf, &mut this.rpos, &mut this.rend)?;
            let mut read = ReadBuf::new(space);
            ready!(Pin::new(&mut this.io).poll_read(cx, &mut read))?;
            let n = read.filled().len();
            if n == 0 {
                if this.cipher.sip022 && (avail != 0 || this.need_payload.is_some()
                    || this.opener.as_ref().is_none_or(|o| o.nonce == 0)) {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                return Poll::Ready(Ok(()));
            }
            this.rend += n;
        }
    }
}

impl AsyncWrite for SsStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        ready!(this.poll_drain(cx))?;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let total = data.len().min(MAX_WRITE_BATCH);
        let mut offset = 0;
        if this.address.is_some() {
            offset = this.prepare_first(&data[..total])?;
        }
        // Запечатываем все куски в один wbuf, чтобы отправить их за один системный вызов:
        // без этого буфер 16 КБ резался на 16383 + 1 байт и два отдельных WSASend.
        for chunk in data[offset..total].chunks(MAX_CHUNK) {
            this.sealer.seal_chunk(chunk, &mut this.wbuf)?;
        }
        if let Poll::Ready(Err(e)) = this.poll_drain(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(total))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

struct SsPacket {
    socket: UdpSocket,
    server: SocketAddr,
    cipher: Cipher,
    master: Vec<u8>,
}

fn zero_nonce() -> Nonce {
    Nonce::assume_unique_for_key([0u8; 12])
}

#[async_trait]
impl PacketConn for SsPacket {
    async fn send(&self, data: &[u8], to: &Target) -> io::Result<()> {
        let mut packet = vec![0u8; self.cipher.key_len];
        rand::thread_rng().fill_bytes(&mut packet);
        let key = subkey(self.cipher, &self.master, &packet)?;
        let start = packet.len();
        to.write_socks(&mut packet);
        packet.extend_from_slice(data);
        let tag = key
            .seal_in_place_separate_tag(zero_nonce(), Aad::empty(), &mut packet[start..])
            .map_err(|_| invalid("shadowsocks: шифрование пакета"))?;
        packet.extend_from_slice(tag.as_ref());
        self.socket.send_to(&packet, self.server).await?;
        Ok(())
    }

    async fn recv(&self, buf: &mut [u8]) -> io::Result<(usize, Target)> {
        loop {
            let n = self.socket.recv(buf).await?;
            let salt_len = self.cipher.key_len;
            if n <= salt_len + TAG {
                continue;
            }
            let Ok(key) = subkey(self.cipher, &self.master, &buf[..salt_len]) else { continue };
            let Ok(plain) = key.open_in_place(zero_nonce(), Aad::empty(), &mut buf[salt_len..n]) else {
                continue; // чужой пакет на нашем порту
            };
            let Some((from, used)) = Target::read_socks(plain) else { continue };
            let len = plain.len() - used;
            let start = salt_len + used;
            buf.copy_within(start..start + len, 0);
            return Ok((len, from));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_derivation_matches_evp_bytes_to_key() {
        // Известный вектор из реализации shadowsocks-libev для пароля "foobar".
        let key = derive_key("foobar", 32);
        assert_eq!(key[..4], [0x38, 0x58, 0xf6, 0x22]);
        assert_eq!(key.len(), 32);
    }

    #[test]
    fn stream_ciphers_require_an_explicit_method() {
        for method in [
            "aes-128-cfb",
            "aes-192-cfb",
            "aes-256-cfb",
            "aes-128-ctr",
            "aes-192-ctr",
            "aes-256-ctr",
            "chacha20-ietf",
            "xchacha20",
            "rc4-md5",
        ] {
            let opts = OutboundOpts { method: method.into(), ..Default::default() };
            assert_eq!(build(&opts).unwrap().kind(), "shadowsocks");
            assert_eq!(legacy_shadowsocks_method(method), Some(method));
            assert!(cipher_for(method).is_none());
        }
        assert_eq!(legacy_shadowsocks_method("chacha20-ietf-poly1305"), None);
        assert!(cipher_for("2022-blake3-chacha20-poly1305").is_some_and(|c| c.sip022 && c.chacha));
        assert!(build(&OutboundOpts { method: "unknown".into(), ..Default::default() }).is_err());
    }

    #[test]
    fn chunks_open_with_the_same_key() {
        let cipher = cipher_for("chacha20-ietf-poly1305").unwrap();
        let master = derive_key("pw", 32);
        let salt = [1u8; 32];
        let mut tx = Sealer { key: subkey(cipher, &master, &salt).unwrap(), nonce: 0 };
        let mut rx = Sealer { key: subkey(cipher, &master, &salt).unwrap(), nonce: 0 };
        let mut wire = Vec::new();
        tx.seal_chunk(b"hello", &mut wire).unwrap();
        let (len_part, body) = wire.split_at_mut(2 + TAG);
        let nonce = rx.next();
        let len = rx.key.open_in_place(nonce, Aad::empty(), len_part).unwrap();
        assert_eq!(len, [0, 5]);
        let nonce = rx.next();
        assert_eq!(rx.key.open_in_place(nonce, Aad::empty(), body).unwrap(), b"hello");
    }
}
