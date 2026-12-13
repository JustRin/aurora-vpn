//! SIP022, один PSK. Заголовки потоков и UDP-сессии для AES-128/256-GCM.
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use async_trait::async_trait;
use base64::Engine;
use parking_lot::Mutex;
use rand::Rng;
use ring::aead::{Aad, LessSafeKey, Nonce};
use tokio::net::UdpSocket;

use super::{subkey, Cipher, Sealer, MAX_CHUNK, TAG};
use crate::common::{invalid, udp_socket, PacketConn, Target};

pub(super) fn decode_key(password: &str, len: usize) -> Result<Vec<u8>, String> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
    if password.contains(':') {
        return Err("ss2022: цепочка ключей не поддержана".into());
    }
    STANDARD
        .decode(password)
        .or_else(|_| STANDARD_NO_PAD.decode(password))
        .ok()
        .filter(|v| v.len() == len)
        .ok_or_else(|| format!("ss2022: нужен ключ Base64 длиной {len} байт после декодирования"))
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

fn valid_response(buf: &[u8], request: &[u8]) -> bool {
    buf.len() >= 9 + request.len()
        && buf[0] == 1
        && u64::from_be_bytes(buf[1..9].try_into().unwrap()).abs_diff(now()) <= 30
        && buf[9..].starts_with(request)
}

pub(super) fn response_len(buf: &[u8], request_salt: &[u8]) -> io::Result<usize> {
    if buf.len() != 11 + request_salt.len() || !valid_response(buf, request_salt) {
        return Err(invalid("ss2022: неверный тип, время или соль ответа"));
    }
    Ok(u16::from_be_bytes(buf[buf.len() - 2..].try_into().unwrap()) as usize)
}

pub(super) fn request(sealer: &mut Sealer, mut addr: Vec<u8>, data: &[u8], out: &mut Vec<u8>) -> io::Result<usize> {
    let padding: u16 = if data.is_empty() { rand::thread_rng().gen_range(1..=900) } else { 0 };
    addr.extend_from_slice(&padding.to_be_bytes());
    addr.resize(addr.len() + padding as usize, 0);
    let n = data.len().min(MAX_CHUNK - addr.len());
    addr.extend_from_slice(&data[..n]);
    let mut fixed = [0; 11];
    fixed[1..9].copy_from_slice(&now().to_be_bytes());
    fixed[9..].copy_from_slice(&(addr.len() as u16).to_be_bytes());
    sealer.seal(&fixed, out)?;
    sealer.seal(&addr, out)?;
    Ok(n)
}

// По одному окну на сессию сервера. Пакеты могут прийти в произвольном порядке.
#[derive(Default)]
struct Window {
    highest: u64,
    seen: [u64; 17],
}

impl Window {
    fn accept(&mut self, id: u64) -> bool {
        if self.highest.saturating_sub(id) >= 1024 {
            return false;
        }
        let block = id / 64;
        let old = self.highest / 64;
        if block > old {
            for i in old + 1..=block.min(old + 17) {
                self.seen[(i % 17) as usize] = 0;
            }
        }
        self.highest = self.highest.max(id);
        let slot = &mut self.seen[(block % 17) as usize];
        let bit = 1u64 << (id % 64);
        let fresh = *slot & bit == 0;
        *slot |= bit;
        fresh
    }
}

struct Remote {
    id: [u8; 8],
    last: Instant,
    window: Window,
}

pub(super) struct Session {
    socket: UdpSocket,
    server: SocketAddr,
    master: Vec<u8>,
    cipher: Cipher,
    id: [u8; 8],
    counter: AtomicU64,
    key: LessSafeKey,
    remotes: Mutex<Vec<Remote>>,
}

impl Session {
    pub(super) fn new(server: SocketAddr, cipher: Cipher, master: Vec<u8>) -> io::Result<Self> {
        let id: [u8; 8] = rand::random();
        let key = subkey(cipher, &master, &id)?;
        Ok(Self {
            socket: udp_socket(server.is_ipv6())?,
            server,
            master,
            cipher,
            id,
            key,
            counter: AtomicU64::new(0),
            remotes: Mutex::default(),
        })
    }

    fn header(&self, block: &mut [u8], encrypt: bool) {
        fn apply<C: BlockEncrypt<BlockSize = aes::cipher::consts::U16> + BlockDecrypt>(
            aes: C,
            block: &mut [u8],
            encrypt: bool,
        ) {
            let block = aes::Block::from_mut_slice(block);
            if encrypt {
                aes.encrypt_block(block)
            } else {
                aes.decrypt_block(block)
            }
        }
        if self.master.len() == 16 {
            apply(aes::Aes128::new_from_slice(&self.master).unwrap(), block, encrypt);
        } else {
            apply(aes::Aes256::new_from_slice(&self.master).unwrap(), block, encrypt);
        }
    }

    fn accept(&self, id: [u8; 8], packet: u64) -> bool {
        let mut remotes = self.remotes.lock();
        remotes.retain(|r| r.last.elapsed().as_secs() < 60);
        let now = Instant::now();
        if let Some(remote) = remotes.iter_mut().find(|r| r.id == id) {
            if !remote.window.accept(packet) {
                return false;
            }
            remote.last = now;
            return true;
        }
        if remotes.len() >= 8 {
            return false;
        }
        let mut window = Window::default();
        window.accept(packet);
        remotes.push(Remote { id, last: now, window });
        true
    }

    fn open(&self, buf: &mut [u8]) -> Option<(usize, Target)> {
        if buf.len() < 16 + TAG + 19 {
            return None;
        }
        let (head, body) = buf.split_at_mut(16);
        self.header(head, false);
        let id: [u8; 8] = head[..8].try_into().ok()?;
        let packet = u64::from_be_bytes(head[8..].try_into().ok()?);
        let key = subkey(self.cipher, &self.master, &id).ok()?;
        let nonce = Nonce::try_assume_unique_for_key(&head[4..]).ok()?;
        let plain = key.open_in_place(nonce, Aad::empty(), body).ok()?;
        if !valid_response(plain, &self.id) {
            return None;
        }
        let start = 19 + u16::from_be_bytes([plain[17], plain[18]]) as usize;
        let (from, used) = Target::read_socks(plain.get(start..)?)?;
        if !self.accept(id, packet) {
            return None;
        }
        let n = plain.len() - start - used;
        let offset = 16 + start + used;
        buf.copy_within(offset..offset + n, 0);
        Some((n, from))
    }
}

#[async_trait]
impl PacketConn for Session {
    async fn send(&self, data: &[u8], to: &Target) -> io::Result<()> {
        let seq = self
            .counter
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| invalid("ss2022: исчерпан счётчик UDP"))?;
        let mut packet = Vec::with_capacity(data.len() + 80);
        packet.extend_from_slice(&self.id);
        packet.extend_from_slice(&seq.to_be_bytes());
        let nonce = Nonce::try_assume_unique_for_key(&packet[4..]).unwrap();
        self.header(&mut packet, true);
        packet.push(0);
        packet.extend_from_slice(&now().to_be_bytes());
        packet.extend_from_slice(&[0, 0]); // длина padding
        to.write_socks(&mut packet);
        packet.extend_from_slice(data);
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, Aad::empty(), &mut packet[16..])
            .map_err(|_| invalid("ss2022: шифрование UDP"))?;
        packet.extend_from_slice(tag.as_ref());
        self.socket.send_to(&packet, self.server).await?;
        Ok(())
    }

    async fn recv(&self, buf: &mut [u8]) -> io::Result<(usize, Target)> {
        loop {
            let (n, source) = self.socket.recv_from(buf).await?;
            if source == self.server {
                if let Some(result) = self.open(&mut buf[..n]) {
                    return Ok(result);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_window() {
        let mut w = Window::default();
        assert!(w.accept(2) && w.accept(0) && !w.accept(2));
        assert!(w.accept(1024) && !w.accept(0) && !w.accept(2));
        assert!(w.accept(1023) && !w.accept(1023));
        assert!(w.accept(u64::MAX) && !w.accept(1024));
    }

    #[test]
    fn check_key_and_response() {
        let key = [1u8; 16];
        let encoded = base64::engine::general_purpose::STANDARD.encode(key);
        assert_eq!(decode_key(&encoded, 16).unwrap(), key);
        assert!(decode_key(&encoded, 32).is_err());
        assert!(decode_key("user:secret", 16).is_err());
        let mut header = [&[1][..], &now().to_be_bytes(), &key, &[255, 255]].concat();
        assert_eq!(response_len(&header, &key).unwrap(), 65535);
        assert!(response_len(&header, &[2; 16]).is_err());
        header[1..9].fill(0);
        assert!(response_len(&header, &key).is_err());
    }
}
