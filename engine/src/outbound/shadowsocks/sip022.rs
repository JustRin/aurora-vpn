//! SIP022 (Shadowsocks 2022): AES-128/256-GCM (включая цепочки ключей EIH)
//! и ChaCha20-Poly1305 (TCP — ChaCha20-Poly1305, UDP — XChaCha20-Poly1305).
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use async_trait::async_trait;
use base64::Engine;
use chacha20poly1305::aead::AeadInPlace;
use chacha20poly1305::{Tag as ChaChaTag, XChaCha20Poly1305, XNonce};
use parking_lot::Mutex;
use rand::{Rng, RngCore};
use ring::aead::{Aad, LessSafeKey, Nonce};
use tokio::net::UdpSocket;

use super::{subkey, Cipher, Sealer, MAX_CHUNK, TAG};
use crate::common::{invalid, udp_socket, PacketConn, Target};

/// Один шаг цепочки ключей EIH: промежуточный ключ сервера и 16-байтный
/// BLAKE3-хэш следующего ключа в цепочке.
#[derive(Clone)]
pub(super) struct IdentityKey {
    pub(super) psk: Vec<u8>,
    pub(super) next_hash: [u8; 16],
}

fn decode_one(part: &str, len: usize) -> Result<Vec<u8>, String> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
    STANDARD
        .decode(part)
        .or_else(|_| STANDARD_NO_PAD.decode(part))
        .ok()
        .filter(|v| v.len() == len)
        .ok_or_else(|| format!("ss2022: нужен ключ Base64 длиной {len} байт после декодирования"))
}

/// Разобрать один PSK или цепочку `iPSK_0:...:uPSK`.
/// Возвращает `(uPSK, identity_keys)`.
pub(super) fn decode_keys(password: &str, cipher: Cipher) -> Result<(Vec<u8>, Vec<IdentityKey>), String> {
    let parts: Vec<&str> = password.split(':').collect();
    if parts.len() > 1 && cipher.chacha {
        return Err("ss2022: цепочка ключей поддерживается только для AES-GCM".into());
    }
    let mut keys = Vec::with_capacity(parts.len());
    for part in parts {
        keys.push(decode_one(part, cipher.key_len)?);
    }
    let eih = keys
        .windows(2)
        .map(|pair| {
            let digest = blake3::hash(&pair[1]);
            let mut next_hash = [0u8; 16];
            next_hash.copy_from_slice(&digest.as_bytes()[..16]);
            IdentityKey { psk: pair[0].clone(), next_hash }
        })
        .collect();
    let master = keys.pop().ok_or_else(|| "ss2022: пустой ключ".to_string())?;
    Ok((master, eih))
}

fn aes_ecb(key: &[u8], block: &mut [u8], encrypt: bool) {
    fn apply<C: BlockEncrypt<BlockSize = aes::cipher::consts::U16> + BlockDecrypt>(
        aes: C,
        block: &mut [u8],
        encrypt: bool,
    ) {
        let block = aes::Block::from_mut_slice(block);
        if encrypt {
            aes.encrypt_block(block);
        } else {
            aes.decrypt_block(block);
        }
    }
    if key.len() == 16 {
        apply(aes::Aes128::new_from_slice(key).unwrap(), block, encrypt);
    } else {
        apply(aes::Aes256::new_from_slice(key).unwrap(), block, encrypt);
    }
}

/// Заголовки EIH для TCP (SIP022-2):
/// `AES_ECB(BLAKE3_derive_key("shadowsocks 2022 identity subkey", iPSK_i || salt)[..key_len], BLAKE3(next_PSK)[..16])`.
pub(super) fn write_tcp_eih(eih: &[IdentityKey], salt: &[u8], out: &mut Vec<u8>) {
    for id in eih {
        let subkey = blake3::derive_key("shadowsocks 2022 identity subkey", &[&id.psk, salt].concat());
        let mut block = id.next_hash;
        aes_ecb(&subkey[..id.psk.len()], &mut block, true);
        out.extend_from_slice(&block);
    }
}

/// Заголовки EIH для UDP (SIP022-2):
/// `AES_ECB(iPSK_i, BLAKE3(next_PSK)[..16] ^ plain_packet_header)`.
fn write_udp_eih(eih: &[IdentityKey], plain_hdr: &[u8; 16], out: &mut Vec<u8>) {
    for id in eih {
        let mut block = [0u8; 16];
        for i in 0..16 {
            block[i] = id.next_hash[i] ^ plain_hdr[i];
        }
        aes_ecb(&id.psk, &mut block, true);
        out.extend_from_slice(&block);
    }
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

enum UdpMode {
    Aes {
        /// Внешний ключ для AES-ECB заголовка клиента: `iPSK_0` при EIH, иначе `uPSK`.
        tx_header_key: Vec<u8>,
        eih: Vec<IdentityKey>,
        key: Box<LessSafeKey>,
    },
    XChaCha(XChaCha20Poly1305),
}

pub(super) struct Session {
    socket: UdpSocket,
    server: SocketAddr,
    master: Vec<u8>,
    cipher: Cipher,
    id: [u8; 8],
    counter: AtomicU64,
    mode: UdpMode,
    remotes: Mutex<Vec<Remote>>,
}

impl Session {
    pub(super) fn new(
        server: SocketAddr,
        cipher: Cipher,
        master: Vec<u8>,
        eih: Vec<IdentityKey>,
    ) -> io::Result<Self> {
        let id: [u8; 8] = rand::random();
        let mode = if cipher.chacha {
            let aead = XChaCha20Poly1305::new_from_slice(&master).map_err(|_| invalid("ss2022: ключ"))?;
            UdpMode::XChaCha(aead)
        } else {
            let key = Box::new(subkey(cipher, &master, &id)?);
            let tx_header_key = eih.first().map_or_else(|| master.clone(), |k| k.psk.clone());
            UdpMode::Aes { tx_header_key, eih, key }
        };
        Ok(Self {
            socket: udp_socket(server.is_ipv6())?,
            server,
            master,
            cipher,
            id,
            mode,
            counter: AtomicU64::new(0),
            remotes: Mutex::default(),
        })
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

    fn seal_packet(&self, seq: u64, data: &[u8], to: &Target) -> io::Result<Vec<u8>> {
        match &self.mode {
            UdpMode::Aes { tx_header_key, eih, key } => {
                let mut plain_hdr = [0u8; 16];
                plain_hdr[..8].copy_from_slice(&self.id);
                plain_hdr[8..].copy_from_slice(&seq.to_be_bytes());
                let nonce = Nonce::try_assume_unique_for_key(&plain_hdr[4..]).unwrap();

                let mut enc_hdr = plain_hdr;
                aes_ecb(tx_header_key, &mut enc_hdr, true);

                let mut packet = Vec::with_capacity(data.len() + 80 + eih.len() * 16);
                packet.extend_from_slice(&enc_hdr);
                write_udp_eih(eih, &plain_hdr, &mut packet);
                let body_start = packet.len();
                packet.push(0);
                packet.extend_from_slice(&now().to_be_bytes());
                packet.extend_from_slice(&[0, 0]); // длина padding
                to.write_socks(&mut packet);
                packet.extend_from_slice(data);
                let tag = key
                    .seal_in_place_separate_tag(nonce, Aad::empty(), &mut packet[body_start..])
                    .map_err(|_| invalid("ss2022: шифрование UDP"))?;
                packet.extend_from_slice(tag.as_ref());
                Ok(packet)
            }
            UdpMode::XChaCha(aead) => {
                let mut nonce = [0u8; 24];
                rand::thread_rng().fill_bytes(&mut nonce);

                let mut packet = Vec::with_capacity(data.len() + 96);
                packet.extend_from_slice(&nonce);
                packet.extend_from_slice(&self.id);
                packet.extend_from_slice(&seq.to_be_bytes());
                packet.push(0);
                packet.extend_from_slice(&now().to_be_bytes());
                packet.extend_from_slice(&[0, 0]); // длина padding
                to.write_socks(&mut packet);
                packet.extend_from_slice(data);
                let tag = aead
                    .encrypt_in_place_detached(XNonce::from_slice(&nonce), &[], &mut packet[24..])
                    .map_err(|_| invalid("ss2022: шифрование UDP"))?;
                packet.extend_from_slice(tag.as_slice());
                Ok(packet)
            }
        }
    }

    fn open(&self, buf: &mut [u8]) -> Option<(usize, Target)> {
        match &self.mode {
            UdpMode::Aes { .. } => {
                if buf.len() < 16 + TAG + 19 {
                    return None;
                }
                let (head, body) = buf.split_at_mut(16);
                aes_ecb(&self.master, head, false);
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
            UdpMode::XChaCha(aead) => {
                if buf.len() < 24 + TAG + 35 {
                    return None;
                }
                let nonce: [u8; 24] = buf[..24].try_into().ok()?;
                let tag_at = buf.len() - TAG;
                let (body, tag_bytes) = buf[24..].split_at_mut(tag_at - 24);
                aead.decrypt_in_place_detached(
                    XNonce::from_slice(&nonce),
                    &[],
                    body,
                    ChaChaTag::from_slice(tag_bytes),
                )
                .ok()?;
                let id: [u8; 8] = body[..8].try_into().ok()?;
                let packet = u64::from_be_bytes(body[8..16].try_into().ok()?);
                let rest = &body[16..];
                if !valid_response(rest, &self.id) {
                    return None;
                }
                let start = 19 + u16::from_be_bytes([rest[17], rest[18]]) as usize;
                let (from, used) = Target::read_socks(rest.get(start..)?)?;
                if !self.accept(id, packet) {
                    return None;
                }
                let n = rest.len() - start - used;
                let offset = 24 + 16 + start + used;
                buf.copy_within(offset..offset + n, 0);
                Some((n, from))
            }
        }
    }
}

#[async_trait]
impl PacketConn for Session {
    async fn send(&self, data: &[u8], to: &Target) -> io::Result<()> {
        let seq = self
            .counter
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| invalid("ss2022: исчерпан счётчик UDP"))?;
        let packet = self.seal_packet(seq, data, to)?;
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
    use crate::outbound::shadowsocks::cipher_for;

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
        let aes128 = cipher_for("2022-blake3-aes-128-gcm").unwrap();
        let aes256 = cipher_for("2022-blake3-aes-256-gcm").unwrap();
        let chacha = cipher_for("2022-blake3-chacha20-poly1305").unwrap();
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);

        let key = [1u8; 16];
        let (master, eih) = decode_keys(&b64(&key), aes128).unwrap();
        assert_eq!(master, key);
        assert!(eih.is_empty());
        assert!(decode_keys(&b64(&key), aes256).is_err());

        // Цепочка из трёх ключей для AES-128-GCM.
        let k0 = [1u8; 16];
        let k1 = [2u8; 16];
        let k2 = [3u8; 16];
        let chain = format!("{}:{}:{}", b64(&k0), b64(&k1), b64(&k2));
        let (master, eih) = decode_keys(&chain, aes128).unwrap();
        assert_eq!(master, k2);
        assert_eq!(eih.len(), 2);
        assert_eq!(eih[0].psk, k0);
        assert_eq!(eih[0].next_hash, blake3::hash(&k1).as_bytes()[..16]);
        assert_eq!(eih[1].psk, k1);
        assert_eq!(eih[1].next_hash, blake3::hash(&k2).as_bytes()[..16]);

        // Цепочка ключей запрещена для 2022-blake3-chacha20-poly1305.
        let ck = [9u8; 32];
        assert!(decode_keys(&b64(&ck), chacha).is_ok());
        assert!(decode_keys(&format!("{}:{}", b64(&ck), b64(&ck)), chacha).is_err());

        // TCP EIH: каждый блок зашифрован подключом `shadowsocks 2022 identity subkey`.
        let salt = [0x55u8; 16];
        let mut wire = Vec::new();
        write_tcp_eih(&eih, &salt, &mut wire);
        assert_eq!(wire.len(), 32);
        for (i, (ipsk, next)) in [(k0, k1), (k1, k2)].into_iter().enumerate() {
            let sub = blake3::derive_key("shadowsocks 2022 identity subkey", &[&ipsk[..], &salt[..]].concat());
            let mut blk = [0u8; 16];
            blk.copy_from_slice(&wire[i * 16..(i + 1) * 16]);
            aes_ecb(&sub[..16], &mut blk, false);
            assert_eq!(&blk, &blake3::hash(&next).as_bytes()[..16]);
        }

        let mut header = [&[1][..], &now().to_be_bytes(), &key, &[255, 255]].concat();
        assert_eq!(response_len(&header, &key).unwrap(), 65535);
        assert!(response_len(&header, &[2; 16]).is_err());
        header[1..9].fill(0);
        assert!(response_len(&header, &key).is_err());
    }

    #[tokio::test]
    async fn eih_udp_client_packet_layout_and_response_decode() {
        let aes128 = cipher_for("2022-blake3-aes-128-gcm").unwrap();
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        let server_psk = [0x11u8; 16];
        let user_psk = [0x22u8; 16];
        let (master, eih) = decode_keys(&format!("{}:{}", b64(&server_psk), b64(&user_psk)), aes128).unwrap();
        let session = Session::new("127.0.0.1:9".parse().unwrap(), aes128, master, eih).unwrap();
        let target = Target::new("1.2.3.4", 53);

        // Клиентский пакет: separate header зашифрован server_psk, далее EIH, далее тело под user_psk.
        let mut pkt = session.seal_packet(7, b"ping", &target).unwrap();
        let mut hdr = [0u8; 16];
        hdr.copy_from_slice(&pkt[..16]);
        aes_ecb(&server_psk, &mut hdr, false);
        assert_eq!(&hdr[..8], &session.id);
        assert_eq!(u64::from_be_bytes(hdr[8..].try_into().unwrap()), 7);

        let mut eih_blk = [0u8; 16];
        eih_blk.copy_from_slice(&pkt[16..32]);
        aes_ecb(&server_psk, &mut eih_blk, false);
        for i in 0..16 {
            eih_blk[i] ^= hdr[i];
        }
        assert_eq!(&eih_blk, &blake3::hash(&user_psk).as_bytes()[..16]);

        let body_key = subkey(aes128, &user_psk, &session.id).unwrap();
        let nonce = Nonce::try_assume_unique_for_key(&hdr[4..]).unwrap();
        let plain = body_key.open_in_place(nonce, Aad::empty(), &mut pkt[32..]).unwrap();
        assert_eq!(plain[0], 0);
        let (decoded_target, used) = Target::read_socks(&plain[11..]).unwrap();
        assert_eq!(decoded_target, target);
        assert_eq!(&plain[11 + used..], b"ping");

        // Ответ сервера: без EIH, заголовок и тело под user_psk.
        let srv_id = [0xaa; 8];
        let mut resp_hdr = [0u8; 16];
        resp_hdr[..8].copy_from_slice(&srv_id);
        resp_hdr[8..].copy_from_slice(&0u64.to_be_bytes());
        let resp_nonce = Nonce::try_assume_unique_for_key(&resp_hdr[4..]).unwrap();
        let mut resp = resp_hdr.to_vec();
        aes_ecb(&user_psk, &mut resp[..16], true);
        let body_at = resp.len();
        resp.push(1);
        resp.extend_from_slice(&now().to_be_bytes());
        resp.extend_from_slice(&session.id);
        resp.extend_from_slice(&[0, 0]);
        target.write_socks(&mut resp);
        resp.extend_from_slice(b"pong");
        let srv_key = subkey(aes128, &user_psk, &srv_id).unwrap();
        let tag = srv_key.seal_in_place_separate_tag(resp_nonce, Aad::empty(), &mut resp[body_at..]).unwrap();
        resp.extend_from_slice(tag.as_ref());

        let (n, from) = session.open(&mut resp).unwrap();
        assert_eq!(from, target);
        assert_eq!(&resp[..n], b"pong");
    }

    #[tokio::test]
    async fn xchacha20_2022_udp_roundtrip() {
        let chacha = cipher_for("2022-blake3-chacha20-poly1305").unwrap();
        let psk = [0x42u8; 32];
        let session = Session::new("127.0.0.1:9".parse().unwrap(), chacha, psk.to_vec(), Vec::new()).unwrap();
        let target = Target::new("example.com", 443);
        let pkt = session.seal_packet(3, b"hello", &target).unwrap();

        let aead = XChaCha20Poly1305::new_from_slice(&psk).unwrap();
        let mut body = pkt[24..pkt.len() - TAG].to_vec();
        let tag = ChaChaTag::from_slice(&pkt[pkt.len() - TAG..]);
        aead.decrypt_in_place_detached(XNonce::from_slice(&pkt[..24]), &[], &mut body, tag).unwrap();
        assert_eq!(&body[..8], &session.id);
        assert_eq!(u64::from_be_bytes(body[8..16].try_into().unwrap()), 3);
        assert_eq!(body[16], 0);
        let (decoded_target, used) = Target::read_socks(&body[27..]).unwrap();
        assert_eq!(decoded_target, target);
        assert_eq!(&body[27 + used..], b"hello");

        // Имитация ответа сервера по XChaCha20-Poly1305.
        let mut resp = vec![0x77u8; 24];
        resp.extend_from_slice(&[0xbb; 8]); // server session id
        resp.extend_from_slice(&1u64.to_be_bytes());
        resp.push(1);
        resp.extend_from_slice(&now().to_be_bytes());
        resp.extend_from_slice(&session.id);
        resp.extend_from_slice(&[0, 0]);
        target.write_socks(&mut resp);
        resp.extend_from_slice(b"world");
        let nonce = XNonce::from_slice(&resp[..24]).to_owned();
        let tag = aead.encrypt_in_place_detached(&nonce, &[], &mut resp[24..]).unwrap();
        resp.extend_from_slice(tag.as_slice());

        let (n, from) = session.open(&mut resp).unwrap();
        assert_eq!(from, target);
        assert_eq!(&resp[..n], b"world");
    }
}
