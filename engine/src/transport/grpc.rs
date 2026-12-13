//! V2Ray gRPC Gun. Границы DATA HTTP/2 не совпадают с границами Hunk.
use std::io;

use crate::common::invalid;
use bytes::{Buf, BufMut, Bytes, BytesMut};

const MAX_MESSAGE: usize = 4 * 1024 * 1024;

pub(super) fn path(service: &str) -> String {
    use std::fmt::Write;
    let custom = service.starts_with('/');
    let name = if custom { service.split('|').next().unwrap_or_default() } else { service };
    let mut path = String::new();
    if !custom {
        path.push('/');
    }
    for b in name.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~$&+:=@".contains(&b) || (custom && b == b'/') {
            path.push(b as char);
        } else {
            let _ = write!(path, "%{b:02X}");
        }
    }
    if !custom {
        path.push_str("/Tun");
    }
    path
}

pub(super) fn encode(data: &[u8]) -> Bytes {
    let mut buf = BytesMut::with_capacity(data.len() + 10);
    buf.put_u8(0); // без сжатия
    buf.put_u32(0);
    buf.put_u8(0x0a); // protobuf bytes, поле 1
    let mut n = data.len();
    while n >= 128 {
        buf.put_u8((n as u8) | 0x80);
        n >>= 7;
    }
    buf.put_u8(n as u8);
    buf.extend_from_slice(data);
    let len = (buf.len() - 5) as u32;
    buf[1..5].copy_from_slice(&len.to_be_bytes());
    buf.freeze()
}

#[derive(Default)]
pub(super) struct Decoder {
    pub pending: BytesMut,
}

impl Decoder {
    pub(super) fn next(&mut self) -> io::Result<Option<Bytes>> {
        while self.pending.len() >= 5 {
            if self.pending[0] != 0 {
                return Err(invalid("grpc: сжатие не поддерживается"));
            }
            let size = (&self.pending[1..5]).get_u32() as usize;
            if size > MAX_MESSAGE {
                return Err(invalid("grpc: слишком большое сообщение"));
            }
            if self.pending.len() < 5 + size {
                break;
            }
            self.pending.advance(5);
            if size == 0 {
                continue;
            }
            let mut msg = self.pending.split_to(size).freeze();
            if msg.get_u8() != 0x0a {
                return Err(invalid("grpc: неверное поле Hunk"));
            }
            let mut len = 0u32;
            for shift in [0, 7, 14, 21] {
                if msg.is_empty() {
                    return Err(invalid("grpc: нет длины Hunk"));
                }
                let b = msg.get_u8();
                len |= ((b & 127) as u32) << shift;
                if b < 128 {
                    if len as usize != msg.len() {
                        return Err(invalid("grpc: неверная длина Hunk"));
                    }
                    if !msg.is_empty() {
                        return Ok(Some(msg));
                    }
                    break;
                }
                if shift == 21 {
                    return Err(invalid("grpc: переполнение длины Hunk"));
                }
            }
        }
        Ok(None)
    }
}

pub(super) fn check_status(headers: &http::HeaderMap) -> io::Result<()> {
    if let Some(status) = headers.get("grpc-status") {
        if status != "0" {
            return Err(invalid(format!("grpc: сервер вернул статус {status:?}")));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_paths() {
        assert_eq!(path(""), "//Tun");
        assert_eq!(path("a/b 1"), "/a%2Fb%201/Tun");
        assert_eq!(path("/a/b/MyTun|Multi"), "/a/b/MyTun");
    }

    #[test]
    fn fragmented_and_coalesced() {
        let mut d = Decoder::default();
        for n in [1, 127, 128, 16384, 65536] {
            let data = vec![3; n];
            let encoded = encode(&data);
            for &b in &encoded[..encoded.len() - 1] {
                d.pending.put_u8(b);
                assert!(d.next().unwrap().is_none());
            }
            d.pending.put_u8(3);
            d.pending.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 10, 1, 7]);
            assert_eq!(d.next().unwrap().unwrap(), data);
            assert_eq!(&d.next().unwrap().unwrap()[..], &[7]);
            assert!(d.next().unwrap().is_none());
        }
    }

    #[test]
    fn reject_invalid_frames() {
        for data in [
            &[1, 0, 0, 0, 0][..],
            &[0, 255, 255, 255, 255],
            &[0, 0, 0, 0, 2, 10, 3],
            &[0, 0, 0, 0, 5, 10, 128, 128, 128, 128],
        ] {
            let mut d = Decoder { pending: BytesMut::from(data) };
            assert!(d.next().is_err());
        }
    }
}
