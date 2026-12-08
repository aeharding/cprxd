// SPDX-License-Identifier: GPL-3.0-or-later
//! Encrypted HAP TCP record framing (`<= 1024`-byte chunks, `docs/WIRE_SPEC.md` §6.4).

use crate::aead::{self, TAG_LEN, hap_counter_nonce};
use crate::hkdf::ChannelKeys;
use crate::HapError;
use std::io::{self, Read, Write};

pub const HAP_MAX_CHUNK_BYTES: usize = 1024;

/// Zero-alloc stateful HAP record framer/deframer for RTSP Control and Reverse Event TCP streams.
pub struct HapStreamCipher {
    keys: ChannelKeys,
    read_counter: u64,
    write_counter: u64,
    frame_buf: [u8; 2 + HAP_MAX_CHUNK_BYTES + TAG_LEN],
}

impl HapStreamCipher {
    pub fn new(keys: ChannelKeys) -> Self {
        Self {
            keys,
            read_counter: 0,
            write_counter: 0,
            frame_buf: [0u8; 2 + HAP_MAX_CHUNK_BYTES + TAG_LEN],
        }
    }

    pub fn read_counter(&self) -> u64 {
        self.read_counter
    }

    pub fn write_counter(&self) -> u64 {
        self.write_counter
    }

    /// Encrypts `plaintext` into one or more `<= 1024`-byte HAP TCP records and writes them to `w`.
    pub fn write_encrypted<W: Write>(&mut self, w: &mut W, plaintext: &[u8]) -> Result<(), HapError> {
        if plaintext.is_empty() {
            return Ok(());
        }
        for chunk in plaintext.chunks(HAP_MAX_CHUNK_BYTES) {
            let len = chunk.len();
            let aad = (len as u16).to_le_bytes();
            self.frame_buf[0..2].copy_from_slice(&aad);
            self.frame_buf[2..2 + len].copy_from_slice(chunk);

            let nonce = hap_counter_nonce(self.write_counter);
            let tag = aead::seal_in_place(
                &self.keys.server_write_key,
                &nonce,
                &aad,
                &mut self.frame_buf[2..2 + len],
            );
            self.frame_buf[2 + len..2 + len + TAG_LEN].copy_from_slice(&tag);
            self.write_counter = self
                .write_counter
                .checked_add(1)
                .ok_or(HapError::Crypto("write nonce counter overflow"))?;
            w.write_all(&self.frame_buf[..2 + len + TAG_LEN])?;
        }
        w.flush()?;
        Ok(())
    }

    /// Reads and decrypts exactly one HAP encrypted record into `out`, appending plaintext bytes.
    /// Returns `Ok(0)` on clean EOF at record boundary.
    pub fn read_frame_into<R: Read>(
        &mut self,
        r: &mut R,
        out: &mut Vec<u8>,
    ) -> Result<usize, HapError> {
        let mut aad = [0u8; 2];
        let mut got = 0usize;
        while got < 2 {
            match r.read(&mut aad[got..]) {
                Ok(0) => {
                    return if got == 0 {
                        Ok(0)
                    } else {
                        Err(HapError::Io(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "EOF mid HAP length header",
                        )))
                    };
                }
                Ok(n) => got += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(HapError::Io(e)),
            }
        }

        let len = usize::from(u16::from_le_bytes(aad));
        if len == 0 || len > HAP_MAX_CHUNK_BYTES {
            return Err(HapError::InvalidFormat(format!(
                "invalid HAP frame length {len}"
            )));
        }
        let body = &mut self.frame_buf[..len + TAG_LEN];
        r.read_exact(body)?;

        let (ct, tag_slice) = body.split_at_mut(len);
        let tag: [u8; TAG_LEN] = tag_slice.try_into().unwrap();
        let nonce = hap_counter_nonce(self.read_counter);
        aead::open_in_place(&self.keys.server_read_key, &nonce, &aad, ct, &tag)?;
        self.read_counter = self
            .read_counter
            .checked_add(1)
            .ok_or(HapError::Crypto("read nonce counter overflow"))?;

        out.extend_from_slice(ct);
        Ok(len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hkdf::derive_control_keys;
    use std::io::Cursor;

    #[test]
    fn vector_5_hap_tcp_record_frame_and_multichunk_roundtrip() {
        let shared = [0x42u8; 32];
        let server_keys = derive_control_keys(&shared);
        let client_keys = ChannelKeys {
            server_read_key: server_keys.server_write_key,
            server_write_key: server_keys.server_read_key,
        };

        let mut server = HapStreamCipher::new(server_keys);
        let mut client = HapStreamCipher::new(client_keys);

        // Exact Vector 5: len = 5, plaintext = b"hello", counter = 0 -> 23 bytes
        let mut wire = Vec::new();
        server.write_encrypted(&mut wire, b"hello").unwrap();
        assert_eq!(wire.len(), 23);
        assert_eq!(&wire[0..2], &[0x05, 0x00]);

        let mut dec = Vec::new();
        let n = client.read_frame_into(&mut Cursor::new(&wire), &mut dec).unwrap();
        assert_eq!(n, 5);
        assert_eq!(dec, b"hello");

        // Multi-chunk > 1024 bytes roundtrip
        let big: Vec<u8> = (0..2500).map(|i| (i * 17) as u8).collect();
        wire.clear();
        client.write_encrypted(&mut wire, &big).unwrap();
        assert_eq!(wire.len(), 2500 + 3 * (2 + TAG_LEN));

        let mut cursor = Cursor::new(&wire);
        let mut recovered = Vec::new();
        while server.read_frame_into(&mut cursor, &mut recovered).unwrap() > 0 {}
        assert_eq!(recovered, big);
    }
}
