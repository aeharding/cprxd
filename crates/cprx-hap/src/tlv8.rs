// SPDX-License-Identifier: GPL-3.0-or-later
//! HAP TLV8 encoder and decoder (`docs/WIRE_SPEC.md` §6.1).

use crate::HapError;

pub const TAG_METHOD: u8 = 0x00;
pub const TAG_IDENTIFIER: u8 = 0x01;
pub const TAG_SALT: u8 = 0x02;
pub const TAG_PUBLIC_KEY: u8 = 0x03;
pub const TAG_PROOF: u8 = 0x04;
pub const TAG_ENCRYPTED_DATA: u8 = 0x05;
pub const TAG_STATE: u8 = 0x06;
pub const TAG_ERROR: u8 = 0x07;
pub const TAG_RETRY_DELAY: u8 = 0x08;
pub const TAG_CERTIFICATE: u8 = 0x09;
pub const TAG_SIGNATURE: u8 = 0x0A;
pub const TAG_PERMISSIONS: u8 = 0x0B;
pub const TAG_FRAGMENT_DATA: u8 = 0x0C;
pub const TAG_FRAGMENT_LAST: u8 = 0x0D;
pub const TAG_FLAGS: u8 = 0x13;
pub const TAG_SEPARATOR: u8 = 0xFF;

pub const METHOD_PAIR_SETUP: u8 = 0x00;
pub const METHOD_PAIR_SETUP_AUTH: u8 = 0x01;
pub const METHOD_PAIR_VERIFY: u8 = 0x02;
pub const METHOD_ADD_PAIRING: u8 = 0x03;
pub const METHOD_REMOVE_PAIRING: u8 = 0x04;
pub const METHOD_LIST_PAIRINGS: u8 = 0x05;

pub const ERR_UNKNOWN: u8 = 0x01;
pub const ERR_AUTHENTICATION: u8 = 0x02;
pub const ERR_BACKOFF: u8 = 0x03;
pub const ERR_MAX_PEERS: u8 = 0x04;
pub const ERR_MAX_TRIES: u8 = 0x05;
pub const ERR_UNAVAILABLE: u8 = 0x06;
pub const ERR_BUSY: u8 = 0x07;

/// Hard upper bound on a single decoded TLV8 payload to prevent unbounded allocation.
pub const MAX_TLV8_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlvItem {
    pub tag: u8,
    pub value: Vec<u8>,
}

/// Encodes `(tag, bytes)` pairs into HAP TLV8, automatically fragmenting values > 255 bytes
/// into consecutive chunks with the identical `tag`.
pub fn encode(items: &[(u8, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for &(tag, val) in items {
        encode_into(&mut out, tag, val);
    }
    out
}

pub fn encode_into(out: &mut Vec<u8>, tag: u8, val: &[u8]) {
    if val.is_empty() {
        out.push(tag);
        out.push(0);
        return;
    }
    for chunk in val.chunks(255) {
        out.push(tag);
        out.push(chunk.len() as u8);
        out.extend_from_slice(chunk);
    }
}

/// Decodes HAP TLV8 bytes, concatenating consecutive same-type fragments per HAP spec.
pub fn decode(data: &[u8]) -> Result<Vec<TlvItem>, HapError> {
    if data.len() > MAX_TLV8_BYTES {
        return Err(HapError::Tlv("TLV8 payload exceeds maximum size"));
    }
    let mut items: Vec<TlvItem> = Vec::new();
    let mut off = 0usize;
    while off < data.len() {
        if off + 2 > data.len() {
            return Err(HapError::Tlv("truncated TLV8 header"));
        }
        let tag = data[off];
        let len = usize::from(data[off + 1]);
        off += 2;
        if off + len > data.len() {
            return Err(HapError::Tlv("truncated TLV8 value"));
        }
        let slice = &data[off..off + len];
        off += len;

        if tag != TAG_SEPARATOR
            && let Some(last) = items.last_mut()
            && last.tag == tag
        {
            last.value.extend_from_slice(slice);
            continue;
        }
        items.push(TlvItem {
            tag,
            value: slice.to_vec(),
        });
    }
    Ok(items)
}

pub fn find(items: &[TlvItem], tag: u8) -> Option<&[u8]> {
    items
        .iter()
        .find(|it| it.tag == tag)
        .map(|it| it.value.as_slice())
}

pub fn find_u8(items: &[TlvItem], tag: u8) -> Option<u8> {
    let v = find(items, tag)?;
    if v.len() == 1 { Some(v[0]) } else { None }
}

pub fn encode_error(state: u8, error: u8) -> Vec<u8> {
    encode(&[(TAG_STATE, &[state]), (TAG_ERROR, &[error])])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vector_4_tlv8_multi_chunk_fragmentation() {
        let big = vec![0xABu8; 384];
        let wire = encode(&[(TAG_PUBLIC_KEY, &big)]);
        assert_eq!(wire.len(), 388);
        assert_eq!(wire[0], TAG_PUBLIC_KEY);
        assert_eq!(wire[1], 0xFF);
        assert!(wire[2..257].iter().all(|&b| b == 0xAB));
        assert_eq!(wire[257], TAG_PUBLIC_KEY);
        assert_eq!(wire[258], 0x81);
        assert!(wire[259..388].iter().all(|&b| b == 0xAB));

        let decoded = decode(&wire).expect("decode vector 4");
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].tag, TAG_PUBLIC_KEY);
        assert_eq!(decoded[0].value, big);
    }

    #[test]
    fn rejects_truncated_tlv8() {
        assert!(decode(&[0x06]).is_err());
        assert!(decode(&[0x06, 0x02, 0x01]).is_err());
    }
}
