// SPDX-License-Identifier: GPL-3.0-or-later
//! Clean-room HomeKit Accessory Protocol (HAP) cryptography, pairing, and framing for `cprxd`.
//!
//! Zero OpenSSL dependency; 100% GPL-3.0-or-later compatible crates + dedicated
//! 2-block-interleaved ARMv7 NEON ChaCha20-Poly1305 AEAD.

pub mod aead;
pub mod auth_setup;
pub mod hkdf;
pub mod pair_setup;
pub mod pair_verify;
pub mod srp;
pub mod store;
pub mod stream;
pub mod tlv8;

use std::fmt;

#[derive(Debug)]
pub enum HapError {
    Tlv(&'static str),
    Crypto(&'static str),
    Authentication,
    InvalidState { expected: u8, actual: u8 },
    UnknownController(String),
    InvalidFormat(String),
    Io(std::io::Error),
    Mfi(cprx_mfi::MfiError),
}

impl fmt::Display for HapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tlv(msg) => write!(f, "HAP TLV8 error: {msg}"),
            Self::Crypto(msg) => write!(f, "HAP crypto error: {msg}"),
            Self::Authentication => f.write_str("HAP authentication failed"),
            Self::InvalidState { expected, actual } => {
                write!(f, "HAP invalid state: expected M{expected}, got M{actual}")
            }
            Self::UnknownController(id) => write!(f, "HAP unknown controller id: {id}"),
            Self::InvalidFormat(msg) => write!(f, "HAP invalid format: {msg}"),
            Self::Io(e) => write!(f, "HAP I/O error: {e}"),
            Self::Mfi(e) => write!(f, "HAP MFi error: {e}"),
        }
    }
}

impl std::error::Error for HapError {}

impl From<std::io::Error> for HapError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<cprx_mfi::MfiError> for HapError {
    fn from(e: cprx_mfi::MfiError) -> Self {
        Self::Mfi(e)
    }
}
