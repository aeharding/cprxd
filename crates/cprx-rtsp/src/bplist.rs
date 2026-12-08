// SPDX-License-Identifier: GPL-3.0-or-later
//! Clean-room zero-bloat Apple Binary Plist (`bplist00`) encoder & decoder.

use std::fmt;

const BPLIST_MAGIC: &[u8; 8] = b"bplist00";
const MAX_PLIST_DEPTH: usize = 32;
const MAX_PLIST_OBJECTS: usize = 4096;
const MAX_PLIST_NODES: usize = 8192;
const MAX_PLIST_DECODED_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq)]
pub enum Plist {
    Null,
    Bool(bool),
    Int(i64),
    UInt(u64),
    Real(f64),
    Date(f64),
    Data(Vec<u8>),
    String(String),
    Array(Vec<Plist>),
    Dict(Vec<(String, Plist)>),
}

impl Plist {
    pub fn dict(entries: Vec<(&str, Plist)>) -> Self {
        Self::Dict(
            entries
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect(),
        )
    }

    pub fn as_dict(&self) -> Option<&[(String, Plist)]> {
        match self {
            Self::Dict(d) => Some(d),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&Plist> {
        self.as_dict()?
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(v) => Some(*v),
            Self::UInt(v) => i64::try_from(*v).ok(),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::UInt(v) => Some(*v),
            Self::Int(v) if *v >= 0 => Some(*v as u64),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Real(f) => Some(*f),
            Self::Int(v) => Some(*v as f64),
            Self::UInt(v) => Some(*v as f64),
            _ => None,
        }
    }

    pub fn as_data(&self) -> Option<&[u8]> {
        match self {
            Self::Data(b) => Some(b.as_slice()),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Plist]> {
        match self {
            Self::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlistError(pub String);

impl fmt::Display for PlistError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "bplist00 error: {}", self.0)
    }
}

impl std::error::Error for PlistError {}

// ── Encoder ───────────────────────────────────────────────────────────────────

enum FlatObj<'a> {
    Null,
    Bool(bool),
    Int(i64),
    UInt(u64),
    Real(f64),
    Date(f64),
    Data(&'a [u8]),
    String(&'a str),
    Array(Vec<usize>),
    Dict(Vec<usize>, Vec<usize>),
}

fn flatten<'a>(
    val: &'a Plist,
    objs: &mut Vec<FlatObj<'a>>,
    depth: usize,
) -> Result<usize, PlistError> {
    if depth > MAX_PLIST_DEPTH {
        return Err(PlistError("maximum nesting depth exceeded".into()));
    }
    let idx = objs.len();
    match val {
        Plist::Null => objs.push(FlatObj::Null),
        Plist::Bool(b) => objs.push(FlatObj::Bool(*b)),
        Plist::Int(v) => objs.push(FlatObj::Int(*v)),
        Plist::UInt(v) => objs.push(FlatObj::UInt(*v)),
        Plist::Real(v) => objs.push(FlatObj::Real(*v)),
        Plist::Date(v) => objs.push(FlatObj::Date(*v)),
        Plist::Data(b) => objs.push(FlatObj::Data(b)),
        Plist::String(s) => objs.push(FlatObj::String(s)),
        Plist::Array(arr) => {
            objs.push(FlatObj::Null); // placeholder
            let mut refs = Vec::with_capacity(arr.len());
            for item in arr {
                refs.push(flatten(item, objs, depth + 1)?);
            }
            objs[idx] = FlatObj::Array(refs);
        }
        Plist::Dict(entries) => {
            objs.push(FlatObj::Null); // placeholder
            let mut krefs = Vec::with_capacity(entries.len());
            let mut vrefs = Vec::with_capacity(entries.len());
            for (k, _) in entries {
                let ki = objs.len();
                objs.push(FlatObj::String(k));
                krefs.push(ki);
            }
            for (_, v) in entries {
                vrefs.push(flatten(v, objs, depth + 1)?);
            }
            objs[idx] = FlatObj::Dict(krefs, vrefs);
        }
    }
    Ok(idx)
}

fn write_length_marker(out: &mut Vec<u8>, high_nibble: u8, len: usize) {
    if len < 15 {
        out.push((high_nibble << 4) | (len as u8));
    } else {
        out.push((high_nibble << 4) | 0x0F);
        write_int_obj(out, len as u64);
    }
}

fn write_int_obj(out: &mut Vec<u8>, val: u64) {
    if val <= u64::from(u8::MAX) {
        out.push(0x10);
        out.push(val as u8);
    } else if val <= u64::from(u16::MAX) {
        out.push(0x11);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= u64::from(u32::MAX) {
        out.push(0x12);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    } else if val <= i64::MAX as u64 {
        out.push(0x13);
        out.extend_from_slice(&val.to_be_bytes());
    } else {
        // Per Apple CFBinaryPList: unsigned u64 > i64::MAX uses 16-byte signed marker 0x14.
        out.push(0x14);
        out.extend_from_slice(&[0u8; 8]);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

fn write_signed_int_obj(out: &mut Vec<u8>, val: i64) {
    if val < 0 {
        // Apple bplist00 always encodes negative integers as 8-byte signed BE (marker 0x13).
        out.push(0x13);
        out.extend_from_slice(&val.to_be_bytes());
    } else {
        write_int_obj(out, val as u64);
    }
}

fn write_sized_be(out: &mut Vec<u8>, val: usize, byte_size: u8) {
    match byte_size {
        1 => out.push(val as u8),
        2 => out.extend_from_slice(&(val as u16).to_be_bytes()),
        4 => out.extend_from_slice(&(val as u32).to_be_bytes()),
        8 => out.extend_from_slice(&(val as u64).to_be_bytes()),
        _ => unreachable!(),
    }
}

fn min_byte_size(max_val: usize) -> u8 {
    if max_val <= usize::from(u8::MAX) {
        1
    } else if max_val <= usize::from(u16::MAX) {
        2
    } else if max_val <= u32::MAX as usize {
        4
    } else {
        8
    }
}

pub fn encode(root: &Plist) -> Result<Vec<u8>, PlistError> {
    let mut objs = Vec::new();
    let root_idx = flatten(root, &mut objs, 0)?;
    let num_objects = objs.len();
    let ref_size = min_byte_size(num_objects.saturating_sub(1));

    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(BPLIST_MAGIC);
    let mut offsets = Vec::with_capacity(num_objects);

    for obj in &objs {
        offsets.push(out.len());
        match obj {
            FlatObj::Null => out.push(0x00),
            FlatObj::Bool(false) => out.push(0x08),
            FlatObj::Bool(true) => out.push(0x09),
            FlatObj::Int(v) => write_signed_int_obj(&mut out, *v),
            FlatObj::UInt(v) => write_int_obj(&mut out, *v),
            FlatObj::Real(f) => {
                out.push(0x23);
                out.extend_from_slice(&f.to_be_bytes());
            }
            FlatObj::Date(d) => {
                out.push(0x33);
                out.extend_from_slice(&d.to_be_bytes());
            }
            FlatObj::Data(b) => {
                write_length_marker(&mut out, 0x04, b.len());
                out.extend_from_slice(b);
            }
            FlatObj::String(s) => {
                if s.is_ascii() {
                    write_length_marker(&mut out, 0x05, s.len());
                    out.extend_from_slice(s.as_bytes());
                } else {
                    let units: Vec<u16> = s.encode_utf16().collect();
                    write_length_marker(&mut out, 0x06, units.len());
                    for u in units {
                        out.extend_from_slice(&u.to_be_bytes());
                    }
                }
            }
            FlatObj::Array(refs) => {
                write_length_marker(&mut out, 0x0A, refs.len());
                for &r in refs {
                    write_sized_be(&mut out, r, ref_size);
                }
            }
            FlatObj::Dict(krefs, vrefs) => {
                write_length_marker(&mut out, 0x0D, krefs.len());
                for &k in krefs {
                    write_sized_be(&mut out, k, ref_size);
                }
                for &v in vrefs {
                    write_sized_be(&mut out, v, ref_size);
                }
            }
        }
    }

    let offset_table_offset = out.len();
    let offset_int_size = min_byte_size(offset_table_offset);
    for off in offsets {
        write_sized_be(&mut out, off, offset_int_size);
    }

    // 32-byte trailer
    out.extend_from_slice(&[0u8; 6]);
    out.push(offset_int_size);
    out.push(ref_size);
    out.extend_from_slice(&(num_objects as u64).to_be_bytes());
    out.extend_from_slice(&(root_idx as u64).to_be_bytes());
    out.extend_from_slice(&(offset_table_offset as u64).to_be_bytes());
    Ok(out)
}

// ── Decoder ───────────────────────────────────────────────────────────────────

struct DecodeBudget {
    remaining_nodes: usize,
    remaining_bytes: usize,
}

impl DecodeBudget {
    fn take_node(&mut self) -> Result<(), PlistError> {
        self.remaining_nodes = self
            .remaining_nodes
            .checked_sub(1)
            .ok_or_else(|| PlistError("plist node budget exceeded".into()))?;
        Ok(())
    }

    fn take_bytes(&mut self, n: usize) -> Result<(), PlistError> {
        self.remaining_bytes = self
            .remaining_bytes
            .checked_sub(n)
            .ok_or_else(|| PlistError("plist decoded byte budget exceeded".into()))?;
        Ok(())
    }
}

fn read_be_usize(buf: &[u8], off: usize, size: usize) -> Result<usize, PlistError> {
    if size == 0 || size > 8 {
        return Err(PlistError("invalid sized integer width".into()));
    }
    let end = off
        .checked_add(size)
        .ok_or_else(|| PlistError("integer offset overflow".into()))?;
    if end > buf.len() {
        return Err(PlistError("unexpected EOF reading sized integer".into()));
    }
    let mut val = 0u64;
    for &b in &buf[off..end] {
        val = (val << 8) | u64::from(b);
    }
    usize::try_from(val).map_err(|_| PlistError("integer overflow".into()))
}

fn read_length(buf: &[u8], off: usize, low_nibble: u8) -> Result<(usize, usize), PlistError> {
    if low_nibble < 0x0F {
        return Ok((usize::from(low_nibble), off));
    }
    if off >= buf.len() {
        return Err(PlistError("truncated extended length".into()));
    }
    let int_marker = buf[off];
    if (int_marker >> 4) != 0x01 {
        return Err(PlistError("extended length is not an int".into()));
    }
    let exp = int_marker & 0x0F;
    if exp > 3 {
        return Err(PlistError("unsupported extended length width".into()));
    }
    let byte_len = 1usize << exp;
    let val_off = off
        .checked_add(1)
        .ok_or_else(|| PlistError("length offset overflow".into()))?;
    let next_off = val_off
        .checked_add(byte_len)
        .ok_or_else(|| PlistError("length end overflow".into()))?;
    let v = read_be_usize(buf, val_off, byte_len)?;
    Ok((v, next_off))
}

fn decode_object(
    buf: &[u8],
    offsets: &[usize],
    ref_size: usize,
    obj_idx: usize,
    depth: usize,
    budget: &mut DecodeBudget,
) -> Result<Plist, PlistError> {
    if depth > MAX_PLIST_DEPTH {
        return Err(PlistError("plist nesting too deep".into()));
    }
    budget.take_node()?;
    let off = *offsets
        .get(obj_idx)
        .ok_or_else(|| PlistError("object ref out of bounds".into()))?;
    if off >= buf.len() {
        return Err(PlistError("object offset out of bounds".into()));
    }
    let marker = buf[off];
    let hi = marker >> 4;
    let lo = marker & 0x0F;
    let body_off = off
        .checked_add(1)
        .ok_or_else(|| PlistError("object offset overflow".into()))?;

    match hi {
        0x00 => match lo {
            0x00 | 0x0F => Ok(Plist::Null),
            0x08 => Ok(Plist::Bool(false)),
            0x09 => Ok(Plist::Bool(true)),
            _ => Err(PlistError(format!(
                "unknown primitive marker 0x{marker:02x}"
            ))),
        },
        0x01 => {
            if lo > 4 {
                return Err(PlistError("unsupported int width".into()));
            }
            let nbytes = 1usize << lo;
            let end = body_off
                .checked_add(nbytes)
                .ok_or_else(|| PlistError("int offset overflow".into()))?;
            if end > buf.len() {
                return Err(PlistError("truncated int".into()));
            }
            let raw = &buf[body_off..end];
            match nbytes {
                1 => Ok(Plist::UInt(u64::from(raw[0]))),
                2 => Ok(Plist::UInt(u64::from(u16::from_be_bytes([raw[0], raw[1]])))),
                4 => Ok(Plist::UInt(u64::from(u32::from_be_bytes([
                    raw[0], raw[1], raw[2], raw[3],
                ])))),
                8 => {
                    let s = i64::from_be_bytes(raw.try_into().unwrap());
                    if s < 0 {
                        Ok(Plist::Int(s))
                    } else {
                        Ok(Plist::UInt(s as u64))
                    }
                }
                16 => {
                    // 16-byte signed integer (Apple encodes u64 > i64::MAX this way)
                    let val = i128::from_be_bytes(raw.try_into().unwrap());
                    if let Ok(u) = u64::try_from(val) {
                        Ok(Plist::UInt(u))
                    } else if let Ok(i) = i64::try_from(val) {
                        Ok(Plist::Int(i))
                    } else {
                        Err(PlistError("128-bit int out of range".into()))
                    }
                }
                _ => Err(PlistError("unsupported int width".into())),
            }
        }
        0x02 => {
            if lo != 2 && lo != 3 {
                return Err(PlistError("unsupported real width".into()));
            }
            let nbytes = 1usize << lo;
            let end = body_off
                .checked_add(nbytes)
                .ok_or_else(|| PlistError("real offset overflow".into()))?;
            if end > buf.len() {
                return Err(PlistError("truncated real".into()));
            }
            let raw = &buf[body_off..end];
            match nbytes {
                4 => Ok(Plist::Real(f64::from(f32::from_be_bytes(
                    raw.try_into().unwrap(),
                )))),
                8 => Ok(Plist::Real(f64::from_be_bytes(raw.try_into().unwrap()))),
                _ => Err(PlistError("unsupported real width".into())),
            }
        }
        0x03 => {
            let end = body_off
                .checked_add(8)
                .ok_or_else(|| PlistError("date offset overflow".into()))?;
            if lo != 0x03 || end > buf.len() {
                return Err(PlistError("truncated date".into()));
            }
            let d = f64::from_be_bytes(buf[body_off..end].try_into().unwrap());
            Ok(Plist::Date(d))
        }
        0x04 => {
            let (len, start) = read_length(buf, body_off, lo)?;
            let end = start
                .checked_add(len)
                .ok_or_else(|| PlistError("data length overflow".into()))?;
            if end > buf.len() {
                return Err(PlistError("truncated data".into()));
            }
            budget.take_bytes(len)?;
            Ok(Plist::Data(buf[start..end].to_vec()))
        }
        0x05 => {
            let (len, start) = read_length(buf, body_off, lo)?;
            let end = start
                .checked_add(len)
                .ok_or_else(|| PlistError("ascii string length overflow".into()))?;
            if end > buf.len() {
                return Err(PlistError("truncated ascii string".into()));
            }
            budget.take_bytes(len)?;
            let s = std::str::from_utf8(&buf[start..end])
                .map_err(|_| PlistError("invalid ascii string".into()))?;
            Ok(Plist::String(s.to_string()))
        }
        0x06 => {
            let (units_len, start) = read_length(buf, body_off, lo)?;
            let byte_len = units_len
                .checked_mul(2)
                .ok_or_else(|| PlistError("utf16 length overflow".into()))?;
            let end = start
                .checked_add(byte_len)
                .ok_or_else(|| PlistError("utf16 end overflow".into()))?;
            if end > buf.len() {
                return Err(PlistError("truncated utf16 string".into()));
            }
            budget.take_bytes(byte_len)?;
            let mut units = Vec::with_capacity(units_len);
            for i in 0..units_len {
                units.push(u16::from_be_bytes([
                    buf[start + 2 * i],
                    buf[start + 2 * i + 1],
                ]));
            }
            let s = String::from_utf16(&units)
                .map_err(|_| PlistError("invalid utf16 string".into()))?;
            Ok(Plist::String(s))
        }
        0x08 => {
            let nbytes = usize::from(lo) + 1;
            if nbytes > 8 {
                return Err(PlistError("unsupported uid width".into()));
            }
            let v = read_be_usize(buf, body_off, nbytes)?;
            Ok(Plist::UInt(v as u64))
        }
        0x0A => {
            let (count, start) = read_length(buf, body_off, lo)?;
            let refs_bytes = count
                .checked_mul(ref_size)
                .ok_or_else(|| PlistError("array size overflow".into()))?;
            let refs_end = start
                .checked_add(refs_bytes)
                .ok_or_else(|| PlistError("array end overflow".into()))?;
            if refs_end > buf.len() {
                return Err(PlistError("truncated array".into()));
            }
            let mut arr = Vec::with_capacity(count.min(256));
            for i in 0..count {
                let r = read_be_usize(buf, start + i * ref_size, ref_size)?;
                arr.push(decode_object(buf, offsets, ref_size, r, depth + 1, budget)?);
            }
            Ok(Plist::Array(arr))
        }
        0x0D => {
            let (count, start) = read_length(buf, body_off, lo)?;
            let half_bytes = count
                .checked_mul(ref_size)
                .ok_or_else(|| PlistError("dict size overflow".into()))?;
            let vals_start = start
                .checked_add(half_bytes)
                .ok_or_else(|| PlistError("dict size overflow".into()))?;
            let vals_end = vals_start
                .checked_add(half_bytes)
                .ok_or_else(|| PlistError("dict end overflow".into()))?;
            if vals_end > buf.len() {
                return Err(PlistError("truncated dict".into()));
            }
            let mut entries = Vec::with_capacity(count.min(256));
            for i in 0..count {
                let kr = read_be_usize(buf, start + i * ref_size, ref_size)?;
                let vr = read_be_usize(buf, vals_start + i * ref_size, ref_size)?;
                let kobj = decode_object(buf, offsets, ref_size, kr, depth + 1, budget)?;
                let k = match kobj {
                    Plist::String(s) => s,
                    _ => return Err(PlistError("non-string dict key".into())),
                };
                let v = decode_object(buf, offsets, ref_size, vr, depth + 1, budget)?;
                entries.push((k, v));
            }
            Ok(Plist::Dict(entries))
        }
        _ => Err(PlistError(format!(
            "unsupported bplist marker 0x{marker:02x}"
        ))),
    }
}

pub fn decode(buf: &[u8]) -> Result<Plist, PlistError> {
    if buf.len() < 40 || &buf[..8] != BPLIST_MAGIC {
        return Err(PlistError("missing bplist00 magic".into()));
    }
    let tr = &buf[buf.len() - 32..];
    let offset_int_size = usize::from(tr[6]);
    let ref_size = usize::from(tr[7]);
    if !matches!(offset_int_size, 1 | 2 | 4 | 8) || !matches!(ref_size, 1 | 2 | 4 | 8) {
        return Err(PlistError("invalid trailer integer sizes".into()));
    }
    let num_objects = usize::try_from(u64::from_be_bytes(tr[8..16].try_into().unwrap()))
        .map_err(|_| PlistError("num_objects overflow".into()))?;
    let top_object = usize::try_from(u64::from_be_bytes(tr[16..24].try_into().unwrap()))
        .map_err(|_| PlistError("top_object overflow".into()))?;
    let offset_table_offset = usize::try_from(u64::from_be_bytes(tr[24..32].try_into().unwrap()))
        .map_err(|_| PlistError("offset_table_offset overflow".into()))?;

    if num_objects == 0 || num_objects > MAX_PLIST_OBJECTS || top_object >= num_objects {
        return Err(PlistError("invalid object count or top_object".into()));
    }
    let table_bytes = num_objects
        .checked_mul(offset_int_size)
        .ok_or_else(|| PlistError("offset table overflow".into()))?;
    let table_end = offset_table_offset
        .checked_add(table_bytes)
        .ok_or_else(|| PlistError("offset table end overflow".into()))?;
    if offset_table_offset < 8 || table_end > buf.len() - 32 {
        return Err(PlistError("offset table out of bounds".into()));
    }

    let mut offsets = Vec::with_capacity(num_objects);
    for i in 0..num_objects {
        let o = read_be_usize(
            buf,
            offset_table_offset + i * offset_int_size,
            offset_int_size,
        )?;
        if o < 8 || o >= offset_table_offset {
            return Err(PlistError(
                "object offset points outside object region".into(),
            ));
        }
        offsets.push(o);
    }

    let mut budget = DecodeBudget {
        remaining_nodes: MAX_PLIST_NODES,
        remaining_bytes: MAX_PLIST_DECODED_BYTES,
    };
    decode_object(buf, &offsets, ref_size, top_object, 0, &mut budget)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bplist00_full_type_roundtrip() {
        let doc = Plist::dict(vec![
            ("name", Plist::String("cprxd 🚗".into())),
            ("features", Plist::UInt(0x0000_C061_6817_8280)),
            ("neg", Plist::Int(-1)),
            ("vol", Plist::Real(0.25)),
            ("night", Plist::Bool(true)),
            ("day", Plist::Bool(false)),
            ("pk", Plist::Data(vec![0xAB; 32])),
            (
                "streams",
                Plist::Array(vec![Plist::dict(vec![
                    ("type", Plist::UInt(110)),
                    ("dataPort", Plist::UInt(50000)),
                ])]),
            ),
        ]);
        let bytes = encode(&doc).unwrap();
        assert!(bytes.starts_with(b"bplist00"));
        let decoded = decode(&bytes).unwrap();
        assert_eq!(
            decoded.get("name").and_then(Plist::as_str),
            Some("cprxd 🚗")
        );
        assert_eq!(
            decoded.get("features").and_then(Plist::as_u64),
            Some(0x0000_C061_6817_8280)
        );
        assert_eq!(decoded.get("neg").and_then(Plist::as_i64), Some(-1));
        assert_eq!(decoded.get("vol").and_then(Plist::as_f64), Some(0.25));
        assert_eq!(decoded.get("night").and_then(Plist::as_bool), Some(true));
        assert_eq!(
            decoded.get("pk").and_then(Plist::as_data),
            Some(&[0xAB; 32][..])
        );
    }

    #[test]
    fn bplist00_rejects_dag_oom_bomb_and_overflow_lengths() {
        // Construct a 20-level binary DAG (2^20 = 1,048,576 expanded nodes in ~120 bytes!)
        let mut raw = Vec::from(&b"bplist00"[..]);
        let mut offsets = Vec::new();
        // Object 0: leaf null
        offsets.push(raw.len() as u8);
        raw.push(0x00);
        // Objects 1..=20: 2-element array [i-1, i-1]
        for i in 1..=20u8 {
            offsets.push(raw.len() as u8);
            raw.extend_from_slice(&[0xA2, i - 1, i - 1]);
        }
        let table_off = raw.len() as u64;
        raw.extend_from_slice(&offsets);
        // 32-byte trailer: offset_int_size=1, ref_size=1, num_objects=21, top=20
        raw.extend_from_slice(&[0u8; 6]);
        raw.push(1);
        raw.push(1);
        raw.extend_from_slice(&21u64.to_be_bytes());
        raw.extend_from_slice(&20u64.to_be_bytes());
        raw.extend_from_slice(&table_off.to_be_bytes());

        let err = decode(&raw).expect_err("DAG billion-laughs bomb must be rejected");
        assert!(err.0.contains("budget"));

        // Crafted data object with extended length = u32::MAX (must not panic/wrap on 32-bit)
        let mut ov = Vec::from(&b"bplist00"[..]);
        ov.extend_from_slice(&[0x4F, 0x12, 0xFF, 0xFF, 0xFF, 0xFF]); // Data, ext int 4B = u32::MAX
        let off_tbl = ov.len() as u64;
        ov.push(8); // object 0 at offset 8
        ov.extend_from_slice(&[0u8; 6]);
        ov.push(1);
        ov.push(1);
        ov.extend_from_slice(&1u64.to_be_bytes());
        ov.extend_from_slice(&0u64.to_be_bytes());
        ov.extend_from_slice(&off_tbl.to_be_bytes());
        assert!(decode(&ov).is_err());
    }
}
