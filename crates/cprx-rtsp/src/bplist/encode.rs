// SPDX-License-Identifier: GPL-3.0-or-later
//! Apple `bplist00` binary plist encoder.

use super::{BPLIST_MAGIC, MAX_PLIST_DEPTH, Plist, PlistError};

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
    let mut out = Vec::with_capacity(256);
    encode_into(root, &mut out)?;
    Ok(out)
}

pub fn encode_into(root: &Plist, out: &mut Vec<u8>) -> Result<(), PlistError> {
    let mut objs = Vec::new();
    let root_idx = flatten(root, &mut objs, 0)?;
    let num_objects = objs.len();
    let ref_size = min_byte_size(num_objects.saturating_sub(1));

    out.clear();
    out.extend_from_slice(BPLIST_MAGIC);
    let mut offsets = Vec::with_capacity(num_objects);

    for obj in &objs {
        offsets.push(out.len());
        match obj {
            FlatObj::Null => out.push(0x00),
            FlatObj::Bool(false) => out.push(0x08),
            FlatObj::Bool(true) => out.push(0x09),
            FlatObj::Int(v) => write_signed_int_obj(out, *v),
            FlatObj::UInt(v) => write_int_obj(out, *v),
            FlatObj::Real(f) => {
                out.push(0x23);
                out.extend_from_slice(&f.to_be_bytes());
            }
            FlatObj::Date(d) => {
                out.push(0x33);
                out.extend_from_slice(&d.to_be_bytes());
            }
            FlatObj::Data(b) => {
                write_length_marker(out, 0x04, b.len());
                out.extend_from_slice(b);
            }
            FlatObj::String(s) => {
                if s.is_ascii() {
                    write_length_marker(out, 0x05, s.len());
                    out.extend_from_slice(s.as_bytes());
                } else {
                    let units: Vec<u16> = s.encode_utf16().collect();
                    write_length_marker(out, 0x06, units.len());
                    for u in units {
                        out.extend_from_slice(&u.to_be_bytes());
                    }
                }
            }
            FlatObj::Array(refs) => {
                write_length_marker(out, 0x0A, refs.len());
                for &r in refs {
                    write_sized_be(out, r, ref_size);
                }
            }
            FlatObj::Dict(krefs, vrefs) => {
                write_length_marker(out, 0x0D, krefs.len());
                for &k in krefs {
                    write_sized_be(out, k, ref_size);
                }
                for &v in vrefs {
                    write_sized_be(out, v, ref_size);
                }
            }
        }
    }

    let offset_table_offset = out.len();
    let offset_int_size = min_byte_size(offset_table_offset);
    for off in offsets {
        write_sized_be(out, off, offset_int_size);
    }

    // 32-byte trailer
    out.extend_from_slice(&[0u8; 6]);
    out.push(offset_int_size);
    out.push(ref_size);
    out.extend_from_slice(&(num_objects as u64).to_be_bytes());
    out.extend_from_slice(&(root_idx as u64).to_be_bytes());
    out.extend_from_slice(&(offset_table_offset as u64).to_be_bytes());
    Ok(())
}
