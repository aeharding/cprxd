// SPDX-License-Identifier: GPL-3.0-or-later
//! Clean-room byte-aligned USB HID 1.11 descriptors for CarPlay (`docs/WIRE_SPEC.md` §9).

pub const DISPLAY_MAIN_UUID: &str = "e5f7a68d-7b0f-4305-984b-974f677a150b";
pub const HID_TOUCH_UUID: &str = "9a2b3c4d-1111-4222-8333-000000000001";
pub const HID_KNOB_UUID: &str = "9a2b3c4d-1111-4222-8333-000000000002";
pub const HID_MEDIA_UUID: &str = "9a2b3c4d-1111-4222-8333-000000000003";
pub const HID_TELEPHONY_UUID: &str = "9a2b3c4d-1111-4222-8333-000000000004";
pub const HID_AC_HOME_UUID: &str = "9a2b3c4d-1111-4222-8333-000000000005";

pub const DISPLAY_WIDTH: u16 = 800;
pub const DISPLAY_HEIGHT: u16 = 480;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KnobProfile {
    MazdaFull,
    AppleSpecDial,
}

/// 67-byte single finger logical collection repeated 4 times in the 275-byte Multi-Touch descriptor.
const FINGER_COLLECTION: [u8; 67] = [
    0x05, 0x0D, 0x09, 0x22, 0xA1, 0x02, // Usage Page (Digitizers), Usage (Finger), Collection (Logical)
    0x05, 0x0D, 0x09, 0x38, 0x15, 0x00, 0x25, 0x7F, 0x75, 0x08, 0x95, 0x01, 0x81, 0x02, // TransducerIndex (8b)
    0x09, 0x33, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02, // Touch (1b)
    0x75, 0x07, 0x95, 0x01, 0x81, 0x01, // 7-bit pad
    0x05, 0x01, 0x09, 0x30, 0x15, 0x00, 0x26, 0x20, 0x03, 0x75, 0x10, 0x95, 0x01, 0x81, 0x02, // X (0..800, 16b)
    0x09, 0x31, 0x15, 0x00, 0x26, 0xE0, 0x01, 0x75, 0x10, 0x95, 0x01, 0x81, 0x02, // Y (0..480, 16b)
    0xC0, // End Collection (Logical)
];

/// Builds the 275-byte 4-contact Multi-Touch Screen USB HID 1.11 descriptor (24-byte input report).
pub fn multitouch_descriptor() -> Vec<u8> {
    let mut out = Vec::with_capacity(275);
    out.extend_from_slice(&[0x05, 0x0D, 0x09, 0x04, 0xA1, 0x01]);
    for _ in 0..4 {
        out.extend_from_slice(&FINGER_COLLECTION);
    }
    out.push(0xC0);
    out
}

/// Builds the single-touch fallback USB HID 1.11 descriptor (5-byte input report: `[touch, x_le, y_le]`).
pub fn single_touch_descriptor() -> Vec<u8> {
    vec![
        0x05, 0x0D, 0x09, 0x04, 0xA1, 0x01,
        0x05, 0x0D, 0x09, 0x22, 0xA1, 0x02,
        0x09, 0x33, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02,
        0x75, 0x07, 0x95, 0x01, 0x81, 0x01,
        0x05, 0x01, 0x09, 0x30, 0x15, 0x00, 0x26, 0x20, 0x03, 0x75, 0x10, 0x95, 0x01, 0x81, 0x02,
        0x09, 0x31, 0x15, 0x00, 0x26, 0xE0, 0x01, 0x75, 0x10, 0x95, 0x01, 0x81, 0x02,
        0xC0,
        0xC0,
    ]
}

/// 72-byte byte-aligned Rotary Commander Knob descriptor (4-byte input report).
pub fn knob_descriptor(profile: KnobProfile) -> [u8; 72] {
    let mut desc: [u8; 72] = [
        0x05, 0x01, 0x09, 0x08, 0xA1, 0x01,
        0x05, 0x09, 0x09, 0x01, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02,
        0x05, 0x0C, 0x0A, 0x23, 0x02, 0x0A, 0x24, 0x02, 0x95, 0x02, 0x81, 0x02,
        0x75, 0x05, 0x95, 0x01, 0x81, 0x01,
        0x05, 0x01, 0x09, 0x01, 0xA1, 0x00,
        0x09, 0x30, 0x09, 0x31, 0x15, 0x81, 0x25, 0x7F, 0x75, 0x08, 0x95, 0x02, 0x81, 0x02,
        0xC0,
        0x09, 0x38, 0x15, 0x81, 0x25, 0x7F, 0x75, 0x08, 0x95, 0x01, 0x81, 0x06,
        0xC0,
    ];
    if profile == KnobProfile::AppleSpecDial {
        desc[49] = 0xFF; // Logical Min -1
        desc[51] = 0x01; // Logical Max +1
        desc[60] = 0x37; // Usage Dial
    }
    desc
}

/// 28-byte Dedicated AC Home / Menu Consumer Control descriptor (1-byte input report).
pub const AC_HOME_DESCRIPTOR: [u8; 28] = [
    0x05, 0x0C, 0x09, 0x01, 0xA1, 0x01,
    0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x02,
    0x0A, 0x23, 0x02, 0x09, 0x40, 0x81, 0x02,
    0x75, 0x06, 0x95, 0x01, 0x81, 0x01,
    0xC0,
];

/// 40-byte Steering-Wheel Media Controls descriptor (1-byte array input report).
pub const MEDIA_DESCRIPTOR: [u8; 40] = [
    0x05, 0x0C, 0x09, 0x01, 0xA1, 0x01,
    0x15, 0x00, 0x25, 0x06, 0x05, 0x0C,
    0x0A, 0x00, 0x00, 0x0A, 0xB0, 0x00, 0x0A, 0xB1, 0x00, 0x0A, 0xCD, 0x00,
    0x0A, 0xB5, 0x00, 0x0A, 0xB6, 0x00, 0x0A, 0x9E, 0x02,
    0x75, 0x08, 0x95, 0x01, 0x81, 0x00,
    0xC0,
];

/// 57-byte Steering-Wheel Telephony Keypad descriptor (1-byte array input report).
pub const TELEPHONY_DESCRIPTOR: [u8; 57] = [
    0x05, 0x0B, 0x09, 0x07, 0xA1, 0x01,
    0x15, 0x00, 0x25, 0x11, 0x05, 0x0B,
    0x09, 0x00, 0x09, 0x20, 0x09, 0x21, 0x09, 0x26, 0x09, 0x2F,
    0x09, 0xB0, 0x09, 0xB1, 0x09, 0xB2, 0x09, 0xB3, 0x09, 0xB4, 0x09, 0xB5,
    0x09, 0xB6, 0x09, 0xB7, 0x09, 0xB8, 0x09, 0xB9, 0x09, 0xBA, 0x09, 0xBB,
    0x05, 0x07, 0x09, 0x2A,
    0x75, 0x08, 0x95, 0x01, 0x81, 0x00,
    0xC0,
];

/// Validates USB HID 1.11 balanced collections and exact byte-aligned Input report length.
pub fn validate_hid_descriptor(desc: &[u8]) -> Result<usize, &'static str> {
    if desc.is_empty() {
        return Err("empty descriptor");
    }
    let mut off = 0usize;
    let mut report_size = 0usize;
    let mut report_count = 0usize;
    let mut total_bits = 0usize;
    let mut depth = 0usize;
    while off < desc.len() {
        let prefix = desc[off];
        if prefix == 0xFE {
            return Err("unsupported long item");
        }
        let data_len = match prefix & 0x03 {
            0 => 0,
            1 => 1,
            2 => 2,
            3 => 4,
            _ => unreachable!(),
        };
        if off + 1 + data_len > desc.len() {
            return Err("truncated item");
        }
        let item_type = (prefix >> 2) & 0x03;
        let tag = (prefix >> 4) & 0x0F;
        let val = match data_len {
            0 => 0,
            1 => usize::from(desc[off + 1]),
            2 => usize::from(u16::from_le_bytes([desc[off + 1], desc[off + 2]])),
            4 => u32::from_le_bytes([desc[off + 1], desc[off + 2], desc[off + 3], desc[off + 4]])
                as usize,
            _ => unreachable!(),
        };
        match (item_type, tag) {
            (0, 0x0A) => depth += 1,
            (0, 0x0C) => {
                if depth == 0 {
                    return Err("unbalanced End Collection");
                }
                depth -= 1;
            }
            (0, 0x08) => total_bits += report_size * report_count,
            (1, 0x07) => report_size = val,
            (1, 0x09) => report_count = val,
            _ => {}
        }
        off += 1 + data_len;
    }
    if depth != 0 {
        return Err("unclosed Collection");
    }
    if total_bits == 0 || (total_bits & 7) != 0 {
        return Err("input report not byte-aligned");
    }
    Ok(total_bits / 8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_five_hid_descriptors_are_valid_and_exact_report_sizes() {
        let mt = multitouch_descriptor();
        assert_eq!(mt.len(), 275);
        assert_eq!(validate_hid_descriptor(&mt), Ok(24));

        let st = single_touch_descriptor();
        assert_eq!(validate_hid_descriptor(&st), Ok(5));

        let k_full = knob_descriptor(KnobProfile::MazdaFull);
        assert_eq!(k_full.len(), 72);
        assert_eq!(validate_hid_descriptor(&k_full), Ok(4));

        let k_dial = knob_descriptor(KnobProfile::AppleSpecDial);
        assert_eq!(k_dial.len(), 72);
        assert_eq!(k_dial[49], 0xFF);
        assert_eq!(k_dial[51], 0x01);
        assert_eq!(k_dial[60], 0x37);
        assert_eq!(validate_hid_descriptor(&k_dial), Ok(4));

        assert_eq!(validate_hid_descriptor(&AC_HOME_DESCRIPTOR), Ok(1));
        assert_eq!(validate_hid_descriptor(&MEDIA_DESCRIPTOR), Ok(1));
        assert_eq!(validate_hid_descriptor(&TELEPHONY_DESCRIPTOR), Ok(1));
    }
}
