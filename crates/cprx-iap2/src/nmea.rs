// SPDX-License-Identifier: GPL-3.0-or-later
//! Strict NMEA-0183 validation, `$GN -> $GP` talker normalization, checksum recomputation,
//! CRLF framing, and `LocationMask` filtering for CarPlay iAP2 `LocationInformation` (`0xFFFB`).

use crate::control::LocationMask;

/// Maximum length of one ASCII NMEA-0183 sentence (standard is <= 82 B; 128 B allows extended
/// precision fields while strictly bounding memory/wire size).
pub const MAX_NMEA_SENTENCE_BYTES: usize = 128;
/// Maximum size of one raw `/run/cprxd/gps.sock` `SOCK_DGRAM` NMEA datagram.
pub const MAX_GPS_DATAGRAM_BYTES: usize = 1_024;
/// Maximum number of NMEA lines parsed from a single datagram or IPC command batch.
pub const MAX_SENTENCES_PER_BATCH: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NmeaSentenceKind {
    Gpgga = 0,
    Gprmc = 1,
    Gphdt = 2,
    Gpvtg = 3,
}

impl NmeaSentenceKind {
    /// Returns the index (`0..3`) for iAP2-forwardable kinds (`GGA`, `RMC`, `HDT`), or `None`
    /// for `$GPVTG` (valid NMEA cleanly accepted on ingress, with no iAP2 `0x0016` flag because
    /// `$GPRMC` already carries speed and true course).
    pub fn iap2_slot(self) -> Option<usize> {
        match self {
            Self::Gpgga => Some(0),
            Self::Gprmc => Some(1),
            Self::Gphdt => Some(2),
            Self::Gpvtg => None,
        }
    }

    pub fn matches_mask(self, mask: LocationMask) -> bool {
        match self {
            Self::Gpgga => mask.gpgga,
            Self::Gprmc => mask.gprmc,
            Self::Gphdt => mask.gphdt,
            Self::Gpvtg => false,
        }
    }
}

/// A validated, `$GP`-normalized, CRLF-terminated NMEA-0183 sentence ready for iAP2 `0xFFFB`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedNmea {
    pub kind: NmeaSentenceKind,
    pub wire: String,
}

/// Result of validating and filtering an NMEA batch against an active `LocationMask`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct NmeaBatchResult {
    /// Validated, `$GP`-normalized, CRLF-terminated sentences eligible for `0xFFFB` forwarding
    /// (at most one per kind `[GGA, RMC, HDT]`, newest wins within a batch).
    pub forward: Vec<NormalizedNmea>,
    /// Valid sentences cleanly ignored (`$GPVTG` or sentence types not requested by `mask`).
    pub ignored_valid: usize,
    /// Malformed, bad-checksum, oversized, or unsupported sentences rejected fail-closed.
    pub rejected: usize,
}

/// Computes the NMEA-0183 XOR checksum over the body bytes strictly between `$` and `*`.
#[inline]
pub fn nmea_xor_checksum(body: &str) -> u8 {
    body.bytes().fold(0u8, |acc, b| acc ^ b)
}

/// Strictly validates one NMEA-0183 sentence (`$GPGGA`/`$GPRMC`/`$GPHDT`/`$GPVTG` or multi-GNSS
/// `$GNGGA`/`$GNRMC`/`$GNHDT`/`$GNVTG`), verifies its `*HH` XOR checksum, normalizes `$GN` ->
/// `$GP` (recomputing the checksum), and guarantees a `\r\n` terminator.
pub fn validate_and_normalize_nmea(raw: &str) -> Option<NormalizedNmea> {
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    if trimmed.len() < 10 || trimmed.len() > MAX_NMEA_SENTENCE_BYTES {
        return None;
    }
    if !trimmed.starts_with('$') {
        return None;
    }
    if trimmed.bytes().any(|b| !(0x20..=0x7E).contains(&b)) {
        return None;
    }

    let star_idx = trimmed.rfind('*')?;
    let ck_hex = &trimmed[star_idx + 1..];
    if ck_hex.len() != 2 || !ck_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let body = &trimmed[1..star_idx];
    // Reject embedded '$' or '*' inside the payload body
    if body.contains('$') || body.contains('*') {
        return None;
    }
    let expected_ck = u8::from_str_radix(ck_hex, 16).ok()?;
    if nmea_xor_checksum(body) != expected_ck {
        return None;
    }

    let comma_idx = body.find(',')?;
    let tag = &body[..comma_idx];
    if tag.len() != 5 {
        return None;
    }
    let talker = &tag[0..2];
    let msg_type = &tag[2..5];
    if talker != "GP" && talker != "GN" {
        return None;
    }
    let kind = match msg_type {
        "GGA" => NmeaSentenceKind::Gpgga,
        "RMC" => NmeaSentenceKind::Gprmc,
        "HDT" => NmeaSentenceKind::Gphdt,
        "VTG" => NmeaSentenceKind::Gpvtg,
        _ => return None,
    };

    let (norm_body, norm_ck) = if talker == "GN" {
        let mut s = String::with_capacity(body.len());
        s.push_str("GP");
        s.push_str(&body[2..]);
        let ck = nmea_xor_checksum(&s);
        (s, ck)
    } else {
        (body.to_string(), expected_ck)
    };

    let mut wire = String::with_capacity(norm_body.len() + 6);
    wire.push('$');
    wire.push_str(&norm_body);
    wire.push('*');
    use std::fmt::Write as _;
    let _ = write!(wire, "{norm_ck:02X}\r\n");

    Some(NormalizedNmea { kind, wire })
}

/// Validates, normalizes, and filters a batch of NMEA-0183 lines against `mask`.
/// Within one batch, at most one sentence per forwardable kind (`GGA`, `RMC`, `HDT`) is retained
/// (newest wins), preserving deterministic wire order `[GGA, RMC, HDT]`.
pub fn parse_and_filter_nmea_batch<'a, I>(lines: I, mask: LocationMask) -> NmeaBatchResult
where
    I: IntoIterator<Item = &'a str>,
{
    let mut slots: [Option<NormalizedNmea>; 3] = [None, None, None];
    let mut ignored_valid = 0usize;
    let mut rejected = 0usize;

    for raw in lines.into_iter().take(MAX_SENTENCES_PER_BATCH) {
        let stripped = raw.trim_end_matches(['\r', '\n']);
        if stripped.is_empty() {
            continue;
        }
        match validate_and_normalize_nmea(stripped) {
            Some(norm) => {
                if norm.kind.matches_mask(mask)
                    && let Some(idx) = norm.kind.iap2_slot()
                {
                    slots[idx] = Some(norm);
                } else {
                    ignored_valid += 1;
                }
            }
            None => {
                rejected += 1;
            }
        }
    }

    let forward = slots.into_iter().flatten().collect();
    NmeaBatchResult {
        forward,
        ignored_valid,
        rejected,
    }
}

/// Parses one raw `/run/cprxd/gps.sock` `SOCK_DGRAM` payload (`<= MAX_GPS_DATAGRAM_BYTES`)
/// containing one or more `\r`/`\n`-delimited NMEA-0183 lines. Returns `None` if oversized,
/// empty, or invalid UTF-8.
pub fn parse_nmea_datagram(raw: &[u8], mask: LocationMask) -> Option<NmeaBatchResult> {
    if raw.is_empty() || raw.len() > MAX_GPS_DATAGRAM_BYTES {
        return None;
    }
    let text = std::str::from_utf8(raw).ok()?;
    Some(parse_and_filter_nmea_batch(text.split('\n'), mask))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_nmea(body: &str) -> String {
        format!("${body}*{:02X}", nmea_xor_checksum(body))
    }

    #[test]
    fn normalizes_gn_to_gp_recomputes_checksum_and_adds_crlf() {
        let gn_gga = mk_nmea("GNGGA,083527.00,3723.2475,N,12158.3416,W,1,09,0.9,25.4,M,-30.1,M,,");
        let norm = validate_and_normalize_nmea(&gn_gga).expect("valid GNGGA");
        assert_eq!(norm.kind, NmeaSentenceKind::Gpgga);
        assert!(norm.wire.starts_with("$GPGGA,083527.00,"));
        assert!(norm.wire.ends_with("\r\n"));
        // Normalized sentence MUST itself pass strict validation with recomputed checksum!
        let rechecked = validate_and_normalize_nmea(&norm.wire).expect("re-validated GPGGA");
        assert_eq!(rechecked, norm);
        assert_ne!(
            &gn_gga[gn_gga.len() - 2..],
            &norm.wire[norm.wire.len() - 4..norm.wire.len() - 2],
            "GN -> GP talker rewrite MUST update XOR checksum"
        );
    }

    #[test]
    fn rejects_bad_checksum_control_chars_oversized_and_unknown_sentences() {
        let good_rmc = mk_nmea("GPRMC,083527.00,A,3723.2475,N,12158.3416,W,0.0,0.0,161226,,,A");
        assert!(validate_and_normalize_nmea(&good_rmc).is_some());

        // Flip checksum (both $GP and $GN: incoming *XX MUST be verified BEFORE rewriting $GN->$GP!)
        let mut bad_ck = good_rmc.clone();
        bad_ck.pop();
        bad_ck.push(if good_rmc.ends_with('0') { '1' } else { '0' });
        assert!(validate_and_normalize_nmea(&bad_ck).is_none());

        let good_gn = mk_nmea("GNGGA,083527.00,3723.2475,N,12158.3416,W,1,09,0.9,25.4,M,-30.1,M,,");
        let mut bad_gn = good_gn.clone();
        bad_gn.pop();
        bad_gn.push(if good_gn.ends_with('0') { '1' } else { '0' });
        assert!(
            validate_and_normalize_nmea(&bad_gn).is_none(),
            "corrupted $GNGGA must NEVER be re-signed as valid $GPGGA"
        );

        // Missing checksum
        assert!(validate_and_normalize_nmea("$GPRMC,083527.00,A").is_none());
        // Embedded NUL / control char
        assert!(validate_and_normalize_nmea("$GPGGA,\x00,1*00").is_none());
        // Unsupported sentence type (GSA) or talker (GL)
        assert!(validate_and_normalize_nmea(&mk_nmea("GPGSA,A,3,01,02,03")).is_none());
        assert!(validate_and_normalize_nmea(&mk_nmea("GLGGA,083527.00,1,N,1,W,1")).is_none());
        // Oversized (> 128 B)
        let huge = mk_nmea(&format!("GPGGA,{}", "1".repeat(140)));
        assert!(validate_and_normalize_nmea(&huge).is_none());
    }

    #[test]
    fn batch_forwards_matching_mask_cleanly_ignores_gpvtg_and_dedups_per_kind() {
        let gga1 = mk_nmea("GNGGA,083526.00,3723.2475,N,12158.3416,W,1,08,1.0,25.0,M,-30.1,M,,");
        let gga2 = mk_nmea("GNGGA,083527.00,3723.2475,N,12158.3416,W,1,09,0.9,25.4,M,-30.1,M,,");
        let rmc = mk_nmea("GNRMC,083527.00,A,3723.2475,N,12158.3416,W,0.0,0.0,161226,,,A");
        let vtg = mk_nmea("GPVTG,0.0,T,,M,0.0,N,0.0,K,A");
        let hdt = "$GPHDT,180.5,T*39";
        let payload = format!("{gga1}\r\n{gga2}\n{rmc}\r\n{vtg}\r\n{hdt}\nBAD_LINE\n");

        let mask = LocationMask {
            gpgga: true,
            gprmc: true,
            gphdt: false,
        };
        let res = parse_nmea_datagram(payload.as_bytes(), mask).expect("valid datagram");
        assert_eq!(res.forward.len(), 2);
        assert_eq!(res.forward[0].kind, NmeaSentenceKind::Gpgga);
        assert!(res.forward[0].wire.contains("083527.00"));
        assert_eq!(res.forward[1].kind, NmeaSentenceKind::Gprmc);
        assert!(res.forward[1].wire.starts_with("$GPRMC,"));
        assert_eq!(
            res.ignored_valid, 2,
            "GPVTG + masked-off GPHDT cleanly ignored"
        );
        assert_eq!(res.rejected, 1, "BAD_LINE rejected");

        // Oversized datagram (> 1024 B) fails closed
        let oversized = vec![b'A'; MAX_GPS_DATAGRAM_BYTES + 1];
        assert!(parse_nmea_datagram(&oversized, mask).is_none());
    }
}
