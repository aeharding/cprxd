// SPDX-License-Identifier: GPL-3.0-or-later
//! 100% GPL-3.0-compatible CarPlay Audio Codecs (`L16 BE PCM`, `AAC-LC`, `Opus`) & Resamplers
//! (`docs/WIRE_SPEC.md` §§8.2 & 11.1 — ZERO `fdk-aac`).

use opus_pure::{Application, OpusDecoder, OpusEncoder};
use symphonia_codec_aac::AacDecoder;
use symphonia_core::audio::SampleBuffer;
use symphonia_core::codecs::{CODEC_TYPE_AAC, CodecParameters, Decoder, DecoderOptions};
use symphonia_core::formats::Packet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioCodecKind {
    L16Be,
    AacLc,
    Opus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AudioFormatSpec {
    pub codec: AudioCodecKind,
    pub sample_rate: u32,
    pub channels: u8,
}

impl AudioFormatSpec {
    /// Decodes an AirPlay `SETUP` `audioFormat` single-bit mask (`docs/WIRE_SPEC.md` §8.2).
    pub fn from_airplay_mask(mask: u64) -> Option<Self> {
        // Check Opus first, then AAC-LC, then L16 PCM
        if (mask & (1 << 30)) != 0 {
            return Some(Self {
                codec: AudioCodecKind::Opus,
                sample_rate: 48_000,
                channels: 1,
            });
        }
        if (mask & (1 << 29)) != 0 {
            return Some(Self {
                codec: AudioCodecKind::Opus,
                sample_rate: 24_000,
                channels: 1,
            });
        }
        if (mask & (1 << 28)) != 0 {
            return Some(Self {
                codec: AudioCodecKind::Opus,
                sample_rate: 16_000,
                channels: 1,
            });
        }
        if (mask & (1 << 23)) != 0 {
            return Some(Self {
                codec: AudioCodecKind::AacLc,
                sample_rate: 48_000,
                channels: 2,
            });
        }
        if (mask & (1 << 22)) != 0 {
            return Some(Self {
                codec: AudioCodecKind::AacLc,
                sample_rate: 44_100,
                channels: 2,
            });
        }
        if (mask & (1 << 15)) != 0 {
            return Some(Self {
                codec: AudioCodecKind::L16Be,
                sample_rate: 48_000,
                channels: 2,
            });
        }
        if (mask & (1 << 14)) != 0 {
            return Some(Self {
                codec: AudioCodecKind::L16Be,
                sample_rate: 48_000,
                channels: 1,
            });
        }
        if (mask & (1 << 11)) != 0 {
            return Some(Self {
                codec: AudioCodecKind::L16Be,
                sample_rate: 44_100,
                channels: 2,
            });
        }
        if (mask & (1 << 10)) != 0 {
            return Some(Self {
                codec: AudioCodecKind::L16Be,
                sample_rate: 44_100,
                channels: 1,
            });
        }
        if (mask & (1 << 8)) != 0 {
            return Some(Self {
                codec: AudioCodecKind::L16Be,
                sample_rate: 32_000,
                channels: 1,
            });
        }
        if (mask & (1 << 6)) != 0 {
            return Some(Self {
                codec: AudioCodecKind::L16Be,
                sample_rate: 24_000,
                channels: 1,
            });
        }
        if (mask & (1 << 4)) != 0 {
            return Some(Self {
                codec: AudioCodecKind::L16Be,
                sample_rate: 16_000,
                channels: 1,
            });
        }
        if (mask & (1 << 2)) != 0 {
            return Some(Self {
                codec: AudioCodecKind::L16Be,
                sample_rate: 8_000,
                channels: 1,
            });
        }
        None
    }
}

/// Converts raw RFC 3551 Big-Endian signed 16-bit PCM bytes into native little-endian `i16`
/// samples, using ARMv7 NEON `vrev16.8` (8 samples/cycle) when compiled with `arm-neon`.
pub fn decode_l16_be_to_i16(src: &[u8], out: &mut Vec<i16>) {
    let n_samples = src.len() / 2;
    out.clear();
    if n_samples == 0 {
        return;
    }
    out.resize(n_samples, 0);

    #[cfg(all(target_arch = "arm", feature = "arm-neon"))]
    if cprx_hap::aead::neon_enabled() {
        let blocks8 = n_samples / 8;
        if blocks8 > 0 {
            unsafe {
                core::arch::asm!(
                    ".fpu neon",
                    "2:",
                    "vld1.8 {{q0}}, [{src}]!",
                    "vrev16.8 q0, q0",
                    "vst1.16 {{q0}}, [{dst}]!",
                    "subs {cnt}, {cnt}, #1",
                    "bne 2b",
                    src = inout(reg) src.as_ptr() => _,
                    dst = inout(reg) out.as_mut_ptr() => _,
                    cnt = inout(reg) blocks8 => _,
                    out("q0") _,
                    options(nostack),
                );
            }
        }
        for i in (blocks8 * 8)..n_samples {
            out[i] = i16::from_be_bytes([src[i * 2], src[i * 2 + 1]]);
        }
        return;
    }

    for i in 0..n_samples {
        out[i] = i16::from_be_bytes([src[i * 2], src[i * 2 + 1]]);
    }
}

/// Encodes native `i16` PCM samples into RFC 3551 Big-Endian bytes (ARMv7 NEON `vrev16.8` fast path).
pub fn encode_i16_to_l16_be(src: &[i16], out: &mut Vec<u8>) {
    out.clear();
    if src.is_empty() {
        return;
    }
    out.resize(src.len() * 2, 0);

    #[cfg(all(target_arch = "arm", feature = "arm-neon"))]
    if cprx_hap::aead::neon_enabled() {
        let blocks8 = src.len() / 8;
        if blocks8 > 0 {
            unsafe {
                core::arch::asm!(
                    ".fpu neon",
                    "2:",
                    "vld1.16 {{q0}}, [{src}]!",
                    "vrev16.8 q0, q0",
                    "vst1.8 {{q0}}, [{dst}]!",
                    "subs {cnt}, {cnt}, #1",
                    "bne 2b",
                    src = inout(reg) src.as_ptr() => _,
                    dst = inout(reg) out.as_mut_ptr() => _,
                    cnt = inout(reg) blocks8 => _,
                    out("q0") _,
                    options(nostack),
                );
            }
        }
        for i in (blocks8 * 8)..src.len() {
            let b = src[i].to_be_bytes();
            out[i * 2] = b[0];
            out[i * 2 + 1] = b[1];
        }
        return;
    }

    for (i, &s) in src.iter().enumerate() {
        let b = s.to_be_bytes();
        out[i * 2] = b[0];
        out[i * 2 + 1] = b[1];
    }
}

/// Extracts ISO/IEC 14496-3 AAC Access Unit slices from an RFC 3640 `AAC-hbr` RTP payload
/// (`2 B` `AU-headers-length` in bits + `N * 2 B` 13-bit AU-size / 3-bit AU-index headers + AUs).
/// Returns `None` unless the header length is a valid non-zero multiple of 16 bits (`1..=16` AUs),
/// every AU has non-zero size, and the sum of all AU sizes matches the exact payload tail length.
pub fn extract_rfc3640_aac_hbr_aus(payload: &[u8]) -> Option<Vec<&[u8]>> {
    if payload.len() < 5 {
        return None;
    }
    let au_hdr_bits = u16::from_be_bytes([payload[0], payload[1]]);
    if au_hdr_bits == 0 || !au_hdr_bits.is_multiple_of(16) {
        return None;
    }
    let au_count = usize::from(au_hdr_bits / 16);
    if au_count > 16 {
        return None;
    }
    let data_start = 2usize.checked_add(au_count.checked_mul(2)?)?;
    if payload.len() <= data_start {
        return None;
    }
    let mut aus = Vec::with_capacity(au_count);
    let mut offset = data_start;
    for i in 0..au_count {
        let hdr_off = 2 + i * 2;
        let au_hdr = u16::from_be_bytes([payload[hdr_off], payload[hdr_off + 1]]);
        let au_size = usize::from(au_hdr >> 3);
        if au_size == 0 {
            return None;
        }
        let end = offset.checked_add(au_size)?;
        if end > payload.len() {
            return None;
        }
        aus.push(&payload[offset..end]);
        offset = end;
    }
    if offset != payload.len() {
        return None;
    }
    Some(aus)
}

fn decode_single_aac_au(
    dec: &mut AacDecoder,
    sample_buf: &mut Option<SampleBuffer<i16>>,
    au: &[u8],
    out: &mut Vec<i16>,
) -> Result<(), String> {
    let pkt = Packet::new_from_slice(0, 0, 1024, au);
    let decoded = dec
        .decode(&pkt)
        .map_err(|e| format!("AAC-LC decode error: {e}"))?;
    let frames = decoded.frames();
    if frames == 0 {
        return Ok(());
    }
    let spec = *decoded.spec();
    let sbuf = sample_buf.get_or_insert_with(|| SampleBuffer::new(frames as u64, spec));
    if sbuf.capacity() < frames * spec.channels.count() {
        *sbuf = SampleBuffer::new(frames as u64, spec);
    }
    sbuf.copy_interleaved_ref(decoded);
    out.extend_from_slice(sbuf.samples());
    Ok(())
}

/// Unified stateful downlink RTP audio decoder (L16 BE PCM, AAC-LC raw/RFC 3640 AU, or Opus RFC 6716).
///
/// All Opus streams (16 kHz, 24 kHz, or 48 kHz wire format) are decoded natively at `48,000 Hz` so
/// RFC 6716's built-in high-order SILK/CELT resampler eliminates linear upsampling aliasing.
pub enum DownlinkDecoder {
    L16Be,
    AacLc {
        dec: Box<AacDecoder>,
        sample_buf: Option<SampleBuffer<i16>>,
    },
    Opus {
        dec: Box<OpusDecoder>,
        channels: usize,
        plc_spf: usize,
        max_frame_size: usize,
    },
}

/// Native Opus downlink decode output sample rate (48 kHz matches the ALSA mixer directly).
pub const OPUS_NATIVE_DECODE_RATE_HZ: u32 = 48_000;

impl DownlinkDecoder {
    pub fn new(spec: AudioFormatSpec, spf: u32) -> Result<Self, String> {
        match spec.codec {
            AudioCodecKind::L16Be => Ok(Self::L16Be),
            AudioCodecKind::AacLc => {
                // Out-of-band 2-byte ISO 14496-3 AudioSpecificConfig (no ADTS on wire!)
                let asc: [u8; 2] = match spec.sample_rate {
                    44_100 => [0x12, 0x10],
                    _ => [0x11, 0x90], // 48 kHz stereo AAC-LC
                };
                let mut params = CodecParameters::new();
                params
                    .for_codec(CODEC_TYPE_AAC)
                    .with_sample_rate(spec.sample_rate)
                    .with_extra_data(Box::from(asc));
                let dec = AacDecoder::try_new(&params, &DecoderOptions::default())
                    .map_err(|e| format!("AAC-LC init failed: {e}"))?;
                Ok(Self::AacLc {
                    dec: Box::new(dec),
                    sample_buf: None,
                })
            }
            AudioCodecKind::Opus => {
                let sr = OPUS_NATIVE_DECODE_RATE_HZ as i32;
                let ch = usize::from(spec.channels.clamp(1, 2));
                let dec = OpusDecoder::new(sr, ch).map_err(|e| format!("Opus dec init: {e:?}"))?;
                // Scale advertised `spf` (expressed at negotiated wire `spec.sample_rate`) to 48 kHz,
                // defaulting to 960 frames (20 ms @ 48 kHz) when `spf == 0`.
                let default_spf = (OPUS_NATIVE_DECODE_RATE_HZ as usize) / 50; // 960 (20 ms)
                let scaled_spf = if spf > 0 {
                    let wire_sr = u64::from(spec.sample_rate.max(8_000));
                    let raw = (u64::from(spf).saturating_mul(u64::from(OPUS_NATIVE_DECODE_RATE_HZ))
                        / wire_sr) as usize;
                    // Opus PLC requires a multiple of 2.5 ms (120 frames @ 48 kHz).
                    if (120..=2_880).contains(&raw) && raw.is_multiple_of(120) {
                        raw
                    } else {
                        default_spf
                    }
                } else {
                    default_spf
                };
                // Always size Opus decode capacity for up to max RFC 6716 60 ms packets (2880 @ 48 kHz)
                // so 20/40/60 ms frames or omitted `spf` never trigger `BufferTooSmall`.
                let max_frame_size =
                    ((OPUS_NATIVE_DECODE_RATE_HZ as usize * 60) / 1000).max(scaled_spf);
                Ok(Self::Opus {
                    dec: Box::new(dec),
                    channels: ch,
                    plc_spf: scaled_spf,
                    max_frame_size,
                })
            }
        }
    }

    /// Returns the actual PCM output sample rate produced by [`Self::decode`] and [`Self::decode_plc`].
    ///
    /// Opus always decodes natively at `48,000 Hz` regardless of negotiated wire rate (`16/24/48 kHz`).
    pub const fn output_sample_rate(&self, spec: AudioFormatSpec) -> u32 {
        match self {
            Self::Opus { .. } => OPUS_NATIVE_DECODE_RATE_HZ,
            Self::L16Be | Self::AacLc { .. } => spec.sample_rate,
        }
    }

    /// Decodes one decrypted RTP payload into native `i16` interleaved samples.
    pub fn decode(&mut self, payload: &[u8], out: &mut Vec<i16>) -> Result<(), String> {
        match self {
            Self::L16Be => {
                decode_l16_be_to_i16(payload, out);
                Ok(())
            }
            Self::AacLc { dec, sample_buf } => {
                out.clear();
                if payload.is_empty() {
                    return Ok(());
                }
                if let Some(aus) = extract_rfc3640_aac_hbr_aus(payload) {
                    let mut rfc_ok = true;
                    let mut first_err: Option<String> = None;
                    for (idx, au) in aus.iter().enumerate() {
                        if let Err(e) = decode_single_aac_au(dec, sample_buf, au, out) {
                            if idx == 0 {
                                // Guard against a rare raw-AU prefix collision: fall back to raw AU.
                                out.clear();
                                rfc_ok = false;
                                first_err = Some(e);
                                break;
                            }
                            out.clear();
                            return Err(e);
                        }
                    }
                    if rfc_ok {
                        return Ok(());
                    }
                    // Fallback to direct raw AU decode; if that also fails, surface the error.
                    return decode_single_aac_au(dec, sample_buf, payload, out)
                        .map_err(|raw_err| first_err.unwrap_or(raw_err));
                }
                decode_single_aac_au(dec, sample_buf, payload, out)
            }
            Self::Opus {
                dec,
                channels,
                plc_spf,
                max_frame_size,
            } => {
                out.clear();
                out.resize((*max_frame_size) * (*channels), 0);
                let n = dec
                    .decode_s16(payload, *max_frame_size, out)
                    .map_err(|e| format!("Opus decode error: {e:?}"))?;
                // Track live decoded packet duration at 48 kHz so PLC matches 20/40/60 ms frames.
                if (120..=2_880).contains(&n) && n.is_multiple_of(120) {
                    *plc_spf = n;
                }
                out.truncate(n * (*channels));
                Ok(())
            }
        }
    }

    /// Generates one packet-loss concealment frame (supported natively at 48 kHz on Opus).
    pub fn decode_plc(&mut self, out: &mut Vec<i16>) -> bool {
        if let Self::Opus {
            dec,
            channels,
            plc_spf,
            ..
        } = self
        {
            out.clear();
            out.resize((*plc_spf) * (*channels), 0);
            if let Ok(n) = dec.decode_s16(&[], *plc_spf, out) {
                out.truncate(n * (*channels));
                return true;
            }
        }
        false
    }
}

/// Uplink microphone encoder (Opus VoIP preferred or L16 BE PCM).
pub enum UplinkEncoder {
    L16Be,
    Opus { enc: Box<OpusEncoder>, spf: usize },
}

impl UplinkEncoder {
    pub fn new(spec: AudioFormatSpec, spf: u32) -> Result<Self, String> {
        match spec.codec {
            AudioCodecKind::Opus => {
                let sr = match spec.sample_rate {
                    16_000 | 24_000 | 48_000 => spec.sample_rate as i32,
                    _ => 48_000,
                };
                let mut enc = OpusEncoder::new(sr, 1, Application::Voip)
                    .map_err(|e| format!("Opus enc init: {e:?}"))?;
                enc.bitrate_bps = if spec.sample_rate <= 16_000 {
                    24_000
                } else {
                    32_000
                };
                enc.complexity = 4;
                let default_spf = (spec.sample_rate / 50) as usize;
                let frame_spf = if spf > 0 { spf as usize } else { default_spf };
                Ok(Self::Opus {
                    enc: Box::new(enc),
                    spf: frame_spf.clamp(160, 960),
                })
            }
            _ => Ok(Self::L16Be),
        }
    }

    pub fn encode(&mut self, mono_pcm: &[i16], out: &mut Vec<u8>) -> Result<(), String> {
        match self {
            Self::L16Be => {
                encode_i16_to_l16_be(mono_pcm, out);
                Ok(())
            }
            Self::Opus { enc, spf } => {
                out.clear();
                out.resize(512, 0);
                let n = enc
                    .encode_s16(mono_pcm, *spf, out)
                    .map_err(|e| format!("Opus encode error: {e:?}"))?;
                out.truncate(n);
                Ok(())
            }
        }
    }
}

/// Phase-continuous linear resampler converting any `(src_rate, 1|2 ch)` PCM to `48,000 Hz` stereo.
pub struct Stereo48kResampler {
    src_rate: u32,
    channels: u8,
    phase: f64,
    prev_l: f32,
    prev_r: f32,
    has_prev: bool,
}

impl Stereo48kResampler {
    pub fn new(src_rate: u32, channels: u8) -> Self {
        Self {
            src_rate: src_rate.max(8_000),
            channels: channels.clamp(1, 2),
            phase: 0.0,
            prev_l: 0.0,
            prev_r: 0.0,
            has_prev: false,
        }
    }

    pub fn reset(&mut self) {
        self.phase = 0.0;
        self.prev_l = 0.0;
        self.prev_r = 0.0;
        self.has_prev = false;
    }

    /// Resamples `input` (`channels`-interleaved `i16`) into `out_48k_stereo` (interleaved `[L, R]`).
    pub fn process(&mut self, input: &[i16], out_48k_stereo: &mut Vec<i16>) {
        out_48k_stereo.clear();
        let ch = usize::from(self.channels);
        let in_frames = input.len() / ch;
        if in_frames == 0 {
            return;
        }

        // Fast path: 48 kHz stereo passthrough (0 math!)
        if self.src_rate == 48_000 && ch == 2 {
            out_48k_stereo.extend_from_slice(&input[..in_frames * 2]);
            return;
        }
        // Fast path: 48 kHz mono -> stereo duplicate
        if self.src_rate == 48_000 && ch == 1 {
            out_48k_stereo.reserve(in_frames * 2);
            for &s in &input[..in_frames] {
                out_48k_stereo.push(s);
                out_48k_stereo.push(s);
            }
            return;
        }

        let step = (self.src_rate as f64) / 48_000.0;
        let est = ((in_frames as f64) / step).ceil() as usize + 4;
        out_48k_stereo.reserve(est * 2);

        let get_lr = |idx: usize| -> (f32, f32) {
            if ch == 2 {
                (f32::from(input[idx * 2]), f32::from(input[idx * 2 + 1]))
            } else {
                let s = f32::from(input[idx]);
                (s, s)
            }
        };

        if !self.has_prev {
            let (l0, r0) = get_lr(0);
            self.prev_l = l0;
            self.prev_r = r0;
            self.has_prev = true;
        }

        // Index 0 represents `prev`, indices 1..=in_frames represent `input[0..in_frames]`
        let limit = in_frames as f64;
        while self.phase < limit {
            let i0 = self.phase.floor() as usize;
            let frac = (self.phase - (i0 as f64)) as f32;
            let (l0, r0) = if i0 == 0 {
                (self.prev_l, self.prev_r)
            } else {
                get_lr(i0 - 1)
            };
            let (l1, r1) = get_lr(i0.min(in_frames - 1));
            let l = (l0 + (l1 - l0) * frac).round().clamp(-32768.0, 32767.0) as i16;
            let r = (r0 + (r1 - r0) * frac).round().clamp(-32768.0, 32767.0) as i16;
            out_48k_stereo.push(l);
            out_48k_stereo.push(r);
            self.phase += step;
        }

        self.phase -= limit;
        let (last_l, last_r) = get_lr(in_frames - 1);
        self.prev_l = last_l;
        self.prev_r = last_r;
    }
}

/// Anti-aliased decimator converting 48 kHz stereo/mono ALSA capture to 8/16/24/32/48 kHz mono.
pub fn downsample_48k_to_mono(
    in_48k: &[i16],
    in_channels: u16,
    target_rate: u32,
    out_mono: &mut Vec<i16>,
) {
    let ch = usize::from(in_channels.clamp(1, 2));
    let frames = in_48k.len() / ch;
    let mono_at = |idx: usize| -> i32 {
        let base = idx * ch;
        if ch == 2 {
            (i32::from(in_48k[base]) + i32::from(in_48k[base + 1])) / 2
        } else {
            i32::from(in_48k[base])
        }
    };

    if target_rate == 32_000 {
        // Exact 3:2 rational downsample (48 kHz -> 32 kHz): every 3 input frames -> 2 output samples
        let groups = frames / 3;
        out_mono.reserve(groups * 2);
        for g in 0..groups {
            let s0 = mono_at(g * 3);
            let s1 = mono_at(g * 3 + 1);
            let s2 = mono_at(g * 3 + 2);
            let y0 = (2 * s0 + s1) / 3;
            let y1 = (s1 + 2 * s2) / 3;
            out_mono.push(y0.clamp(-32768, 32767) as i16);
            out_mono.push(y1.clamp(-32768, 32767) as i16);
        }
        return;
    }

    let factor = match target_rate {
        8_000 => 6usize,
        16_000 => 3usize,
        24_000 => 2usize,
        _ => 1usize,
    };
    let out_n = frames / factor;
    out_mono.reserve(out_n);
    for i in 0..out_n {
        let mut acc: i32 = 0;
        for k in 0..factor {
            acc += mono_at(i * factor + k);
        }
        out_mono.push((acc / (factor as i32)).clamp(-32768, 32767) as i16);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vector_7_l16_big_endian_roundtrip() {
        // Vector 7: stereo L = +0x1234, R = -1 (0xFFFF) -> 12 34 FF FF
        let wire = [0x12, 0x34, 0xFF, 0xFF, 0x80, 0x00, 0x7F, 0xFF];
        let mut pcm = Vec::new();
        decode_l16_be_to_i16(&wire, &mut pcm);
        assert_eq!(pcm, vec![0x1234i16, -1i16, i16::MIN, i16::MAX]);

        let mut re = Vec::new();
        encode_i16_to_l16_be(&pcm, &mut re);
        assert_eq!(re, wire);
    }

    #[test]
    fn opus_16k_and_24k_decode_natively_at_48khz_with_plc_roundtrip() {
        // 1) 16 kHz Opus (AltAudio 101 nav voice, `format=0x10000000`, `spf=0` and `spf=320`)
        let spec16 = AudioFormatSpec::from_airplay_mask(1 << 28).unwrap();
        assert_eq!(spec16.codec, AudioCodecKind::Opus);
        assert_eq!(spec16.sample_rate, 16_000);
        assert_eq!(spec16.channels, 1);

        let mut enc16 = UplinkEncoder::new(spec16, 320).unwrap();
        let mut dec16 = DownlinkDecoder::new(spec16, 0).unwrap();
        assert_eq!(dec16.output_sample_rate(spec16), 48_000);

        let pcm16: Vec<i16> = (0..320)
            .map(|i| ((i as f32 * 0.25).sin() * 12_000.0) as i16)
            .collect();
        let mut pkt16 = Vec::new();
        enc16.encode(&pcm16, &mut pkt16).unwrap();
        assert!(!pkt16.is_empty() && pkt16.len() < 200);

        let mut out = Vec::new();
        dec16.decode(&pkt16, &mut out).unwrap();
        assert_eq!(
            out.len(),
            960,
            "16 kHz 20 ms Opus packet must decode natively to 960 samples @ 48 kHz"
        );
        assert!(dec16.decode_plc(&mut out));
        assert_eq!(
            out.len(),
            960,
            "16 kHz Opus PLC must emit 960 samples @ 48 kHz"
        );

        // 2) 24 kHz Opus (Siri voice, `format=0x20000000`, `spf=480`)
        let spec24 = AudioFormatSpec::from_airplay_mask(1 << 29).unwrap();
        assert_eq!(spec24.codec, AudioCodecKind::Opus);
        assert_eq!(spec24.sample_rate, 24_000);
        assert_eq!(spec24.channels, 1);

        let mut enc24 = UplinkEncoder::new(spec24, 480).unwrap();
        let mut dec24 = DownlinkDecoder::new(spec24, 480).unwrap();
        assert_eq!(dec24.output_sample_rate(spec24), 48_000);

        let pcm24: Vec<i16> = (0..480)
            .map(|i| ((i as f32 * 0.15).sin() * 12_000.0) as i16)
            .collect();
        let mut pkt24 = Vec::new();
        enc24.encode(&pcm24, &mut pkt24).unwrap();
        assert!(!pkt24.is_empty() && pkt24.len() < 200);

        dec24.decode(&pkt24, &mut out).unwrap();
        assert_eq!(
            out.len(),
            960,
            "24 kHz 20 ms Opus packet must decode natively to 960 samples @ 48 kHz"
        );
        assert!(dec24.decode_plc(&mut out));
        assert_eq!(
            out.len(),
            960,
            "24 kHz Opus PLC must emit 960 samples @ 48 kHz"
        );
    }

    #[test]
    fn opus_48khz_omitted_spf_and_long_frames_decode_without_buffer_too_small() {
        let spec = AudioFormatSpec::from_airplay_mask(1 << 30).unwrap();
        assert_eq!(spec.codec, AudioCodecKind::Opus);
        assert_eq!(spec.sample_rate, 48_000);

        // Omitted spf (0) must derive 960 (20 ms @ 48 kHz) — NOT 480!
        let mut enc20 = UplinkEncoder::new(spec, 0).unwrap();
        let mut dec = DownlinkDecoder::new(spec, 0).unwrap();

        let pcm20: Vec<i16> = (0..960)
            .map(|i| ((i as f32 * 0.1).sin() * 10_000.0) as i16)
            .collect();
        let mut pkt20 = Vec::new();
        enc20.encode(&pcm20, &mut pkt20).unwrap();
        let mut out = Vec::new();
        dec.decode(&pkt20, &mut out).unwrap();
        assert_eq!(out.len(), 960);

        // Even a 40 ms (1920-sample) Opus frame must decode without BufferTooSmall (matches ios_wire_15_18_26.json)
        let fixture = include_str!("../../../fixtures/ios_wire_15_18_26.json");
        assert!(fixture.contains("\"ios26_alert_40ms_omitted_spf\""));
        assert!(fixture.contains("\"encode_frame_samples\": 1920"));
        let mut enc40 = OpusEncoder::new(48_000, 1, Application::Voip).unwrap();
        let pcm40 = vec![1200i16; 1920];
        let mut pkt40 = vec![0u8; 512];
        let n40 = enc40.encode_s16(&pcm40, 1920, &mut pkt40).unwrap();
        dec.decode(&pkt40[..n40], &mut out).unwrap();
        assert_eq!(out.len(), 1920);
    }

    #[test]
    fn aac_lc_decodes_44k1_and_48k_raw_and_rfc3640_frames_through_resampler() {
        // Valid ISO/IEC 14496-3 raw AAC-LC stereo CPE (`max_sfb=0`) + `ID_END` access unit (1024 spf).
        const RAW_AAC_LC_STEREO_SILENT: [u8; 6] = [0x21, 0x00, 0x00, 0x00, 0x00, 0x1C];
        // Synthetic 1 kHz L / 1.5 kHz R stereo sine raw AAC-LC frames (44.1 kHz & 48 kHz).
        const RAW_AAC_LC_44K1_SINE: &[u8] = &[
            0x21, 0x69, 0xC8, 0x00, 0x00, 0xFB, 0xFF, 0xF9, 0x92, 0x55, 0x88, 0x82, 0x10, 0x10,
            0x80, 0x84, 0x60, 0x46, 0xC6, 0xF1, 0x9E, 0xEB, 0xCF, 0xFF, 0xF1, 0x70, 0xB7, 0x8F,
            0x31, 0xF9, 0x70, 0x09, 0xDF, 0x7F, 0x7D, 0x07, 0xF8, 0xF8, 0xF8, 0x77, 0x3A, 0x16,
            0x9F, 0x55, 0xA9, 0x8B, 0x97, 0xA0, 0xCB, 0x49, 0xBE, 0x0D, 0x00, 0x50, 0x03, 0x41,
            0x9C, 0x38, 0x2C, 0x0B, 0x45, 0xA3, 0x2C, 0x60, 0xE1, 0x38, 0x0C, 0xF4, 0x37, 0x87,
            0xAC, 0xF5, 0xCD, 0x7F, 0xFF, 0x79, 0x01, 0x6F, 0x22, 0x62, 0x03, 0xD0, 0x2F, 0x45,
            0xF3, 0xA0, 0xA0, 0xA3, 0xB6, 0x82, 0x82, 0x82, 0xA2, 0x14, 0x14, 0x76, 0xD1, 0x45,
            0x4A, 0xC2, 0x96, 0x23, 0xB0, 0x7C, 0xC9, 0xA9, 0x30, 0xC3, 0x01, 0x28, 0x82, 0x82,
            0x60, 0x66, 0x24, 0x26, 0x6D, 0x0E, 0x0C, 0xE0, 0xB0, 0x44, 0x70,
        ];
        const RAW_AAC_LC_48K_SINE: &[u8] = &[
            0x21, 0x69, 0x84, 0x8B, 0x22, 0xC6, 0x41, 0x08, 0x08, 0x41, 0x28, 0xFE, 0x0C, 0xF9,
            0x94, 0xEF, 0xFF, 0xF7, 0xAE, 0x55, 0xCC, 0x44, 0x9B, 0xE2, 0x02, 0x1E, 0x72, 0xC0,
            0x17, 0xF7, 0x36, 0x66, 0x64, 0x7A, 0xDD, 0xD2, 0xB0, 0xBB, 0x63, 0x1F, 0x4D, 0x20,
            0xB3, 0x4F, 0x4E, 0xAF, 0x81, 0xFD, 0x7F, 0x30, 0x47, 0x33, 0x2C, 0x40, 0xE1, 0x08,
            0x24, 0xBD, 0xF6, 0x9E, 0xB1, 0x3D, 0xFD, 0xE7, 0xFF, 0xF8, 0x5B, 0xE7, 0x98, 0xC5,
            0x3B, 0xC4, 0x0E, 0xEE, 0xE6, 0xD4, 0xB3, 0x33, 0x23, 0x93, 0xBB, 0xB8, 0x81, 0xE3,
            0xD6, 0xD4, 0xE3, 0xD6, 0x30, 0xC7, 0xBC, 0xA3, 0xAB, 0xC4, 0x2C, 0x60, 0x3E, 0xFC,
        ];

        // 1) 44.1 kHz stereo (`FMT_AAC_LC_44100_STEREO = 1 << 22`, ASC `[0x12, 0x10]`) raw AU + resampler
        let spec_44k = AudioFormatSpec::from_airplay_mask(1 << 22).unwrap();
        assert_eq!(spec_44k.codec, AudioCodecKind::AacLc);
        assert_eq!(spec_44k.sample_rate, 44_100);
        assert_eq!(spec_44k.channels, 2);
        let mut dec_44k = DownlinkDecoder::new(spec_44k, 1024).unwrap();
        let mut pcm_44k = Vec::new();
        dec_44k
            .decode(&RAW_AAC_LC_STEREO_SILENT, &mut pcm_44k)
            .expect("44.1 kHz silent raw AAC-LC stereo frame must decode");
        assert_eq!(pcm_44k.len(), 1024 * 2);
        // Decode 2 consecutive sine frames (IMDCT overlap-add primes on frame 1 -> full amplitude on frame 2)
        dec_44k
            .decode(RAW_AAC_LC_44K1_SINE, &mut pcm_44k)
            .expect("44.1 kHz sine frame 1 must decode");
        dec_44k
            .decode(RAW_AAC_LC_44K1_SINE, &mut pcm_44k)
            .expect("44.1 kHz sine frame 2 must decode");
        assert_eq!(
            pcm_44k.len(),
            1024 * 2,
            "1024 stereo frames = 2048 i16 samples"
        );
        let peak_44k = pcm_44k.iter().map(|s| s.unsigned_abs()).max().unwrap_or(0);
        assert!(
            peak_44k > 2_000,
            "44.1 kHz AAC-LC sine must produce non-zero PCM signal, got peak={peak_44k}"
        );
        let mut rs_44k = Stereo48kResampler::new(spec_44k.sample_rate, spec_44k.channels);
        let mut out_48k = Vec::new();
        rs_44k.process(&pcm_44k, &mut out_48k);
        // 1024 frames @ 44.1 kHz -> ~1114..=1115 stereo frames @ 48 kHz (2228..=2230 samples)
        assert!(
            (2226..=2232).contains(&out_48k.len()),
            "unexpected 44.1k->48k resampled length: {}",
            out_48k.len()
        );
        assert!(out_48k.iter().map(|s| s.unsigned_abs()).max().unwrap_or(0) > 2_000);

        // 2) 48 kHz stereo (`FMT_AAC_LC_48000_STEREO = 1 << 23`, ASC `[0x11, 0x90]`) raw AU -> exact passthrough
        let spec_48k = AudioFormatSpec::from_airplay_mask(1 << 23).unwrap();
        assert_eq!(spec_48k.codec, AudioCodecKind::AacLc);
        assert_eq!(spec_48k.sample_rate, 48_000);
        assert_eq!(spec_48k.channels, 2);
        let mut dec_48k = DownlinkDecoder::new(spec_48k, 1024).unwrap();
        let mut pcm_48k = Vec::new();
        dec_48k
            .decode(RAW_AAC_LC_48K_SINE, &mut pcm_48k)
            .expect("48 kHz sine frame 1 must decode");
        dec_48k
            .decode(RAW_AAC_LC_48K_SINE, &mut pcm_48k)
            .expect("48 kHz sine frame 2 must decode");
        assert_eq!(pcm_48k.len(), 1024 * 2);
        let peak_48k = pcm_48k.iter().map(|s| s.unsigned_abs()).max().unwrap_or(0);
        assert!(
            peak_48k > 2_000,
            "48 kHz AAC-LC sine must produce non-zero PCM signal, got peak={peak_48k}"
        );
        let mut rs_48k = Stereo48kResampler::new(spec_48k.sample_rate, spec_48k.channels);
        rs_48k.process(&pcm_48k, &mut out_48k);
        assert_eq!(out_48k.len(), 1024 * 2);
        assert_eq!(out_48k, pcm_48k);

        // 3) Single-AU RFC 3640 AAC-hbr framed packet (`AU-headers-length = 16 bits`)
        let mut rfc_single = Vec::new();
        rfc_single.extend_from_slice(&16u16.to_be_bytes());
        rfc_single.extend_from_slice(&((RAW_AAC_LC_44K1_SINE.len() as u16) << 3).to_be_bytes());
        rfc_single.extend_from_slice(RAW_AAC_LC_44K1_SINE);
        assert_eq!(
            extract_rfc3640_aac_hbr_aus(&rfc_single),
            Some(vec![RAW_AAC_LC_44K1_SINE])
        );
        dec_44k
            .decode(&rfc_single, &mut pcm_44k)
            .expect("single-AU RFC 3640 AAC-LC must decode");
        assert_eq!(pcm_44k.len(), 1024 * 2);
        assert!(pcm_44k.iter().map(|s| s.unsigned_abs()).max().unwrap_or(0) > 2_000);

        // 4) Multi-AU (2 AUs) RFC 3640 AAC-hbr packet (`AU-headers-length = 32 bits`)
        let mut rfc_multi = Vec::new();
        rfc_multi.extend_from_slice(&32u16.to_be_bytes());
        rfc_multi.extend_from_slice(&((RAW_AAC_LC_48K_SINE.len() as u16) << 3).to_be_bytes());
        rfc_multi.extend_from_slice(&((RAW_AAC_LC_STEREO_SILENT.len() as u16) << 3).to_be_bytes());
        rfc_multi.extend_from_slice(RAW_AAC_LC_48K_SINE);
        rfc_multi.extend_from_slice(&RAW_AAC_LC_STEREO_SILENT);
        dec_48k
            .decode(&rfc_multi, &mut pcm_48k)
            .expect("multi-AU RFC 3640 AAC-LC must decode");
        assert_eq!(pcm_48k.len(), 2048 * 2);

        // 5) Malformed / out-of-bounds RFC 3640 headers must never match or panic
        assert_eq!(extract_rfc3640_aac_hbr_aus(&[]), None);
        assert_eq!(
            extract_rfc3640_aac_hbr_aus(&[0x00, 0x00, 0x00, 0x30, 0x21]),
            None
        );
        assert_eq!(
            extract_rfc3640_aac_hbr_aus(&[0x00, 0x18, 0x00, 0x30, 0x21]),
            None
        );
        assert_eq!(
            extract_rfc3640_aac_hbr_aus(&[0x00, 0x10, 0xFF, 0xF8, 0x21]),
            None
        );
        assert_eq!(
            extract_rfc3640_aac_hbr_aus(&[0x00, 0x10, 0x00, 0x00, 0x21]),
            None
        );
        assert_eq!(extract_rfc3640_aac_hbr_aus(&RAW_AAC_LC_STEREO_SILENT), None);

        // 6) Verify 24 kHz -> 48 kHz mono-to-stereo & 48 kHz -> 16/32 kHz mic downsampling
        let mut rs = Stereo48kResampler::new(24_000, 1);
        let in_24k: Vec<i16> = (0..480).map(|i| (i * 20) as i16).collect();
        let mut out_rs = Vec::new();
        rs.process(&in_24k, &mut out_rs);
        // 480 mono frames @ 24k -> 960 stereo frames @ 48k (1920 i16 samples)
        assert_eq!(out_rs.len(), 960 * 2);

        let mut mono16 = Vec::new();
        downsample_48k_to_mono(&out_rs, 2, 16_000, &mut mono16);
        assert_eq!(mono16.len(), 320);

        // Exact 3:2 rational downsample for 32 kHz telephony (960 stereo frames @ 48k -> 640 @ 32k)
        let mut mono32 = Vec::new();
        let dc_48k = vec![10_000i16; 960 * 2];
        downsample_48k_to_mono(&dc_48k, 2, 32_000, &mut mono32);
        assert_eq!(mono32.len(), 640);
        assert!(mono32.iter().all(|&s| s == 10_000));
    }
}
