//! Audio codec parsers

use crate::types::AudioInfo;

/// Parse first ADTS header in the payload
pub fn parse_aac_adts(data: &[u8]) -> Option<AudioInfo> {
    if data.len() < 7 {
        return None;
    }
    for i in 0..=(data.len() - 7) {
        if data[i] == 0xFF && (data[i + 1] & 0xF6) == 0xF0 {
            // ADTS header layout:
            //   byte 0-1: syncword(12) + ID(1) + layer(2) + protection(1)
            //   byte 2:   profile(2) + sampling_freq_index(4) + private(1) + channel_config[2](1)
            //   byte 3:   channel_config[1:0](2) + ...
            let profile_index = (data[i + 2] >> 6) & 0x03;
            let sr_index = (data[i + 2] & 0x3C) >> 2;
            let channel_cfg = ((data[i + 2] & 0x01) << 2) | ((data[i + 3] & 0xC0) >> 6);
            let sample_rate = match sr_index {
                0 => 96000,
                1 => 88200,
                2 => 64000,
                3 => 48000,
                4 => 44100,
                5 => 32000,
                6 => 24000,
                7 => 22050,
                8 => 16000,
                9 => 12000,
                10 => 11025,
                11 => 8000,
                12 => 7350,
                _ => continue,
            };
            // ISO/IEC 14496-3 Table 1.19: channel_configuration 7 encodes 7.1 (8 channels) (R20-P2-19)
            let channels = match channel_cfg {
                7 => 8,
                c => c,
            };
            // ADTS profile field is audioObjectType - 1
            let profile = match profile_index {
                0 => "Main",
                1 => "LC",
                2 => "SSR",
                3 => "LTP",
                _ => "LC",
            };
            return Some(AudioInfo {
                codec: "AAC".to_string(),
                profile: Some(profile.to_string()),
                sample_rate: Some(sample_rate),
                channels: Some(channels),
            });
        }
    }
    None
}

/// Parse MPEG Audio (MP1/MP2/MP3) frame header
pub fn parse_mp2(data: &[u8]) -> Option<AudioInfo> {
    // MPEG Audio frame starts with 0xFFF (12 bits sync word, R22-P2-17 exact 4-byte boundary)
    if data.len() < 4 {
        return None;
    }
    for i in 0..=(data.len() - 4) {
        if data[i] == 0xFF && (data[i + 1] & 0xE0) == 0xE0 {
            let header = &data[i..i + 4];
            if header.len() < 4 { continue; }

            // Parse MPEG Audio header
            let version = (header[1] >> 3) & 0x03;
            let layer = (header[1] >> 1) & 0x03;
            let bitrate_index = (header[2] >> 4) & 0x0F;
            let sample_rate_index = (header[2] >> 2) & 0x03;
            let channel_mode = (header[3] >> 6) & 0x03;

            // We're specifically looking for Layer II (MP2); reject forbidden bitrate index 0xF,
            // reserved emphasis 0x02, and forbidden MPEG-1 Layer II bitrate/mode pairs (R24-P2-04).
            if layer != 0x02 || bitrate_index == 0x0F || (header[3] & 0x03) == 0x02 {
                continue;
            }
            if version == 0x03
                && ((channel_mode == 0x03 && bitrate_index >= 11)
                    || (channel_mode != 0x03 && matches!(bitrate_index, 1 | 2 | 3 | 5)))
            {
                continue;
            }

            let sample_rate = match (version, sample_rate_index) {
                (0x03, 0x00) => 44100,  // MPEG-1, 44.1kHz
                (0x03, 0x01) => 48000,  // MPEG-1, 48kHz
                (0x03, 0x02) => 32000,  // MPEG-1, 32kHz
                (0x02, 0x00) => 22050,  // MPEG-2, 22.05kHz
                (0x02, 0x01) => 24000,  // MPEG-2, 24kHz
                (0x02, 0x02) => 16000,  // MPEG-2, 16kHz
                (0x00, 0x00) => 11025,  // MPEG-2.5, 11.025kHz
                (0x00, 0x01) => 12000,  // MPEG-2.5, 12kHz
                (0x00, 0x02) => 8000,   // MPEG-2.5, 8kHz
                _ => continue,
            };

            let channels = match channel_mode {
                0x00 => 2, // Stereo
                0x01 => 2, // Joint stereo
                0x02 => 2, // Dual channel
                0x03 => 1, // Mono
                _ => 2,
            };

            // Layer II bitrates (kbps) for MPEG-1
            let codec_name = match version {
                0x03 => "MP2",      // MPEG-1 Layer II
                0x02 => "MP2",      // MPEG-2 Layer II
                0x00 => "MP2",      // MPEG-2.5 Layer II
                _ => continue,
            };

            return Some(AudioInfo {
                codec: codec_name.to_string(),
                profile: None,
                sample_rate: Some(sample_rate),
                channels: Some(channels),
            });
        }
    }
    None
}

/// Parse AC-3 sync frame header
pub fn parse_ac3(data: &[u8]) -> Option<AudioInfo> {
    // AC-3 sync frame starts with 0x0B77 (R22-P2-17 exact 8-byte boundary)
    if data.len() < 8 {
        return None;
    }
    for i in 0..=(data.len() - 8) {
        if data[i] == 0x0B && data[i + 1] == 0x77 {
            // AC-3 frame layout (ATSC A/52):
            //   byte 0-1: syncword (0x0B77)
            //   byte 2-3: crc1
            //   byte 4:   fscod(2) + frmsizecod(6)
            //   byte 5:   bsid(5) + bsmod(3)
            //   byte 6:   acmod(3) + [cmixlev(2)] + [surmixlev(2)] + lfeon(1) + ...
            if i + 7 >= data.len() {
                continue;
            }

            let fscod = (data[i + 4] >> 6) & 0x03;
            let frmsizecod = data[i + 4] & 0x3F;
            let acmod = (data[i + 6] >> 5) & 0x07;

            if frmsizecod > 37 {
                continue;
            }
            let sample_rate = match fscod {
                0x00 => 48000,
                0x01 => 44100,
                0x02 => 32000,
                _ => continue,
            };

            let channels = match acmod {
                0x00 => 2, // 1+1 (dual mono)
                0x01 => 1, // 1/0 (mono)
                0x02 => 2, // 2/0 (stereo)
                0x03 => 3, // 3/0
                0x04 => 3, // 2/1
                0x05 => 4, // 3/1
                0x06 => 4, // 2/2
                0x07 => 5, // 3/2
                _ => 2,
            };

            // The lfeon bit position in byte 6 depends on acmod, because
            // cmixlev (2 bits) and surmixlev (2 bits) are conditionally present.
            // After acmod (3 bits from bit 7), the layout is:
            //   [cmixlev(2)] if center channel present: (acmod & 0x01) != 0 && acmod != 0x01
            //   [surmixlev(2)] if surround channels present: acmod & 0x04 != 0
            //   lfeon(1)
            let mut bit_pos = 5u8; // start after acmod (3 bits used from MSB of byte 6)
            let has_center = (acmod & 0x01) != 0 && acmod != 0x01;
            let has_surround = (acmod & 0x04) != 0;
            if has_center { bit_pos -= 2; }    // cmixlev: 2 bits
            if has_surround { bit_pos -= 2; }  // surmixlev: 2 bits
            if acmod == 0x02 { bit_pos -= 2; } // dsurmod: 2 bits (ATSC A/52 §5.4.2.3, R20-P2-18)
            // lfeon is at bit_pos, but may overflow into byte 7
            let lfe = if bit_pos > 0 {
                (data[i + 6] >> (bit_pos - 1)) & 0x01 == 1
            } else {
                // lfeon is in the MSB of the next byte
                (data[i + 7] >> 7) & 0x01 == 1
            };

            return Some(AudioInfo {
                codec: "AC-3".to_string(),
                profile: None,
                sample_rate: Some(sample_rate),
                channels: Some(channels + if lfe { 1 } else { 0 }),
            });
        }
    }
    None
}

/// Buffer advancement directive returned by [`parse_aac_latm_with_skip`] so multi-packet
/// `useSameStreamMux=1` LOAS frames and split subsequent LOAS headers stay frame-aligned
/// across TS packet boundaries (R24-P2-05).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LatmAdvance {
    /// Unaligned scan: keep the standard bounded rolling overlap tail.
    Unaligned,
    /// Aligned LOAS boundary reached at `offset` inside `data` with fewer than 5 bytes left:
    /// drain `..offset` so the partial next LOAS header begins at index 0 of the next packet.
    TrimTo(usize),
    /// Aligned `useSameStreamMux=1` LOAS frame extends `rem` bytes past the end of `data`:
    /// clear the buffer and skip `rem` bytes on continuation TS packet(s).
    SkipBytes(usize),
}

/// Parse AAC LATM (Low-overhead MPEG-4 Audio Transport Multiplex) header
/// Used in stream_type 0x11 (LATM AAC, LOAS AudioSyncStream framing)
pub fn parse_aac_latm(data: &[u8]) -> Option<AudioInfo> {
    parse_aac_latm_with_skip(data).0
}

/// LOAS/LATM parser that also reports exact LOAS frame alignment across TS packets so
/// multi-packet `useSameStreamMux=1` payloads are skipped without scanning embedded `0x2B7`
/// bytes and subsequent split LOAS headers stay at index 0 (R24-P2-05).
pub fn parse_aac_latm_with_skip(data: &[u8]) -> (Option<AudioInfo>, LatmAdvance) {
    // LOAS AudioSyncStream (ISO/IEC 14496-3 §1.7.3):
    //   11 bits: syncword (0x2B7)
    //   13 bits: audioMuxLengthBytes
    //   AudioMuxElement starts at bit 24 (byte i + 3) (R21-P2-16 + R22-P2-16)
    if data.len() < 5 {
        return (None, LatmAdvance::Unaligned);
    }
    let mut fallback: Option<AudioInfo> = None;
    let mut i = 0usize;
    let mut aligned_boundary = true;
    while i + 5 <= data.len() {
        // Check for LOAS/LATM sync word: 0x2B7 (11 bits)
        if ((data[i] as u16) << 3) | ((data[i + 1] as u16) >> 5) == 0x2B7 {
            let mux_len = (((data[i + 1] & 0x1F) as usize) << 8) | (data[i + 2] as usize);
            let frame_end = (i + 3 + mux_len).min(data.len());
            // Skip 11-bit syncword + 13-bit audioMuxLengthBytes
            let mut bit_offset = 24;
            let byte_offset = i;

            // Parse useSameStreamMux flag only when the LOAS frame carries >=1 payload byte
            if mux_len > 0 && i + 3 < frame_end {
                let use_same_mux = get_bit(&data[..frame_end], byte_offset, bit_offset);
                bit_offset += 1;

                if !use_same_mux {
                    // Parse StreamMuxConfig strictly bounded to this LOAS frame (`&data[..frame_end]`, R24-P2-05)
                    if mux_len >= 4
                        && let Some((sample_rate, channels, profile)) =
                            parse_stream_mux_config(&data[..frame_end], byte_offset, &mut bit_offset)
                    {
                        return (
                            Some(AudioInfo {
                                codec: "AAC".to_string(),
                                profile: Some(profile),
                                sample_rate: Some(sample_rate),
                                channels: Some(channels),
                            }),
                            LatmAdvance::Unaligned,
                        );
                    }
                } else {
                    if fallback.is_none() {
                        // Record basic AAC info as fallback, but keep scanning in case a subsequent
                        // LOAS frame carries an explicit StreamMuxConfig (R24-P2-05).
                        fallback = Some(AudioInfo {
                            codec: "AAC".to_string(),
                            profile: Some("LC".to_string()),
                            sample_rate: None,
                            channels: None,
                        });
                    }
                    // Advance directly to the next LOAS frame boundary so embedded 0x2B7 bytes
                    // inside this AudioMuxElement payload are never mistaken for headers.
                    let next_frame = i + 3 + mux_len;
                    if next_frame + 1 < data.len()
                        && (((data[next_frame] as u16) << 3) | ((data[next_frame + 1] as u16) >> 5))
                            == 0x2B7
                    {
                        i = next_frame;
                        aligned_boundary = true;
                        continue;
                    }
                    if aligned_boundary {
                        if next_frame >= data.len() {
                            return (fallback, LatmAdvance::SkipBytes(next_frame - data.len()));
                        }
                        if next_frame + 1 == data.len() {
                            // Exactly 1 byte of the next LOAS sync remains at end of packet.
                            return (fallback, LatmAdvance::TrimTo(next_frame));
                        }
                    }
                }
            }
        }
        i += 1;
        aligned_boundary = false;
    }
    if aligned_boundary && i > 0 && i < data.len() {
        // 2..=4 bytes of an aligned subsequent LOAS header straddle the TS packet boundary:
        // drain prior completed frame bytes so the split header begins at index 0 on Packet 2.
        return (fallback, LatmAdvance::TrimTo(i));
    }
    (fallback, LatmAdvance::Unaligned)
}

/// Parse StreamMuxConfig for LATM
fn parse_stream_mux_config(data: &[u8], byte_offset: usize, bit_offset: &mut usize) -> Option<(u32, u8, String)> {
    if byte_offset + (*bit_offset / 8) + 2 >= data.len() {
        return None;
    }

    // Parse audioMuxVersion (1 bit)
    let _audio_mux_version = get_bit(data, byte_offset, *bit_offset);
    *bit_offset += 1;

    // Parse allStreamsSameTimeFraming (1 bit)
    let _all_streams_same_time = get_bit(data, byte_offset, *bit_offset);
    *bit_offset += 1;

    // Parse numSubFrames (6 bits)
    let _num_sub_frames = get_bits(data, byte_offset, *bit_offset, 6);
    *bit_offset += 6;

    // Parse numProgram (4 bits)
    let num_program = get_bits(data, byte_offset, *bit_offset, 4);
    *bit_offset += 4;

    if num_program != 0 {
        return None; // We only handle single program for now
    }

    // Parse numLayer (3 bits)
    let num_layer = get_bits(data, byte_offset, *bit_offset, 3);
    *bit_offset += 3;

    if num_layer != 0 {
        return None; // We only handle single layer for now
    }

    // Parse AudioSpecificConfig (simplified)
    if let Some((sample_rate, channels, profile)) = parse_audio_specific_config_latm(data, byte_offset, bit_offset) {
        Some((sample_rate, channels, profile))
    } else {
        None
    }
}

/// Parse AudioSpecificConfig for LATM (simplified version)
fn parse_audio_specific_config_latm(data: &[u8], byte_offset: usize, bit_offset: &mut usize) -> Option<(u32, u8, String)> {
    // 13 bits read from bit_offset (40..53 -> last byte is byte_offset + 6)
    if byte_offset + (*bit_offset + 12) / 8 >= data.len() {
        return None;
    }

    // Parse audioObjectType (5 bits)
    let audio_object_type = get_bits(data, byte_offset, *bit_offset, 5);
    *bit_offset += 5;

    // Parse samplingFrequencyIndex (4 bits)
    let sampling_freq_index = get_bits(data, byte_offset, *bit_offset, 4);
    *bit_offset += 4;

    let sample_rate = match sampling_freq_index {
        0 => 96000,
        1 => 88200,
        2 => 64000,
        3 => 48000,
        4 => 44100,
        5 => 32000,
        6 => 24000,
        7 => 22050,
        8 => 16000,
        9 => 12000,
        10 => 11025,
        11 => 8000,
        12 => 7350,
        15 => {
            // Explicit frequency (24 bits) - skip for simplicity
            *bit_offset += 24;
            0
        },
        _ => 0,
    };

    // Parse channelConfiguration (4 bits)
    let channel_config = get_bits(data, byte_offset, *bit_offset, 4);
    *bit_offset += 4;

    let channels = match channel_config {
        0 => 0, // Defined in AOT Specific Config
        1 => 1, // 1 channel: front-center
        2 => 2, // 2 channels: front-left, front-right
        3 => 3, // 3 channels: front-center, front-left, front-right
        4 => 4, // 4 channels: front-center, front-left, front-right, back-center
        5 => 5, // 5 channels: front-center, front-left, front-right, back-left, back-right
        6 => 6, // 6 channels: front-center, front-left, front-right, back-left, back-right, LFE-channel
        7 => 8, // 8 channels: front-center, front-left, front-right, side-left, side-right, back-left, back-right, LFE-channel
        _ => 2, // Default to stereo
    };

    let profile = match audio_object_type {
        1 => "Main".to_string(),
        2 => "LC".to_string(),   // Low Complexity (most common)
        3 => "SSR".to_string(),  // Scalable Sampling Rate
        4 => "LTP".to_string(),  // Long Term Prediction
        5 => "SBR".to_string(),  // Spectral Band Replication
        _ => "LC".to_string(),   // Default to LC
    };

    if sample_rate > 0 && channels > 0 {
        Some((sample_rate, channels, profile))
    } else {
        None
    }
}

/// Extract a single bit from data at given byte and bit offset
fn get_bit(data: &[u8], byte_offset: usize, bit_offset: usize) -> bool {
    let byte_idx = byte_offset + (bit_offset / 8);
    let bit_idx = 7 - (bit_offset % 8);

    if byte_idx >= data.len() {
        return false;
    }

    (data[byte_idx] >> bit_idx) & 0x01 != 0
}

/// Extract multiple bits from data at given byte and bit offset
fn get_bits(data: &[u8], byte_offset: usize, bit_offset: usize, num_bits: usize) -> u32 {
    let mut result = 0u32;
    let mut current_bit = bit_offset;

    for _ in 0..num_bits {
        if get_bit(data, byte_offset, current_bit) {
            result = (result << 1) | 1;
        } else {
            result <<= 1;
        }
        current_bit += 1;
    }

    result
}