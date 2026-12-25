//! Video codec parsers

use bitstream_io::{BitRead, BitReader, BigEndian};
use crate::types::VideoInfo;
use super::utils::{ue, se, remove_ep, remove_emulation_prevention};

/// Parse MPEG-2 sequence header for video parameters
pub fn parse_mpeg2_seq_hdr(data: &[u8]) -> Option<VideoInfo> {
    // MPEG-2 sequence header starts with 0x000001B3
    for i in 0..data.len().saturating_sub(8) {
        if data[i] == 0x00 && data[i + 1] == 0x00 && data[i + 2] == 0x01 && data[i + 3] == 0xB3 {
            let seq_hdr = &data[i + 4..];
            if seq_hdr.len() >= 8 {
                // Parse sequence header
                let horizontal_size = ((seq_hdr[0] as u16) << 4) | ((seq_hdr[1] as u16) >> 4);
                let vertical_size = ((seq_hdr[1] as u16 & 0x0F) << 8) | (seq_hdr[2] as u16);
                let aspect_ratio_info = (seq_hdr[3] >> 4) & 0x0F;
                let frame_rate_code = seq_hdr[3] & 0x0F;

                let fps = match frame_rate_code {
                    1 => 23.976,
                    2 => 24.0,
                    3 => 25.0,
                    4 => 29.97,
                    5 => 30.0,
                    6 => 50.0,
                    7 => 59.94,
                    8 => 60.0,
                    _ => 0.0,
                };

                let _aspect_ratio = match aspect_ratio_info {
                    1 => "1:1",     // Square pixels
                    2 => "4:3",     // 4:3 display
                    3 => "16:9",    // 16:9 display
                    4 => "2.21:1",  // 2.21:1 display
                    _ => "?",
                };

                return Some(VideoInfo {
                    codec: "MPEG-2".to_string(),
                    width: horizontal_size,
                    height: vertical_size,
                    fps: fps as f32,
                    chroma: "4:2:0".to_string(), // MPEG-2 is typically 4:2:0
                    interlaced: false, // MPEG-2 sequence header doesn't provide interlaced info reliably
                });
            }
        }
    }
    None
}

/// Tries to find the first SPS in a H.264 or HEVC ES payload and returns parsed info
pub fn parse_h26x_sps(data: &[u8]) -> Option<VideoInfo> {
    // Find NAL start 0x000001 / 0x00000001 and check nal_unit_type
    let mut i = 0;
    while i + 4 < data.len() {
        if data[i] == 0x00 && data[i + 1] == 0x00 && data[i + 2] == 0x01 {
            let nal_start = i + 3;
            let nal_type = data[nal_start] & 0x1F; // H264
            if nal_type == 7
                && let Some(info) = parse_avc_sps(&data[nal_start + 1..])
            {
                return Some(info);
            }
            // HEVC (0x000001 0x40..0x4F types 33 = SPS)
            let nal_type265 = (data[nal_start] >> 1) & 0x3F;
            if nal_type265 == 33
                && let Some(info) = parse_hevc_sps(&data[nal_start + 2..])
            {
                return Some(info);
            }
        }
        i += 1;
    }
    None
}

fn parse_avc_sps(raw: &[u8]) -> Option<VideoInfo> {
    let rbsp = remove_ep(raw);
    let mut br = BitReader::endian(&rbsp[..], BigEndian);

    // Header
    let profile_idc = br.read::<8, u8>().ok()?;
    br.skip(16).ok()?;                          // constraint flags + level_idc
    ue(&mut br)?;                                   // seq_parameter_set_id

    // High profiles
    let mut chroma_format_idc = 1;
    let mut separate_colour_plane_flag = false;
    if matches!(
        profile_idc,
        100 | 110 | 122 | 244 | 44 | 83 | 86 | 118 | 128 | 138 | 144
    ) {
        chroma_format_idc = ue(&mut br)?;
        if chroma_format_idc == 3 {
            separate_colour_plane_flag = br.read::<1, u8>().ok()? != 0;
        }
        ue(&mut br)?; // bit_depth_luma_minus8
        ue(&mut br)?; // bit_depth_chroma_minus8
        br.skip(1).ok()?; // qpprime_y_zero_transform_bypass_flag

        if br.read::<1, u8>().ok()? != 0 {
            let lists = if chroma_format_idc == 3 { 12 } else { 8 };
            for idx in 0..lists {
                if br.read::<1, u8>().ok()? != 0 {
                    // ISO/IEC 14496-10 §7.3.2.1.1.1 `scaling_list()`: stop reading delta_scale
                    // once `next_scale == 0` (signals default/flat matrix, R18-P2-10).
                    let size = if idx < 6 { 16 } else { 64 };
                    let mut last_scale = 8i32;
                    let mut next_scale = 8i32;
                    for _ in 0..size {
                        if next_scale != 0 {
                            let delta = se(&mut br)?;
                            next_scale = last_scale.wrapping_add(delta).rem_euclid(256);
                        }
                        if next_scale != 0 {
                            last_scale = next_scale;
                        }
                    }
                }
            }
        }
    }

    // Required fields before size
    ue(&mut br)?; // log2_max_frame_num_minus4
    let pic_order_cnt_type = ue(&mut br)?;
    if pic_order_cnt_type == 0 {
        ue(&mut br)?; // log2_max_pic_order_cnt_lsb_minus4
    } else if pic_order_cnt_type == 1 {
        br.skip(1).ok()?; // delta_pic_order_always_zero_flag
        se(&mut br)?;         // offset_for_non_ref_pic
        se(&mut br)?;         // offset_for_top_to_bottom_field
        let n = ue(&mut br)?;
        if n > 255 {
            return None; // ISO/IEC 14496-10 §7.4.2.1.1: num_ref_frames_in_pic_order_cnt_cycle <= 255
        }
        for _ in 0..n {
            se(&mut br)?;
        }
    }
    ue(&mut br)?; // max_num_ref_frames
    br.skip(1).ok()?; // gaps_in_frame_num_value_allowed_flag

    // Size
    let pic_width_in_mbs_minus1 = ue(&mut br)? as u32;
    let pic_height_in_map_units_minus1 = ue(&mut br)? as u32;
    let frame_mbs_only_flag = br.read::<1, u8>().ok()? != 0;
    if !frame_mbs_only_flag {
        br.skip(1).ok()?; // mb_adaptive_frame_field_flag
    }
    br.skip(1).ok()?; // direct_8x8_inference_flag

    // Cropping
    let cropping_flag = br.read::<1, u8>().ok()? != 0;
    let (crop_l, crop_r, crop_t, crop_b) = if cropping_flag {
        (
            ue(&mut br)?,
            ue(&mut br)?,
            ue(&mut br)?,
            ue(&mut br)?,
        )
    } else {
        (0, 0, 0, 0)
    };

    // VUI → fps
    let mut fps = 0.0_f32;
    if br.read::<1, u8>().ok()? != 0 {
        // vui_parameters_present_flag
        if br.read::<1, u8>().ok()? != 0 {
            // aspect_ratio_info_present_flag
            let idc = br.read::<8, u8>().ok()?;
            if idc == 255 {
                // R21-P2-17: Extended_SAR has two 16-bit fields (sar_width + sar_height = 32 bits)
                br.skip(32).ok()?;
            }
        }
        if br.read::<1, u8>().ok()? != 0 {
            // overscan_info_present_flag
            br.skip(1).ok()?;
        }
        if br.read::<1, u8>().ok()? != 0 {
            // video_signal_type_present_flag
            // R21-P2-17: video_format(3) + video_full_range_flag(1) = 4 bits
            br.skip(4).ok()?;
            if br.read::<1, u8>().ok()? != 0 {
                br.skip(24).ok()?;
            }
        }
        if br.read::<1, u8>().ok()? != 0 {
            // chroma_loc_info_present_flag
            ue(&mut br)?; ue(&mut br)?;
        }
        if br.read::<1, u8>().ok()? != 0 {
            // timing_info_present_flag
            let num_units_in_tick = br.read::<32, u32>().ok()?;
            let time_scale = br.read::<32, u32>().ok()?;
            let _fixed_frame_rate_flag = br.read::<1, u8>().ok()? != 0;

            if num_units_in_tick > 0 && time_scale > 0 {
                // Per ISO/IEC 14496-10: time_scale / (2 * num_units_in_tick) gives
                // the frame rate. The division by 2 is always needed because
                // num_units_in_tick represents clock ticks per field (2 fields per frame).
                // fixed_frame_rate_flag only indicates whether the rate is constant,
                // NOT whether to divide by 2.
                fps = (time_scale as f32) / (num_units_in_tick as f32 * 2.0);

                // Sanity check: FPS should be reasonable (1-120 fps)
                if !(1.0..=120.0).contains(&fps) {
                    fps = 0.0; // Invalid, will be calculated from PTS
                }
            }
        }
        // ignore rest (HRD, pic_struct, etc.)
    }

    // Final width/height calculation per ISO/IEC 14496-10 Table 6-1 & §7.4.2.1.1 (R17-P2-05):
    // 4:2:2 (chroma_format_idc=2) has SubWidthC=2, SubHeightC=1 (vertical crop unit = 2 - frame_mbs_only_flag).
    let chroma_array_type = if separate_colour_plane_flag {
        0
    } else {
        chroma_format_idc
    };
    let (crop_unit_x, crop_unit_y) = match chroma_array_type {
        0 => (1, 2 - frame_mbs_only_flag as u32),
        1 => (2, 2 * (2 - frame_mbs_only_flag as u32)),
        2 => (2, 2 - frame_mbs_only_flag as u32),
        3 => (1, 2 - frame_mbs_only_flag as u32),
        _ => return None,
    };

    let raw_w = pic_width_in_mbs_minus1.checked_add(1)?.checked_mul(16)?;
    let crop_x = crop_l.checked_add(crop_r)?.checked_mul(crop_unit_x)?;
    let width = raw_w.checked_sub(crop_x)?;

    let height_map_units = pic_height_in_map_units_minus1
        .checked_add(1)?
        .checked_mul(if frame_mbs_only_flag { 1 } else { 2 })?;
    let raw_h = height_map_units.checked_mul(16)?;
    let crop_y = crop_t.checked_add(crop_b)?.checked_mul(crop_unit_y)?;
    let height = raw_h.checked_sub(crop_y)?;

    // R16-P2-04: Checked narrowing prevents silent `u32 as u16` truncation on out-of-range SPS dimensions.
    let width_u16 = u16::try_from(width).ok()?;
    let height_u16 = u16::try_from(height).ok()?;
    if width_u16 == 0 || height_u16 == 0 {
        return None;
    }

    Some(VideoInfo {
        codec: "H.264".to_string(),
        width: width_u16,
        height: height_u16,
        fps,
        chroma: match chroma_format_idc {
            0 => "4:0:0",
            1 => "4:2:0",
            2 => "4:2:2",
            3 => "4:4:4",
            _ => "?",
        }
        .to_string(),
        interlaced: !frame_mbs_only_flag,
    })
}

fn parse_hevc_sps(raw: &[u8]) -> Option<VideoInfo> {
    let rbsp = remove_emulation_prevention(raw);
    let mut br = BitReader::endian(&rbsp[..], bitstream_io::BigEndian);

    // sps_video_parameter_set_id  u(4)
    br.skip(4).ok()?;
    // sps_max_sub_layers_minus1  u(3)
    let max_sub_layers_minus1 = br.read::<3, u8>().ok()? as u32;
    // sps_temporal_id_nesting_flag  u(1)
    br.skip(1).ok()?;

    // ── profile_tier_level( 1, sps_max_sub_layers_minus1 ) ──
    // General profile: space(2)+tier(1)+idc(5)+compat(32)+constraints(48) = 88 bits
    br.skip(88).ok()?;
    // general_level_idc  u(8)
    br.skip(8).ok()?;

    // Sub-layer present flags
    let mut sub_layer_profile_present = [false; 8];
    let mut sub_layer_level_present = [false; 8];
    for i in 0..max_sub_layers_minus1 as usize {
        sub_layer_profile_present[i] = br.read::<1, u8>().ok()? != 0;
        sub_layer_level_present[i] = br.read::<1, u8>().ok()? != 0;
    }
    if max_sub_layers_minus1 > 0 {
        for _ in max_sub_layers_minus1..8 {
            br.skip(2).ok()?; // reserved_zero_2bits
        }
    }
    for i in 0..max_sub_layers_minus1 as usize {
        if sub_layer_profile_present[i] {
            br.skip(88).ok()?; // sub_layer profile (same structure as general)
        }
        if sub_layer_level_present[i] {
            br.skip(8).ok()?; // sub_layer_level_idc
        }
    }
    // ── end profile_tier_level ──

    // sps_seq_parameter_set_id
    ue(&mut br)?;

    // chroma_format_idc
    let chroma_format_idc = ue(&mut br)?;
    if chroma_format_idc == 3 {
        br.skip(1).ok()?; // separate_colour_plane_flag
    }

    // pic_width_in_luma_samples, pic_height_in_luma_samples
    let pic_w = ue(&mut br)?;
    let pic_h = ue(&mut br)?;

    // conformance_window_flag
    let (width, height) = if br.read::<1, u8>().ok()? != 0 {
        let l = ue(&mut br)?;
        let r = ue(&mut br)?;
        let t = ue(&mut br)?;
        let b = ue(&mut br)?;
        let (sub_w, sub_h) = match chroma_format_idc {
            1 => (2u32, 2u32),
            2 => (2, 1),
            _ => (1, 1),
        };
        let crop_x = l.checked_add(r)?.checked_mul(sub_w)?;
        let crop_y = t.checked_add(b)?.checked_mul(sub_h)?;
        let w = pic_w.checked_sub(crop_x)?;
        let h = pic_h.checked_sub(crop_y)?;
        (w, h)
    } else {
        (pic_w, pic_h)
    };
    let width_u16 = u16::try_from(width).ok()?;
    let height_u16 = u16::try_from(height).ok()?;

    let chroma = match chroma_format_idc {
        0 => "4:0:0", 1 => "4:2:0", 2 => "4:2:2", 3 => "4:4:4", _ => "?",
    }.to_string();

    // R21-P2-18: Require SPS fields through VUI timing (or explicit VUI absence) so a
    // split HEVC SPS spanning two TS packets returns `None` on Packet 1 and commits complete
    // dimensions + FPS once Packet 2 completes the SPS in the rolling window.
    let fps = hevc_parse_to_vui_fps(&mut br, max_sub_layers_minus1)?;

    Some(VideoInfo {
        codec: "HEVC".to_string(),
        width: width_u16,
        height: height_u16,
        fps,
        chroma,
        interlaced: false,
    })
}

/// Best-effort parsing of remaining HEVC SPS fields to extract FPS from VUI.
/// Returns None if parsing fails at any point (PTS-based FPS will be used instead).
fn hevc_parse_to_vui_fps<R: std::io::Read>(
    br: &mut BitReader<R, BigEndian>,
    max_sub_layers_minus1: u32,
) -> Option<f32> {
    // bit_depth_luma_minus8, bit_depth_chroma_minus8
    ue(br)?;
    ue(br)?;
    // log2_max_pic_order_cnt_lsb_minus4 (ISO/IEC 23008-2 §7.3.2.2.1: 0..=12)
    let log2_max_poc_lsb_minus4 = ue(br)?;
    if log2_max_poc_lsb_minus4 > 12 {
        return None;
    }

    // sps_sub_layer_ordering_info_present_flag
    let ordering_present = br.read::<1, u8>().ok()? != 0;
    let start = if ordering_present { 0 } else { max_sub_layers_minus1 };
    for _ in start..=max_sub_layers_minus1 {
        ue(br)?; // max_dec_pic_buffering_minus1
        ue(br)?; // max_num_reorder_pics
        ue(br)?; // max_latency_increase_plus1
    }

    // 6 ue values: coding/transform block sizes + transform hierarchy depths
    for _ in 0..6 { ue(br)?; }

    // scaling_list_enabled_flag
    if br.read::<1, u8>().ok()? != 0
        && br.read::<1, u8>().ok()? != 0
    {
        hevc_skip_scaling_list_data(br)?;
    }

    // amp_enabled_flag + sample_adaptive_offset_enabled_flag
    br.skip(2).ok()?;

    // pcm_enabled_flag
    if br.read::<1, u8>().ok()? != 0 {
        br.skip(8).ok()?; // pcm bit depths (4+4)
        ue(br)?; // log2_min_pcm_luma_coding_block_size_minus3
        ue(br)?; // log2_diff_max_min_pcm_luma_coding_block_size
        br.skip(1).ok()?; // pcm_loop_filter_disabled_flag
    }

    // num_short_term_ref_pic_sets (ISO/IEC 23008-2 §7.3.2.2.1: 0..=64) — fixed stack storage, zero OOM risk (R14-P1-04)
    let num_st_rps = ue(br)? as usize;
    if num_st_rps > 64 {
        return None;
    }
    let mut num_delta_pocs = [0u32; 64];
    for idx in 0..num_st_rps {
        hevc_skip_st_ref_pic_set(br, idx, &mut num_delta_pocs)?;
    }

    // long_term_ref_pics_present_flag (ISO/IEC 23008-2 §7.3.2.2.1: num_long_term_ref_pics_sps <= 32)
    if br.read::<1, u8>().ok()? != 0 {
        let num_lt = ue(br)?;
        if num_lt > 32 {
            return None;
        }
        let lt_bits = log2_max_poc_lsb_minus4 + 4;
        for _ in 0..num_lt {
            br.skip(lt_bits).ok()?; // lt_ref_pic_poc_lsb_sps
            br.skip(1).ok()?; // used_by_curr_pic_lt_sps_flag
        }
    }

    // sps_temporal_mvp_enabled_flag + strong_intra_smoothing_enabled_flag
    br.skip(2).ok()?;

    // vui_parameters_present_flag
    if br.read::<1, u8>().ok()? == 0 {
        return Some(0.0);
    }

    // ── VUI parameters: skip to timing info ──
    if br.read::<1, u8>().ok()? != 0 { // aspect_ratio_info_present_flag
        if br.read::<8, u8>().ok()? == 255 { // Extended_SAR
            br.skip(32).ok()?; // sar_width + sar_height
        }
    }
    if br.read::<1, u8>().ok()? != 0 { // overscan_info_present_flag
        br.skip(1).ok()?;
    }
    if br.read::<1, u8>().ok()? != 0 { // video_signal_type_present_flag
        br.skip(4).ok()?; // video_format(3) + full_range(1)
        if br.read::<1, u8>().ok()? != 0 { // colour_description_present_flag
            br.skip(24).ok()?; // primaries + transfer + matrix
        }
    }
    if br.read::<1, u8>().ok()? != 0 { // chroma_loc_info_present_flag
        ue(br)?; ue(br)?;
    }
    // neutral_chroma + field_seq + frame_field_info_present
    br.skip(3).ok()?;
    if br.read::<1, u8>().ok()? != 0 { // default_display_window_flag
        ue(br)?; ue(br)?; ue(br)?; ue(br)?;
    }

    // vui_timing_info_present_flag (ISO/IEC 23008-2 E.2.1, R22-P2-18: account for
    // `vui_poc_proportional_to_timing_flag` + `vui_num_ticks_poc_diff_one_minus1`)
    if br.read::<1, u8>().ok()? != 0 {
        let num_units_in_tick = br.read::<32, u32>().ok()?;
        let time_scale = br.read::<32, u32>().ok()?;
        let ticks_per_pic = if br.read::<1, u8>().ok()? != 0 {
            ue(br)?.checked_add(1)? as u64
        } else {
            1u64
        };
        if num_units_in_tick > 0 && time_scale > 0 {
            let denom = (num_units_in_tick as f64) * (ticks_per_pic as f64);
            let fps = (time_scale as f64 / denom) as f32;
            if (1.0..=240.0).contains(&fps) {
                return Some(fps);
            }
        }
    }

    Some(0.0)
}

/// Skip HEVC scaling_list_data() in the bitstream
fn hevc_skip_scaling_list_data<R: std::io::Read>(
    br: &mut BitReader<R, BigEndian>,
) -> Option<()> {
    for size_id in 0u32..4 {
        let step: u32 = if size_id == 3 { 3 } else { 1 };
        let mut matrix_id = 0u32;
        while matrix_id < 6 {
            if br.read::<1, u8>().ok()? == 0 { // scaling_list_pred_mode_flag
                ue(br)?; // pred_matrix_id_delta
            } else {
                let coef_num = 64u32.min(1u32 << (4 + (size_id << 1)));
                if size_id > 1 {
                    se(br)?; // scaling_list_dc_coef_minus8
                }
                for _ in 0..coef_num {
                    se(br)?; // scaling_list_delta_coef
                }
            }
            matrix_id += step;
        }
    }
    Some(())
}

/// Skip one HEVC short_term_ref_pic_set and track num_delta_pocs
fn hevc_skip_st_ref_pic_set<R: std::io::Read>(
    br: &mut BitReader<R, BigEndian>,
    idx: usize,
    num_delta_pocs: &mut [u32],
) -> Option<()> {
    let inter = if idx != 0 {
        br.read::<1, u8>().ok()? != 0
    } else {
        false
    };

    if inter {
        // delta_idx_minus1 is always 0 in SPS context
        br.skip(1).ok()?; // delta_rps_sign
        ue(br)?; // abs_delta_rps_minus1
        let ref_num = num_delta_pocs[idx - 1];
        if ref_num > 16 {
            return None;
        }
        let mut count = 0u32;
        for _ in 0..=ref_num {
            let used = br.read::<1, u8>().ok()? != 0;
            if !used {
                if br.read::<1, u8>().ok()? != 0 {
                    count += 1;
                }
            } else {
                count += 1;
            }
        }
        if count > 16 {
            return None;
        }
        num_delta_pocs[idx] = count;
    } else {
        let num_neg = ue(br)?;
        let num_pos = ue(br)?;
        if num_neg > 16 || num_pos > 16 || num_neg + num_pos > 16 {
            return None; // HEVC max DPB size is 16
        }
        for _ in 0..num_neg {
            ue(br)?; // delta_poc_s0_minus1
            br.skip(1).ok()?; // used_by_curr_pic_s0_flag
        }
        for _ in 0..num_pos {
            ue(br)?; // delta_poc_s1_minus1
            br.skip(1).ok()?; // used_by_curr_pic_s1_flag
        }
        num_delta_pocs[idx] = num_neg + num_pos;
    }

    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitstream_io::{BitWrite, BitWriter};

    fn write_ue<W: std::io::Write>(bw: &mut BitWriter<W, BigEndian>, val: u32) {
        let code = val + 1;
        let bits = 32 - code.leading_zeros();
        let zeros = bits - 1;
        for _ in 0..zeros {
            bw.write_bit(false).unwrap();
        }
        bw.write_var(bits, code).unwrap();
    }

    #[test]
    fn test_hevc_sps_rejects_out_of_spec_st_rps_without_unbounded_allocation() {
        // R14-P1-04: Crafted HEVC SPS tail with num_short_term_ref_pic_sets = 1_000_000
        // MUST return None safely without attempting a huge Vec allocation.
        let mut buf = Vec::new();
        {
            let mut bw = BitWriter::endian(&mut buf, BigEndian);
            write_ue(&mut bw, 0); // bit_depth_luma_minus8
            write_ue(&mut bw, 0); // bit_depth_chroma_minus8
            write_ue(&mut bw, 4); // log2_max_poc_lsb_minus4
            bw.write_bit(false).unwrap(); // sps_sub_layer_ordering_info_present_flag
            write_ue(&mut bw, 1); // max_dec_pic_buffering_minus1
            write_ue(&mut bw, 0); // max_num_reorder_pics
            write_ue(&mut bw, 0); // max_latency_increase_plus1
            for _ in 0..6 {
                write_ue(&mut bw, 0);
            }
            bw.write_bit(false).unwrap(); // scaling_list_enabled_flag
            bw.write::<2, u8>(0).unwrap(); // amp + sao
            bw.write_bit(false).unwrap(); // pcm_enabled_flag
            write_ue(&mut bw, 1_000_000); // out-of-spec num_short_term_ref_pic_sets (> 64!)
            bw.byte_align().unwrap();
        }
        let mut br = BitReader::endian(&buf[..], BigEndian);
        assert!(hevc_parse_to_vui_fps(&mut br, 0).is_none());

        // Overlong Exp-Golomb (>31 leading zeros) must return None instead of shifting/panicking
        let all_zeros = [0u8; 8];
        let mut br2 = BitReader::endian(&all_zeros[..], BigEndian);
        assert!(ue(&mut br2).is_none());

        // R16-P2-04: AVC SPS with width = (4096 + 1) * 16 = 65552 (> u16::MAX) must return None
        // rather than silently wrapping to 16 via `as u16`.
        let mut avc_buf = Vec::new();
        {
            let mut bw = BitWriter::endian(&mut avc_buf, BigEndian);
            bw.write::<8, u8>(66).unwrap(); // Baseline profile_idc
            bw.write::<16, u16>(0).unwrap(); // constraint flags + level_idc
            write_ue(&mut bw, 0); // seq_parameter_set_id
            write_ue(&mut bw, 0); // log2_max_frame_num_minus4
            write_ue(&mut bw, 0); // pic_order_cnt_type
            write_ue(&mut bw, 0); // log2_max_pic_order_cnt_lsb_minus4
            write_ue(&mut bw, 1); // max_num_ref_frames
            bw.write_bit(false).unwrap(); // gaps_in_frame_num_value_allowed_flag
            write_ue(&mut bw, 4096); // pic_width_in_mbs_minus1 -> width 65552 (> u16::MAX!)
            write_ue(&mut bw, 0); // pic_height_in_map_units_minus1
            bw.write_bit(true).unwrap(); // frame_mbs_only_flag
            bw.write_bit(false).unwrap(); // direct_8x8_inference_flag
            bw.write_bit(false).unwrap(); // frame_cropping_flag
            bw.write_bit(false).unwrap(); // vui_parameters_present_flag
            bw.byte_align().unwrap();
        }
        assert!(
            parse_avc_sps(&avc_buf).is_none(),
            "AVC SPS with width > u16::MAX must be rejected instead of wrapping"
        );

        // R17-P2-05: Progressive High 4:2:2 SPS (profile_idc=122, chroma_format_idc=2,
        // 1920x1088 coded with frame_crop_bottom_offset=8) must compute height = 1088 - 8*1 = 1080!
        let mut avc_422 = Vec::new();
        {
            let mut bw = BitWriter::endian(&mut avc_422, BigEndian);
            bw.write::<8, u8>(122).unwrap(); // High 4:2:2 profile_idc
            bw.write::<16, u16>(0).unwrap(); // constraint flags + level_idc
            write_ue(&mut bw, 0); // seq_parameter_set_id
            write_ue(&mut bw, 2); // chroma_format_idc = 2 (4:2:2)
            write_ue(&mut bw, 0); // bit_depth_luma_minus8
            write_ue(&mut bw, 0); // bit_depth_chroma_minus8
            bw.write_bit(false).unwrap(); // qpprime_y_zero_transform_bypass_flag
            bw.write_bit(false).unwrap(); // seq_scaling_matrix_present_flag
            write_ue(&mut bw, 0); // log2_max_frame_num_minus4
            write_ue(&mut bw, 0); // pic_order_cnt_type
            write_ue(&mut bw, 0); // log2_max_pic_order_cnt_lsb_minus4
            write_ue(&mut bw, 1); // max_num_ref_frames
            bw.write_bit(false).unwrap(); // gaps_in_frame_num_value_allowed_flag
            write_ue(&mut bw, 119); // pic_width_in_mbs_minus1 -> 120 * 16 = 1920
            write_ue(&mut bw, 67); // pic_height_in_map_units_minus1 -> 68 * 16 = 1088
            bw.write_bit(true).unwrap(); // frame_mbs_only_flag = 1 (progressive)
            bw.write_bit(false).unwrap(); // direct_8x8_inference_flag
            bw.write_bit(true).unwrap(); // frame_cropping_flag = 1
            write_ue(&mut bw, 0); // left
            write_ue(&mut bw, 0); // right
            write_ue(&mut bw, 0); // top
            write_ue(&mut bw, 8); // bottom -> 8 * CropUnitY(1) = 8 -> height 1080
            bw.write_bit(false).unwrap(); // vui_parameters_present_flag
            bw.byte_align().unwrap();
        }
        let info_422 = parse_avc_sps(&avc_422).expect("valid High 4:2:2 SPS");
        assert_eq!(info_422.width, 1920);
        assert_eq!(info_422.height, 1080, "Progressive 4:2:2 vertical crop unit must be 1");
        assert_eq!(info_422.chroma, "4:2:2");

        // R18-P2-10: High 4:2:2 SPS with seq_scaling_matrix_present_flag=1 and default matrix
        // (`delta_scale[0] = -8` -> `nextScale == 0`, stopping delta reads immediately) must parse!
        let mut avc_422_scale = Vec::new();
        {
            let mut bw = BitWriter::endian(&mut avc_422_scale, BigEndian);
            bw.write::<8, u8>(122).unwrap(); // High 4:2:2
            bw.write::<16, u16>(0).unwrap();
            write_ue(&mut bw, 0); // sps_id
            write_ue(&mut bw, 2); // chroma_format_idc = 2 (4:2:2)
            write_ue(&mut bw, 0);
            write_ue(&mut bw, 0);
            bw.write_bit(false).unwrap();
            bw.write_bit(true).unwrap(); // seq_scaling_matrix_present_flag = 1
            bw.write_bit(true).unwrap(); // list[0] present = 1
            // Signed Exp-Golomb for -8: code_num = 2 * 8 = 16
            write_ue(&mut bw, 16); // delta_scale[0] = -8 -> nextScale = 0 (default matrix, NO more deltas!)
            for _ in 1..8 {
                bw.write_bit(false).unwrap(); // remaining 7 lists absent
            }
            write_ue(&mut bw, 0);
            write_ue(&mut bw, 0);
            write_ue(&mut bw, 0);
            write_ue(&mut bw, 1);
            bw.write_bit(false).unwrap();
            write_ue(&mut bw, 119); // 1920
            write_ue(&mut bw, 67); // 1088
            bw.write_bit(true).unwrap();
            bw.write_bit(false).unwrap();
            bw.write_bit(true).unwrap();
            write_ue(&mut bw, 0);
            write_ue(&mut bw, 0);
            write_ue(&mut bw, 0);
            write_ue(&mut bw, 8);
            bw.write_bit(false).unwrap();
            bw.byte_align().unwrap();
        }
        let info_scale = parse_avc_sps(&avc_422_scale).expect("default scaling list SPS must parse");
        assert_eq!((info_scale.width, info_scale.height), (1920, 1080));

        // R21-P2-17: Progressive AVC SPS with Extended_SAR 1:1 (32 bits) + video_signal_type
        // (4 bits) + timing (num_units_in_tick=1, time_scale=50 -> 25 fps) must parse 25.0 fps!
        let mut avc_vui = Vec::new();
        {
            let mut bw = BitWriter::endian(&mut avc_vui, BigEndian);
            bw.write::<8, u8>(66).unwrap();
            bw.write::<16, u16>(0).unwrap();
            write_ue(&mut bw, 0);
            write_ue(&mut bw, 0);
            write_ue(&mut bw, 0);
            write_ue(&mut bw, 0);
            write_ue(&mut bw, 1);
            bw.write_bit(false).unwrap();
            write_ue(&mut bw, 79); // 1280
            write_ue(&mut bw, 44); // 720
            bw.write_bit(true).unwrap(); // frame_mbs_only_flag
            bw.write_bit(false).unwrap();
            bw.write_bit(false).unwrap(); // no crop
            bw.write_bit(true).unwrap(); // vui_parameters_present_flag = 1
            bw.write_bit(true).unwrap(); // aspect_ratio_info_present_flag = 1
            bw.write::<8, u8>(255).unwrap(); // Extended_SAR
            bw.write::<16, u16>(1).unwrap(); // sar_width = 1
            bw.write::<16, u16>(1).unwrap(); // sar_height = 1
            bw.write_bit(false).unwrap(); // overscan_info_present_flag = 0
            bw.write_bit(true).unwrap(); // video_signal_type_present_flag = 1
            bw.write::<3, u8>(5).unwrap(); // video_format
            bw.write_bit(false).unwrap(); // video_full_range_flag
            bw.write_bit(false).unwrap(); // colour_description_present_flag = 0
            bw.write_bit(false).unwrap(); // chroma_loc_info_present_flag = 0
            bw.write_bit(true).unwrap(); // timing_info_present_flag = 1
            bw.write::<32, u32>(1).unwrap(); // num_units_in_tick = 1
            bw.write::<32, u32>(50).unwrap(); // time_scale = 50 -> 50 / (2 * 1) = 25 fps
            bw.write_bit(true).unwrap(); // fixed_frame_rate_flag
            bw.byte_align().unwrap();
        }
        let info_vui = parse_avc_sps(&avc_vui).expect("valid AVC VUI SPS");
        assert_eq!((info_vui.width, info_vui.height), (1280, 720));
        assert!(
            (info_vui.fps - 25.0).abs() < 0.01,
            "AVC VUI with Extended_SAR + video_signal_type must decode 25 fps (R21-P2-17), got {}",
            info_vui.fps
        );

        // R21-P2-18: HEVC SPS split across two TS packets MUST return None on truncated Packet 1
        // and return complete dimensions + VUI fps once Packet 2 completes the SPS!
        let mut hevc_full = Vec::new();
        {
            let mut bw = BitWriter::endian(&mut hevc_full, BigEndian);
            bw.write::<4, u8>(0).unwrap(); // vps_id
            bw.write::<3, u8>(0).unwrap(); // max_sub_layers_minus1 = 0
            bw.write_bit(true).unwrap();   // temporal_id_nesting
            for _ in 0..11 { bw.write::<8, u8>(0).unwrap(); } // 88 bits general profile
            bw.write::<8, u8>(120).unwrap(); // general_level_idc
            write_ue(&mut bw, 0); // sps_id
            write_ue(&mut bw, 1); // chroma 4:2:0
            write_ue(&mut bw, 1920);
            write_ue(&mut bw, 1080);
            bw.write_bit(false).unwrap(); // conformance_window_flag = 0
            // Split point for Packet 1 vs Packet 2 lies right here!
            write_ue(&mut bw, 0); // bit_depth_luma_minus8
            write_ue(&mut bw, 0); // bit_depth_chroma_minus8
            write_ue(&mut bw, 4); // log2_max_poc_lsb_minus4
            bw.write_bit(false).unwrap(); // sub_layer_ordering
            write_ue(&mut bw, 1);
            write_ue(&mut bw, 0);
            write_ue(&mut bw, 0);
            for _ in 0..6 { write_ue(&mut bw, 0); }
            bw.write_bit(false).unwrap(); // scaling_list
            bw.write::<2, u8>(0).unwrap(); // amp + sao
            bw.write_bit(false).unwrap(); // pcm
            write_ue(&mut bw, 0); // num_st_rps = 0
            bw.write_bit(false).unwrap(); // long_term_ref_pics
            bw.write::<2, u8>(0).unwrap(); // temporal_mvp + strong_intra
            bw.write_bit(true).unwrap(); // vui_parameters_present_flag = 1
            bw.write_bit(false).unwrap(); // aspect_ratio
            bw.write_bit(false).unwrap(); // overscan
            bw.write_bit(false).unwrap(); // video_signal_type
            bw.write_bit(false).unwrap(); // chroma_loc
            bw.write::<3, u8>(0).unwrap(); // neutral + field_seq + frame_field
            bw.write_bit(false).unwrap(); // default_display_window
            bw.write_bit(true).unwrap(); // vui_timing_info_present_flag = 1
            bw.write::<32, u32>(1).unwrap(); // num_units_in_tick = 1
            bw.write::<32, u32>(25).unwrap(); // time_scale = 25 -> 25 fps
            bw.write_bit(false).unwrap(); // vui_poc_proportional_to_timing_flag = 0
            bw.byte_align().unwrap();
        }
        // Truncated prefix (just past conformance_window_flag) MUST NOT prematurely commit fps=0.0!
        assert!(
            parse_hevc_sps(&hevc_full[..18]).is_none(),
            "Truncated Packet-1 HEVC SPS must return None so rolling window waits for VUI timing (R21-P2-18)"
        );
        let hevc_info = parse_hevc_sps(&hevc_full).expect("complete HEVC SPS");
        assert_eq!((hevc_info.width, hevc_info.height), (1920, 1080));
        assert!(
            (hevc_info.fps - 25.0).abs() < 0.01,
            "Complete HEVC SPS must commit 25.0 fps (R21-P2-18), got {}",
            hevc_info.fps
        );

        // R22-P2-18: HEVC SPS with `vui_poc_proportional_to_timing_flag=1`,
        // `vui_num_ticks_poc_diff_one_minus1=1`, `num_units_in_tick=1`, `time_scale=50`
        // must divide by `(1 * (1 + 1)) = 2` -> `25.0 fps` (not 50 fps)!
        let mut hevc_prop = Vec::new();
        {
            let mut bw = BitWriter::endian(&mut hevc_prop, BigEndian);
            bw.write::<4, u8>(0).unwrap();
            bw.write::<3, u8>(0).unwrap();
            bw.write_bit(true).unwrap();
            for _ in 0..11 { bw.write::<8, u8>(0).unwrap(); }
            bw.write::<8, u8>(120).unwrap();
            write_ue(&mut bw, 0);
            write_ue(&mut bw, 1);
            write_ue(&mut bw, 1920);
            write_ue(&mut bw, 1080);
            bw.write_bit(false).unwrap();
            write_ue(&mut bw, 0);
            write_ue(&mut bw, 0);
            write_ue(&mut bw, 4);
            bw.write_bit(false).unwrap();
            write_ue(&mut bw, 1);
            write_ue(&mut bw, 0);
            write_ue(&mut bw, 0);
            for _ in 0..6 { write_ue(&mut bw, 0); }
            bw.write_bit(false).unwrap();
            bw.write::<2, u8>(0).unwrap();
            bw.write_bit(false).unwrap();
            write_ue(&mut bw, 0);
            bw.write_bit(false).unwrap();
            bw.write::<2, u8>(0).unwrap();
            bw.write_bit(true).unwrap();
            bw.write_bit(false).unwrap();
            bw.write_bit(false).unwrap();
            bw.write_bit(false).unwrap();
            bw.write_bit(false).unwrap();
            bw.write::<3, u8>(0).unwrap();
            bw.write_bit(false).unwrap();
            bw.write_bit(true).unwrap();
            bw.write::<32, u32>(1).unwrap();  // num_units_in_tick = 1
            bw.write::<32, u32>(50).unwrap(); // time_scale = 50
            bw.write_bit(true).unwrap();      // vui_poc_proportional_to_timing_flag = 1
            write_ue(&mut bw, 1);             // vui_num_ticks_poc_diff_one_minus1 = 1 -> 2 ticks/pic -> 25 fps!
            bw.byte_align().unwrap();
        }
        // Escape RBSP -> EBSP (insert 0x03 emulation prevention byte after `00 00` before `00..=03`)
        let mut hevc_prop_ebsp = Vec::with_capacity(hevc_prop.len() + 8);
        let mut zeros = 0usize;
        for &b in &hevc_prop {
            if zeros >= 2 && b <= 0x03 {
                hevc_prop_ebsp.push(0x03);
                zeros = 0;
            }
            hevc_prop_ebsp.push(b);
            if b == 0x00 {
                zeros += 1;
            } else {
                zeros = 0;
            }
        }
        let prop_info = parse_hevc_sps(&hevc_prop_ebsp).expect("HEVC proportional timing SPS");
        assert!(
            (prop_info.fps - 25.0).abs() < 0.01,
            "HEVC proportional timing 50/(1*2) must report 25.0 fps (R22-P2-18), got {}",
            prop_info.fps
        );
    }
}