//! Common parsing utilities

use bitstream_io::{BitRead, BitReader, BigEndian};

/// Bounded unsigned Exp-Golomb decoder (at most 31 leading zero bits to prevent u32 shift overflow, R14-P1-04)
pub fn ue<R: std::io::Read>(br: &mut BitReader<R, BigEndian>) -> Option<u32> {
    let mut zeros = 0u32;
    while br.read::<1, u8>().ok()? == 0 {
        zeros += 1;
        if zeros > 31 {
            return None;
        }
    }
    if zeros == 31 {
        let suffix = br.read_var::<u32>(31).ok()?;
        // 2^31 - 1 + suffix; reject overflow above u32::MAX
        return (1u32 << 31).checked_add(suffix)?.checked_sub(1);
    }
    let suffix = if zeros > 0 {
        br.read_var::<u32>(zeros).ok()?
    } else {
        0
    };
    Some(((1u32 << zeros) | suffix) - 1)
}

/// Signed Exp-Golomb decoder
pub fn se<R: std::io::Read>(br: &mut BitReader<R, BigEndian>) -> Option<i32> {
    let k = ue(br)?;
    if k == 0 {
        return Some(0);
    }
    let mag = k.div_ceil(2);
    if k & 1 == 1 {
        i32::try_from(mag).ok()
    } else {
        i32::try_from(mag).ok().and_then(|v| v.checked_neg())
    }
}

/// Remove emulation prevention bytes (0x000003)
pub fn remove_emulation_prevention(data: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        if i + 2 < data.len() && data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 3 {
            v.push(0);
            v.push(0);
            i += 3;
        } else {
            v.push(data[i]);
            i += 1;
        }
    }
    v
}

/// Remove emulation prevention bytes (alternative implementation)
pub fn remove_ep(data: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        if i + 2 < data.len() && data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 3 {
            v.extend_from_slice(&data[i..i + 2]);
            i += 3;
        } else {
            v.push(data[i]);
            i += 1;
        }
    }
    v
}