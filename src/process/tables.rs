// ISO 14496-12 table parsers used by the decrypt planner and the sanitizer:
// tfhd/tfdt defaults, senc IVs, trun sample sizes, the trun rewrite, and the
// sidx patcher. Every reader is bounds-checked against its own box.

use crate::boxes::Box;

use super::crypt::MAX_SAMPLES;

pub(super) fn parse_tfhd(data: &[u8], start: usize, end: usize) -> Option<u32> {
    if start + 8 > end { return None; }
    let flags: u32 = u32::from_be_bytes(data[start..start + 4].try_into().ok()?) & 0xFFFFFF;
    let mut pos: usize = start + 8; // version/flags + track_ID
    if flags & 0x1 != 0 { pos += 8; }  // base_data_offset
    if flags & 0x2 != 0 { pos += 4; }  // sample_description_index
    if flags & 0x8 != 0 { pos += 4; }  // default_sample_duration
    if flags & 0x10 == 0 || pos + 4 > end { return None; }
    Some(u32::from_be_bytes(data[pos..pos + 4].try_into().ok()?))
}

// IVs from senc plus whether real subsample entries exist (flags 0x2 with a
// non-empty per-entry table): subsample ranges are parsed for IV alignment
// only — bounded by the box end, never the file
pub(super) fn parse_senc(data: &[u8], start: usize, end: usize) -> Option<(Vec<[u8; 16]>, bool)> {
    if start + 8 > end { return None; }
    let flags: u32 = u32::from_be_bytes(data[start..start + 4].try_into().ok()?) & 0xFFFFFF;
    let count: usize = u32::from_be_bytes(data[start + 4..start + 8].try_into().ok()?) as usize;
    if count > (end - start - 8) / 8 { return None; } // hostile count bound
    let mut pos: usize = start + 8;
    let mut ivs: Vec<[u8; 16]> = Vec::with_capacity(count);
    let mut subsampled: bool = false;
    for _ in 0..count {
        if pos + 8 > end { return None; }
        let mut iv: [u8; 16] = [0u8; 16];
        iv[..8].copy_from_slice(&data[pos..pos + 8]);
        pos += 8;
        if flags & 0x2 != 0 {
            if pos + 2 > end { return None; }
            let sub: usize = u16::from_be_bytes(data[pos..pos + 2].try_into().ok()?) as usize;
            if sub > 0 { subsampled = true; }
            pos += 2 + sub * 6;
        }
        ivs.push(iv);
    }
    Some((ivs, subsampled))
}

pub(super) fn parse_trun_sizes(data: &[u8], start: usize, end: usize, default: Option<u32>) -> Vec<u32> {
    if start + 8 > end { return Vec::new(); }
    let flags: u32 = u32::from_be_bytes(data[start..start + 4].try_into().unwrap()) & 0xFFFFFF;
    let count: usize = u32::from_be_bytes(data[start + 4..start + 8].try_into().unwrap()) as usize;
    let mut pos: usize = start + 8;
    if flags & 0x1 != 0 { pos += 4; }  // data_offset
    if flags & 0x4 != 0 { pos += 4; }  // first_sample_flags
    let stride: usize =
        (if flags & 0x100 != 0 { 4 } else { 0 }) +
        (if flags & 0x200 != 0 { 4 } else { 0 }) +
        (if flags & 0x400 != 0 { 4 } else { 0 }) +
        (if flags & 0x800 != 0 { 4 } else { 0 });
    let size_off: usize = if flags & 0x100 != 0 { 4usize } else { 0 };
    // hostile count bound: an entry table cannot exceed the box; a default
    // fill cannot exceed a quarter of the file (one u32 size each) nor the
    // per-fragment sample cap
    let count: usize = if flags & 0x200 != 0 && stride != 0 {
        count.min(end.saturating_sub(pos) / stride) // pos may sit past end on hostile flags
    } else {
        count.min(data.len() / 4).min(MAX_SAMPLES)
    };
    if flags & 0x200 == 0 || stride == 0 {
        return vec![default.unwrap_or(0); count];
    }
    (0..count).map(|i| {
        let base: usize = pos + i * stride + size_off;
        if base + 4 > end { return 0; }
        u32::from_be_bytes(data[base..base + 4].try_into().unwrap())
    }).collect()
}

pub(super) fn patch_trun(data: &[u8], start: usize, end: usize, removed: i64) -> Vec<u8> {
    let mut out: Vec<u8> = data[start..end].to_vec();
    if out.len() >= 12 {
        let flags: u32 = u32::from_be_bytes(out[0..4].try_into().unwrap()) & 0xFFFFFF;
        if flags & 0x1 != 0 {
            let orig: i64 = i32::from_be_bytes(out[8..12].try_into().unwrap()) as i64;
            out[8..12].copy_from_slice(&((orig - removed) as i32).to_be_bytes());
        }
    }
    out
}

// output offsets of each sidx referenced_size word, patched in place later
pub(super) fn sidx_words(data: &[u8], b: &Box, out_base: usize) -> Vec<usize> {
    let start: usize = b.content_start;
    if start + 4 > b.end { return Vec::new(); }
    let time_len: usize = if data[start] == 0 { 8usize } else { 16 }; // covers EPT + first_offset together
    let entries: usize = 4 + 4 + 4 + time_len + 2 + 2;
    if start + entries > b.end { return Vec::new(); } // count word — the v1 header is longer than v0
    let count: usize = u16::from_be_bytes(data[start + entries - 2..start + entries].try_into().unwrap()) as usize;
    if start + entries + count * 12 > b.end { return Vec::new(); }
    (0..count).map(|k| out_base + (start - b.start) + entries + k * 12).collect()
}

// referenced_size words shrink by each fragment's rebuild delta; out-of-range
// or non-shrinking entries are left untouched
pub(super) fn patch_sidx(out: &mut [u8], deltas: &[i64], patches: &[(usize, Vec<usize>)]) {
    for (frag_base, words) in patches {
        for (k, &off) in words.iter().enumerate() {
            let fi: usize = frag_base + k;
            if fi >= deltas.len() || deltas[fi] <= 0 || off + 4 > out.len() { continue; }
            let d: u32 = (deltas[fi] as u64).min(0x7FFF_FFFF) as u32;
            let word: u32 = u32::from_be_bytes(out[off..off + 4].try_into().unwrap());
            let new: u32 = (word & 0x7FFF_FFFF).saturating_sub(d);
            out[off..off + 4].copy_from_slice(&((word & 0x8000_0000) | (new & 0x7FFF_FFFF)).to_be_bytes());
        }
    }
}

#[cfg(test)]
#[path = "tables_tests.rs"]
mod tables_tests;
