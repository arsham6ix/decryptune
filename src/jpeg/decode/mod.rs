// JPEG decoder driver: the marker loop (SOF/DHT/DQT/SOS/EOI), frame and scan
// setup, and the IDCT-then-resample finish. The entropy primitives live in
// parse.rs, the transforms in idct.rs, scans in scan.rs, resampling in
// upsample.rs.

mod idct;
mod parse;
mod scan;
pub(in crate::jpeg) mod upsample;

use super::ZIGZAG;
use crate::Err;

use idct::idct_block;
use parse::{extend, BitReader, Component, HuffTable};
use scan::{ac_first, ac_refine, dc_first, dc_refine};
use upsample::{crop, upsample};

// hostile SOF dimensions can demand multi-GB coefficient buffers before any
// entropy byte is read — covers are downscaled to 1000px anyway, so 64MP
// (8192²) is far beyond anything legitimate; at the old 256MP cap a ~1MB
// hostile JPEG forced ~1GB of buffers and seconds of IDCT
pub(super) const MAX_PIXELS: usize = 67_108_864; // 64 megapixels

fn read_be16(d: &[u8], pos: usize) -> Result<usize, Err> {
    if pos + 2 > d.len() { return Err(Err::BadCover); }
    Ok(u16::from_be_bytes([d[pos], d[pos + 1]]) as usize)
}

/// Decode a JPEG to (width, height, channels, pixels), channels ∈ {1, 3}.
pub(crate) fn decode(raw: &[u8]) -> Result<(usize, usize, usize, Vec<u8>), Err> {
    if raw.len() < 4 || raw[0..2] != [0xFF, 0xD8] { return Err(Err::BadCover); }
    let (mut pos, mut w, mut h): (usize, usize, usize) = (2, 0, 0);
    let (mut comps, mut qt): (Vec<Component>, [[u16; 64]; 4]) = (Vec::new(), [[0; 64]; 4]);
    let (mut dcs, mut acs): ([Option<HuffTable>; 4], [Option<HuffTable>; 4]) = ([None, None, None, None], [None, None, None, None]);
    let mut dri: usize = 0;
    let (mut hmax, mut vmax): (usize, usize) = (0, 0);
    let mut scans_done: usize = 0;

    'file: loop {
        // ---- header markers up to SOS ----
        let (scan, ss, se, ah, al): (Vec<usize>, usize, usize, usize, usize) = loop {
            if pos + 2 > raw.len() || raw[pos] != 0xFF { return Err(Err::BadCover); }
            let m: u8 = raw[pos + 1];
            pos += 2;
            match m {
                0xC0..=0xC2 => { // SOF0/1 sequential, SOF2 progressive
                    let seg: usize = read_be16(raw, pos)?;
                    if seg < 8 || pos + seg > raw.len() || raw[pos + 2] != 8 { return Err(Err::BadCover); }
                    h = u16::from_be_bytes([raw[pos + 3], raw[pos + 4]]) as usize;
                    w = u16::from_be_bytes([raw[pos + 5], raw[pos + 6]]) as usize;
                    let nc: usize = raw[pos + 7] as usize;
                    if w == 0 || h == 0 || w * h > MAX_PIXELS || (nc != 1 && nc != 3) || seg != 8 + nc * 3 { return Err(Err::BadCover); }
                    comps.clear();
                    for c in 0..nc {
                        let b: usize = pos + 8 + c * 3;
                        // a zero sampling factor is invalid (T.81 allows 1..=4)
                        // and would divide by zero later: `hmax / hs` in upsample
                        // picks the resampler. Only hmax/vmax were checked, so a
                        // component below the maximum slipped through.
                        let (ch, cv): (usize, usize) = ((raw[b + 1] >> 4) as usize, (raw[b + 1] & 0xF) as usize);
                        if ch == 0 || cv == 0 { return Err(Err::BadCover); }
                        comps.push(Component {
                            id      : raw[b],
                            h       : ch,
                            v       : cv,
                            tq      : (raw[b + 2] & 3) as usize,
                            dc_sel  : 0,
                            ac_sel  : 0,
                            dc_pred : 0,
                            blocks_x: 0,
                            blocks_y: 0,
                            tile_x  : 0,
                            tile_y  : 0,
                            coefs   : Vec::new(),
                            plane   : Vec::new(),
                            plane_w : 0,
                            plane_h : 0
                        });
                    }
                    hmax = comps.iter().map(|c| c.h).max().unwrap_or(0);
                    vmax = comps.iter().map(|c| c.v).max().unwrap_or(0);
                    if hmax == 0 || vmax == 0 || hmax > 4 || vmax > 4 { return Err(Err::BadCover); }
                    // block grid is padded to whole MCUs (interleaved scans write
                    // edge blocks of partial MCUs); non-interleaved scans stop at
                    // the frame tiles instead
                    let (mx, my): (usize, usize) = (w.div_ceil(hmax * 8), h.div_ceil(vmax * 8));
                    for c in &mut comps {
                        c.blocks_x = mx * c.h;
                        c.blocks_y = my * c.v;
                        c.tile_x = (w * c.h).div_ceil(hmax).div_ceil(8);
                        c.tile_y = (h * c.v).div_ceil(vmax).div_ceil(8);
                        c.coefs = vec![0i16; c.blocks_x * c.blocks_y * 64];
                    }
                    pos += seg;
                }
                0xC3 | 0xC5..=0xCF => return Err(Err::BadCover), // lossless / arithmetic
                0xC4 => { // DHT
                    let seg: usize = read_be16(raw, pos)?;
                    if pos + seg > raw.len() { return Err(Err::BadCover); }
                    let mut p: usize = pos + 2;
                    while p + 17 <= pos + seg {
                        let (tc, th): (usize, usize) = ((raw[p] >> 4) as usize, (raw[p] & 0xF) as usize);
                        if tc > 1 || th > 3 { return Err(Err::BadCover); }
                        let mut counts: [u8; 17] = [0; 17];
                        counts[1..].copy_from_slice(&raw[p + 1..p + 17]);
                        let total: usize = counts[1..].iter().map(|&c| c as usize).sum();
                        if p + 17 + total > pos + seg { return Err(Err::BadCover); }
                        // a DC symbol is a magnitude category (0..=15): anything
                        // larger would underflow the bit reader's bit count
                        if tc == 0 && raw[p + 17..p + 17 + total].iter().any(|&s| s > 15) {
                            return Err(Err::BadCover);
                        }
                        let table: HuffTable = HuffTable::build(&counts, raw[p + 17..p + 17 + total].to_vec())?;
                        if tc == 0 { dcs[th] = Some(table); } else { acs[th] = Some(table); }
                        p += 17 + total;
                    }
                    pos += seg;
                }
                0xDB => { // DQT
                    let seg: usize = read_be16(raw, pos)?;
                    if pos + seg > raw.len() { return Err(Err::BadCover); }
                    let mut p: usize = pos + 2;
                    while p < pos + seg {
                        let (pq, tq): (usize, usize) = ((raw[p] >> 4) as usize, (raw[p] & 0xF) as usize);
                        if pq > 1 || tq > 3 { return Err(Err::BadCover); }
                        for i in 0..64 {
                            qt[tq][ZIGZAG[i]] = if pq == 1 {
                                if p + 3 + i * 2 >= pos + seg { return Err(Err::BadCover); }
                                u16::from_be_bytes([raw[p + 2 + i * 2], raw[p + 3 + i * 2]])
                            } else {
                                if p + 1 + i >= pos + seg { return Err(Err::BadCover); }
                                raw[p + 1 + i] as u16
                            };
                        }
                        p += 1 + 64 * (pq + 1);
                    }
                    pos += seg;
                }
                0xDD => { // DRI
                    if read_be16(raw, pos)? != 4 { return Err(Err::BadCover); }
                    dri = read_be16(raw, pos + 2)?;
                    pos += 4;
                }
                0xDA => { // SOS
                    let seg: usize = read_be16(raw, pos)?;
                    if pos + seg > raw.len() { return Err(Err::BadCover); }
                    let ns: usize = raw[pos + 2] as usize;
                    if seg != 6 + ns * 2 || ns > comps.len() { return Err(Err::BadCover); }
                    let mut scan: Vec<usize> = Vec::with_capacity(ns);
                    for i in 0..ns {
                        let (id, sels): (u8, u8) = (raw[pos + 3 + i * 2], raw[pos + 4 + i * 2]);
                        let ci: usize = comps.iter().position(|c| c.id == id).ok_or(Err::BadCover)?;
                        comps[ci].dc_sel = (sels >> 4) as usize;
                        comps[ci].ac_sel = (sels & 0xF) as usize;
                        scan.push(ci);
                    }
                    let s: usize = pos + 3 + ns * 2;
                    let (ss, se, ah, al): (usize, usize, usize, usize) =
                        (raw[s] as usize, raw[s + 1] as usize, (raw[s + 2] >> 4) as usize, (raw[s + 2] & 0xF) as usize);
                    if ss > 63 || se > 63 || ah > 13 || al > 13 || ss > se { return Err(Err::BadCover); }
                    pos += seg;
                    break (scan, ss, se, ah, al);
                }
                0xD9 => { // EOI
                    if scans_done == 0 { return Err(Err::BadCover); }
                    break 'file;
                }
                _    => pos += read_be16(raw, pos)? // APPn/COM/… — skip by declared length
            }
        };

        pos = run_scan(raw, pos, &mut comps, &dcs, &acs, &scan, ss, se, ah, al, dri, w, h, hmax, vmax)?;
        scans_done += 1;
    }

    // ---- IDCT every block, then upsample and color-convert ----
    for c in &mut comps {
        c.plane_w = c.blocks_x * 8;
        c.plane_h = c.blocks_y * 8;
        c.plane = vec![0u8; c.plane_w * c.plane_h];
        for row in 0..c.blocks_y {
            for col in 0..c.blocks_x {
                let b: usize = (row * c.blocks_x + col) * 64;
                let mut px: [u8; 64] = [0; 64];
                idct_block(&c.coefs[b..b + 64], &qt[c.tq], &mut px);
                let d: usize = (row * 8) * c.plane_w + col * 8; // pixel row of the block's top edge
                for r in 0..8 {
                    c.plane[d + r * c.plane_w..d + r * c.plane_w + 8].copy_from_slice(&px[r * 8..r * 8 + 8]);
                }
            }
        }
    }

    if comps.len() == 1 {
        return Ok((w, h, 1, crop(&comps[0].plane, comps[0].plane_w, w, h)));
    }
    // JFIF frame order: Y, Cb, Cr (progressive scans cover comps one at a time)
    let y: Vec<u8> = upsample(&comps[0].plane, comps[0].plane_w, comps[0].plane_h, comps[0].h, comps[0].v, hmax, vmax, w, h).ok_or(Err::BadCover)?;
    let cb: Vec<u8> = upsample(&comps[1].plane, comps[1].plane_w, comps[1].plane_h, comps[1].h, comps[1].v, hmax, vmax, w, h).ok_or(Err::BadCover)?;
    let cr: Vec<u8> = upsample(&comps[2].plane, comps[2].plane_w, comps[2].plane_h, comps[2].h, comps[2].v, hmax, vmax, w, h).ok_or(Err::BadCover)?;
    let mut rgb: Vec<u8> = vec![0u8; w * h * 3];
    for i in 0..w * h {
        let (l, b, r): (f32, f32, f32) = (y[i] as f32, cb[i] as f32 - 128.0, cr[i] as f32 - 128.0);
        rgb[i * 3]     = (l + 1.402 * r).clamp(0.0, 255.0) as u8;
        rgb[i * 3 + 1] = (l - 0.344136 * b - 0.714136 * r).clamp(0.0, 255.0) as u8;
        rgb[i * 3 + 2] = (l + 1.772 * b).clamp(0.0, 255.0) as u8;
    }
    Ok((w, h, 3, rgb))
}

// one SOS payload: decode every block of every unit, honoring restart intervals
#[allow(clippy::too_many_arguments)]
fn run_scan(raw: &[u8], pos: usize, comps: &mut [Component], dcs: &[Option<HuffTable>; 4], acs: &[Option<HuffTable>; 4],
            scan: &[usize], ss: usize, se: usize, ah: usize, al: usize, dri: usize, w: usize, h: usize,
            hmax: usize, vmax: usize) -> Result<usize, Err> {
    let interleaved: bool = scan.len() > 1;
    let (ux_n, uy_n): (usize, usize) = if interleaved {
        (w.div_ceil(hmax * 8), h.div_ceil(vmax * 8))
    } else {
        (comps[scan[0]].tile_x, comps[scan[0]].tile_y)
    };
    for &ci in scan { comps[ci].dc_pred = 0; } // predictors reset at every scan
    let mut br: BitReader<'_> = BitReader { data: raw, pos, bits: 0, nbits: 0 };
    let (mut rst, mut unit, mut eobrun): (u8, usize, u32) = (0, 0, 0);
    for uy in 0..uy_n {
        for ux in 0..ux_n {
            if dri > 0 && unit > 0 && unit % dri == 0 {
                br.take_restart(rst)?;
                rst = (rst + 1) & 7;
                for &ci in scan { comps[ci].dc_pred = 0; }
            }
            for &ci in scan {
                let (bh, bv, dsel, asel): (usize, usize, usize, usize) =
                    (comps[ci].h, comps[ci].v, comps[ci].dc_sel, comps[ci].ac_sel);
                let blocks: Vec<(usize, usize)> = if interleaved {
                    (0..bv).flat_map(|by| (0..bh).map(move |bx| (ux * bh + bx, uy * bv + by))).collect()
                } else {
                    vec![(ux, uy)]
                };
                for (col, row) in blocks {
                    if ss == 0 && se == 0 { // DC-only scan
                        if ah == 0 {
                            let dc: &HuffTable = dcs[dsel].as_ref().ok_or(Err::BadCover)?;
                            dc_first(&mut comps[ci], &mut br, dc, al, col, row)?;
                        } else {
                            dc_refine(&mut comps[ci], &mut br, al, col, row)?;
                        }
                    } else if ah == 0 && ss == 0 && se == 63 { // full sequential scan
                        let dc: &HuffTable = dcs[dsel].as_ref().ok_or(Err::BadCover)?;
                        let ac: &HuffTable = acs[asel].as_ref().ok_or(Err::BadCover)?;
                        let t: u8 = dc.decode(&mut br)?;
                        let diff: i32 = extend(br.receive(t as u32)?, t as u32);
                        comps[ci].dc_pred += diff;
                        let pred: i16 = comps[ci].dc_pred as i16;
                        let coef: &mut [i16] = comps[ci].block(col, row);
                        coef[0] = pred;
                        let mut k: usize = 1;
                        while k < 64 {
                            let rs: u8 = ac.decode(&mut br)?;
                            let (r, s): (usize, i32) = ((rs >> 4) as usize, (rs & 0xF) as i32);
                            if s == 0 {
                                if r == 15 { k += 16; continue; }
                                break;
                            }
                            k += r;
                            if k > 63 { return Err(Err::BadCover); }
                            coef[ZIGZAG[k]] = extend(br.receive(s as u32)?, s as u32) as i16;
                            k += 1;
                        }
                    } else if ss > 0 { // progressive AC band
                        let ac: &HuffTable = acs[asel].as_ref().ok_or(Err::BadCover)?;
                        let coef: &mut [i16] = comps[ci].block(col, row);
                        if ah == 0 { ac_first(coef, &mut br, ac, ss, se, al, &mut eobrun)?; }
                        else { ac_refine(coef, &mut br, ac, ss, se, al, &mut eobrun)?; }
                    } else {
                        return Err(Err::BadCover); // partial DC band — not a legal scan
                    }
                }
            }
            unit += 1;
        }
    }
    Ok(br.pos) // next marker follows the entropy stream
}

// top-left w×h of a padded plane
