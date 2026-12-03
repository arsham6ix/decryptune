// Coefficient scans: DC/AC first and refinement passes for sequential and
// progressive frames, including EOB runs and successive approximation.

use crate::Err;

use super::super::ZIGZAG;
use super::parse::{extend, BitReader, Component, HuffTable};

pub(super) fn dc_first(comp: &mut Component, br: &mut BitReader<'_>, dc: &HuffTable, al: usize, col: usize, row: usize) -> Result<(), Err> {
    let t: u8 = dc.decode(br)?;
    comp.dc_pred += extend(br.receive(t as u32)?, t as u32);
    comp.block(col, row)[0] = (comp.dc_pred << al).clamp(-32768, 32767) as i16;
    Ok(())
}

pub(super) fn dc_refine(comp: &mut Component, br: &mut BitReader<'_>, al: usize, col: usize, row: usize) -> Result<(), Err> {
    let b: &mut [i16] = comp.block(col, row);
    b[0] |= (br.bit()? as i16) << al;
    Ok(())
}

pub(super) fn ac_first(coef: &mut [i16], br: &mut BitReader<'_>, ac: &HuffTable, ss: usize, se: usize, al: usize, eobrun: &mut u32) -> Result<(), Err> {
    if *eobrun > 0 { // inside an EOB run — this block reads nothing
        *eobrun -= 1;
        return Ok(());
    }
    let mut k: usize = ss;
    while k <= se {
        let rs: u8 = ac.decode(br)?;
        let (r, s): (usize, i32) = ((rs >> 4) as usize, (rs & 0xF) as i32);
        if s == 0 {
            if r == 15 { k += 16; continue; } // ZRL — next loop pass adds the 16th
            *eobrun = br.receive(r as u32)? as u32 + (1 << r) - 1; // current band consumed now
            break;
        }
        k += r;
        if k > se { return Err(Err::BadCover); }
        coef[ZIGZAG[k]] = (extend(br.receive(s as u32)?, s as u32) << al).clamp(i16::MIN as i32, i16::MAX as i32) as i16;
        k += 1;
    }
    Ok(())
}

// refine one existing coefficient (correction bit may bump ±1<<al)
fn refine_coef(coef: &mut i16, br: &mut BitReader<'_>, plus: i16) -> Result<(), Err> {
    if *coef != 0 && br.bit()? == 1 && *coef & plus == 0 {
        *coef += if *coef > 0 { plus } else { -plus };
    }
    Ok(())
}

pub(super) fn ac_refine(comp_coef: &mut [i16], br: &mut BitReader<'_>, ac: &HuffTable, ss: usize, se: usize, al: usize, eobrun: &mut u32) -> Result<(), Err> {
    let plus: i16 = 1 << al;
    if *eobrun > 0 { // tail of a run — only existing coefficients get refined
        for k in ss..=se { refine_coef(&mut comp_coef[ZIGZAG[k]], br, plus)?; }
        *eobrun -= 1;
        return Ok(());
    }
    let mut k: usize = ss;
    while k <= se {
        let rs: u8 = ac.decode(br)?;
        let (mut r, s): (usize, i32) = ((rs >> 4) as usize, (rs & 0xF) as i32);
        if s != 0 {
            if s != 1 { return Err(Err::BadCover); } // refined magnitudes are fixed at ±1<<al
            let v: i16 = if br.bit()? == 1 { plus } else { -plus };
            // advance over nonzeros (correction bits) and r zeros, landing on
            // the target zero — libjpeg's `if (--r < 0) break`
            while k <= se {
                let p: usize = ZIGZAG[k];
                if comp_coef[p] != 0 {
                    refine_coef(&mut comp_coef[p], br, plus)?;
                } else {
                    if r == 0 { break; }
                    r -= 1;
                }
                k += 1;
            }
            if k > se { return Err(Err::BadCover); }
            comp_coef[ZIGZAG[k]] = v;
            k += 1;
        } else if r == 15 { // ZRL — advance over 15 zeros + the 16th, refining nonzeros
            while k <= se {
                let p: usize = ZIGZAG[k];
                if comp_coef[p] != 0 {
                    refine_coef(&mut comp_coef[p], br, plus)?;
                } else {
                    if r == 0 { break; }
                    r -= 1;
                }
                k += 1;
            }
            k += 1; // the outer for-loop's step past the 16th zero
        } else {
            // EOBn — run length 2^r+bits counts this block; its remaining band
            // still receives correction bits before the run continues
            *eobrun = br.receive(r as u32)? as u32 + (1 << r);
            for kk in k..=se { refine_coef(&mut comp_coef[ZIGZAG[kk]], br, plus)?; }
            *eobrun -= 1;
            break;
        }
    }
    Ok(())
}

// ---- marker parsing helpers -------------------------------------------------

// Scan-function unit tests: refinement, EOB runs and the band bounds are only
// reachable through a two-pass progressive stream that no fixture carries, so
// these drive the primitives directly with a hand-built bit stream.
#[cfg(test)]
#[path = "scan_unit_tests.rs"]
mod scan_unit_tests;
