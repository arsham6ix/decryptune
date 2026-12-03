// Chroma resampling and the final row crop. `upsample` returns Option so the
// kernel choice can never divide by a zero sampling factor.

pub(in crate::jpeg) fn crop(plane: &[u8], pw: usize, w: usize, h: usize) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(w * h);
    for y in 0..h {
        out.extend_from_slice(&plane[y * pw..y * pw + w]);
    }
    out
}

// nearest-neighbor expansion for exotic sampling ratios
#[allow(clippy::too_many_arguments)]
fn upsample_plain(plane: &[u8], pw: usize, hs: usize, vs: usize, hmax: usize, vmax: usize, w: usize, oh: usize) -> Vec<u8> {
    let mut out: Vec<u8> = vec![0u8; w * oh];
    for y in 0..oh {
        let sy: usize = y * vs / vmax;
        for x in 0..w {
            out[y * w + x] = plane[sy * pw + x * hs / hmax];
        }
    }
    out
}

// libjpeg "fancy" (triangle) upsampling — h2v1: horizontal 3:1 blend
fn upsample_h2v1(plane: &[u8], pw: usize, w: usize, oh: usize) -> Vec<u8> {
    let mut out: Vec<u8> = vec![0u8; w * oh];
    for y in 0..oh {
        let row = &plane[y * pw..];
        let out_row = &mut out[y * w..y * w + w];
        for i in 0..w.div_ceil(2) {
            let cur: u32 = row[i.min(pw - 1)] as u32;
            let left: u32 = row[i.saturating_sub(1).min(pw - 1)] as u32;
            let right: u32 = row[(i + 1).min(pw - 1)] as u32;
            if i == 0 {
                out_row[0] = cur as u8;
                if w > 1 { out_row[1] = ((cur * 3 + right + 2) >> 2) as u8; }
            } else if i * 2 + 1 < w {
                out_row[i * 2] = ((cur * 3 + left + 1) >> 2) as u8;
                out_row[i * 2 + 1] = ((cur * 3 + right + 2) >> 2) as u8;
            } else {
                out_row[i * 2] = ((cur * 3 + left + 1) >> 2) as u8;
                if i * 2 + 1 < w { out_row[i * 2 + 1] = cur as u8; }
            }
        }
    }
    out
}

// libjpeg h2v2 fancy: vertical 3:1 blend into column sums, then horizontal 3:1
fn upsample_h2v2(plane: &[u8], pw: usize, ph: usize, w: usize, oh: usize) -> Vec<u8> {
    let mut out: Vec<u8> = vec![0u8; w * oh];
    let cw: usize = w.div_ceil(2);
    for j in 0..oh.div_ceil(2) {
        let cur = &plane[j.min(ph - 1) * pw..];
        for dy in 0..2 {
            // an odd output height ends on a dy=0 row; the below-blend pass
            // would write row `oh` past the buffer, so it lands on `oh - 1`
            // (libjpeg's bottom-edge replication)
            let dst: usize = (2 * j + dy).min(oh - 1);
            let orow: usize = if dy == 0 { j.saturating_sub(1).min(ph - 1) } else { (j + 1).min(ph - 1) };
            let oth = &plane[orow * pw..];
            let orow_out = &mut out[dst * w..dst * w + w];
            let colsum = |i: usize| -> u32 { (cur[i.min(pw - 1)] as u32) * 3 + (oth[i.min(pw - 1)] as u32) };
            let (c0, c1): (u32, u32) = (colsum(0), colsum(1));
            orow_out[0] = ((c0 * 4 + 8) >> 4) as u8;
            if w > 1 { orow_out[1] = ((c0 * 3 + c1 + 7) >> 4) as u8; }
            for i in 1..cw {
                let (ci, cp, cn): (u32, u32, u32) = (colsum(i), colsum(i - 1), colsum(i + 1));
                if i * 2 < w { orow_out[i * 2] = ((ci * 3 + cp + 8) >> 4) as u8; }
                if i * 2 + 1 < w { orow_out[i * 2 + 1] = ((ci * 3 + cn + 7) >> 4) as u8; }
            }
            // libjpeg's last-column special cases land on the loop's final writes;
            // the clamped colsum(cw) replicates the edge like `* 4` / `+ cn` above
        }
    }
    out
}

// dispatch by sampling ratio
#[allow(clippy::too_many_arguments)]
pub(in crate::jpeg) fn upsample(plane: &[u8], pw: usize, ph: usize, hs: usize, vs: usize, hmax: usize, vmax: usize, w: usize, oh: usize) -> Option<Vec<u8>> {
    if hs == 0 || vs == 0 { return None } // a zero factor would divide by zero
    let (fx, fy): (usize, usize) = (hmax / hs, vmax / vs);
    match (fx, fy) {
        (2, 2) => Some(upsample_h2v2(plane, pw, ph, w, oh)),
        (2, 1) => Some(upsample_h2v1(plane, pw, w, oh)),
        _      => Some(upsample_plain(plane, pw, hs, vs, hmax, vmax, w, oh)),
    }
}
