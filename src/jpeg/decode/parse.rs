// Entropy-layer primitives: the canonical Huffman table, the MSB-first bit
// reader with 0xFF stuffing, and the per-component coefficient buffer.

use crate::Err;

pub(super) struct HuffTable {
    pub(super) counts    : [u8; 17],   // symbols per code length 1..=16
    pub(super) first_code: [u16; 17],
    pub(super) val_off   : [usize; 17],
    pub(super) symbols   : Vec<u8>
}

impl HuffTable {
    // canonical code assignment with an overfull check: a table claiming more
    // codes than a length's code space holds would overflow the u16 code and
    // decode garbage downstream
    pub(super) fn build(counts: &[u8; 17], symbols: Vec<u8>) -> Result<HuffTable, Err> {
        let (mut first_code, mut val_off, mut code, mut k): ([u16; 17], [usize; 17], u32, usize) = ([0; 17], [0; 17], 0, 0);
        for len in 1..=16 {
            first_code[len] = code as u16;
            val_off[len] = k;
            k += counts[len] as usize;
            code += counts[len] as u32;
            if code > (1u32 << len) { return Err(Err::BadCover); }
            code <<= 1;
        }
        Ok(HuffTable { counts: *counts, first_code, val_off, symbols })
    }

    pub(super) fn decode(&self, br: &mut BitReader<'_>) -> Result<u8, Err> {
        let mut code: i32 = 0;
        for len in 1..=16 {
            code = (code << 1) | br.bit()? as i32;
            let (fc, cnt): (i32, i32) = (self.first_code[len] as i32, self.counts[len] as i32);
            // cnt > 0 keeps an empty length from matching via a negative diff
            // (code below the canonical first code of a longer prefix)
            if cnt > 0 && code >= fc && code - fc < cnt {
                return Ok(self.symbols[self.val_off[len] + (code - fc) as usize]);
            }
        }
        Err(Err::BadCover)
    }
}

// entropy bit reader — stops (and 1-pads) at any marker; restart markers are
// consumed explicitly by the scan loop between restart intervals
pub(super) struct BitReader<'a> {
    pub(super) data : &'a [u8],
    pub(super) pos  : usize,
    pub(super) bits : u32,
    pub(super) nbits: u32
}

impl<'a> BitReader<'a> {
    pub(super) fn fill(&mut self) {
        while self.nbits <= 24 {
            let at_marker: bool = self.pos >= self.data.len()
                || (self.data[self.pos] == 0xFF && self.pos + 1 < self.data.len() && self.data[self.pos + 1] != 0x00);
            let b: u8 = if at_marker {
                0xFF // pad 1-bits — only reachable on truncated streams
            } else if self.data[self.pos] == 0xFF {
                self.pos += 2; // FF00 stuffing → literal FF
                0xFF
            } else {
                self.pos += 1;
                self.data[self.pos - 1]
            };
            self.bits = (self.bits << 8) | b as u32;
            self.nbits += 8;
        }
    }

    pub(super) fn bit(&mut self) -> Result<u8, Err> {
        if self.nbits == 0 { self.fill(); }
        self.nbits -= 1;
        Ok((self.bits >> self.nbits & 1) as u8)
    }

    pub(super) fn receive(&mut self, n: u32) -> Result<i32, Err> {
        if n == 0 { return Ok(0); }
        if self.nbits < n { self.fill(); }
        self.nbits -= n;
        Ok((self.bits >> self.nbits & ((1u32 << n) - 1)) as i32)
    }

    // drop buffered bits and consume the expected RSTn — the reader always
    // parks exactly on the marker, so the position is already byte-aligned
    pub(super) fn take_restart(&mut self, idx: u8) -> Result<(), Err> {
        self.nbits = 0;
        if self.pos + 1 < self.data.len() && self.data[self.pos] == 0xFF && self.data[self.pos + 1] == 0xD0 + idx {
            self.pos += 2;
            Ok(())
        } else {
            Err(Err::BadCover)
        }
    }
}

// v < 2^(n-1) → negative extension
pub(super) fn extend(v: i32, n: u32) -> i32 {
    if n > 0 && v < (1 << (n - 1)) { v - (1 << n) + 1 } else { v }
}

pub(super) struct Component {
    pub(super) id      : u8,
    pub(super) h       : usize,
    pub(super) v       : usize,
    pub(super) tq      : usize,
    pub(super) dc_sel  : usize,
    pub(super) ac_sel  : usize,
    pub(super) dc_pred : i32,
    pub(super) blocks_x: usize,      // MCU-padded block grid (fixed by the frame, shared by all scans)
    pub(super) blocks_y: usize,
    pub(super) tile_x  : usize,      // frame tile bounds — non-interleaved scans stop here
    pub(super) tile_y  : usize,
    pub(super) coefs   : Vec<i16>,   // natural order, 64 per block
    pub(super) plane   : Vec<u8>,    // filled by the final IDCT pass
    pub(super) plane_w : usize,
    pub(super) plane_h : usize
}

impl Component {
    pub(super) fn block(&mut self, col: usize, row: usize) -> &mut [i16] {
        let b: usize = (row * self.blocks_x + col) * 64;
        &mut self.coefs[b..b + 64]
    }
}

// integer IDCT (zune/stb form, constants ×4096) — pass 1 transforms columns
// in place keeping 2 extra bits, pass 2 transforms rows into final pixels
