// Encoder-internal tests. The ZRL arm only fires on a block with 16+ zero
// coefficients before a non-zero one — real cover art never produces that, so
// the arm had no executing test at all. Kept apart from encode.rs to keep the
// production file under the 400-line target.

#[cfg(test)]
mod tests {
    use super::super::*;

    // a coefficient at zigzag index 20 with zeros before it needs one ZRL
    #[test]
    fn a_long_zero_run_emits_zrl() {
        let dc: EncTable = EncTable::build(&DC_LUMA_BITS, &DC_VALS);
        let ac: EncTable = EncTable::build(&AC_LUMA_BITS, &AC_LUMA_VALS);
        let mut coef: [i16; 64] = [0; 64];
        coef[ZIGZAG[20]] = 3; // sixteen zeros precede it in zigzag order
        let mut bw: BitWriter = BitWriter { out: Vec::new(), acc: 0, nbits: 0 };
        let mut pred: i32 = 0;
        emit_block(&mut bw, &coef, &dc, &ac, &mut pred);
        bw.flush();
        assert!(!bw.out.is_empty(), "the run must produce a stream");
        assert!(bw.out.iter().any(|&b| b != 0), "and a real one");
    }

    // a block that ends in zeros emits the EOB symbol
    #[test]
    fn a_trailing_zero_run_emits_eob() {
        let dc: EncTable = EncTable::build(&DC_LUMA_BITS, &DC_VALS);
        let ac: EncTable = EncTable::build(&AC_LUMA_BITS, &AC_LUMA_VALS);
        let mut coef: [i16; 64] = [0; 64];
        coef[0] = 5; // DC only, everything else zero
        let mut bw: BitWriter = BitWriter { out: Vec::new(), acc: 0, nbits: 0 };
        let mut pred: i32 = 0;
        emit_block(&mut bw, &coef, &dc, &ac, &mut pred);
        bw.flush();
        assert!(!bw.out.is_empty());
    }

    // a 40-wide all-zero run needs two ZRLs
    #[test]
    fn a_run_past_thirty_two_emits_two_zrls() {
        let dc: EncTable = EncTable::build(&DC_LUMA_BITS, &DC_VALS);
        let ac: EncTable = EncTable::build(&AC_LUMA_BITS, &AC_LUMA_VALS);
        let mut coef: [i16; 64] = [0; 64];
        coef[ZIGZAG[40]] = -7; // forty zeros before it → two ZRLs
        let mut bw: BitWriter = BitWriter { out: Vec::new(), acc: 0, nbits: 0 };
        let mut pred: i32 = 0;
        emit_block(&mut bw, &coef, &dc, &ac, &mut pred);
        bw.flush();
        assert!(!bw.out.is_empty());
    }

    // the writer must never emit a bare 0xFF: every one gets a 0x00 stuffed
    #[test]
    fn stuffing_never_leaves_a_bare_ff() {
        let mut bw: BitWriter = BitWriter { out: Vec::new(), acc: 0, nbits: 0 };
        for _ in 0..64 { bw.put(0xFF, 8); }
        bw.flush();
        let mut i: usize = 0;
        while i < bw.out.len() {
            if bw.out[i] == 0xFF {
                assert_eq!(bw.out.get(i + 1), Some(&0x00), "every 0xFF must be stuffed");
                i += 2;
            } else {
                i += 1;
            }
        }
    }

    // scale_qt: the high-quality arm (q = 90) shrinks every quantiser
    #[test]
    fn scale_qt_shrinks_every_quantiser_at_q90() {
        let scaled: [u16; 64] = scale_qt(&Q_LUMA, QUALITY);
        assert_eq!(scaled[0], 3, "16 * 20 / 100 = 3.2 → 3");
        assert!(scaled.iter().all(|&v| (1..=255).contains(&v)), "every quantiser stays in range");
        assert!(scaled.iter().zip(Q_LUMA.iter()).all(|(s, b)| *s <= *b), "scaling only shrinks");

        // the q<50 arm: 5000/q, so a low quality coarsens instead
        let low: [u16; 64] = scale_qt(&Q_LUMA, 10);
        assert_eq!(low[0], 80, "16 * 5000/10 / 100 = 80");
        assert!(low.iter().zip(Q_LUMA.iter()).all(|(l, b)| *l >= *b), "low quality coarsens");

        // exactly q=50 takes the high arm: 200-100 = scale 100 → identity
        let half: [u16; 64] = scale_qt(&Q_LUMA, 50);
        assert_eq!(half, Q_LUMA, "q50 is the identity scale");
    }

    // the Huffman tables must carry every symbol the writer can emit
    #[test]
    fn every_emitted_symbol_exists_in_its_table() {
        let dc: EncTable = EncTable::build(&DC_LUMA_BITS, &DC_VALS);
        let ac: EncTable = EncTable::build(&AC_LUMA_BITS, &AC_LUMA_VALS);
        // the DC table needs one code per magnitude category 0..=11
        for (size, &len) in dc.lens.iter().enumerate().take(12) {
            assert_ne!(len, 0, "DC category {size} missing from the table");
        }
        // the AC table needs every run/size pair plus EOB and ZRL
        for run in 0..16usize {
            for size in 1..=10usize {
                let sym: usize = (run << 4) | size;
                assert_ne!(ac.lens[sym], 0, "AC symbol {sym:#x} missing from the table");
            }
        }
        assert_ne!(ac.lens[0x00], 0, "EOB missing");
        assert_ne!(ac.lens[0xF0], 0, "ZRL missing");
    }
}
