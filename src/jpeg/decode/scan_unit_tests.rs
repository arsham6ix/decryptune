// Direct tests of the coefficient scan primitives. Refinement (Ah > 0), EOB
// runs and the band bounds are only reachable through a two-pass progressive
// stream that no fixture carries; these drive the functions with an explicitly
// built bit stream instead of a whole JPEG, so every input is readable.

#[cfg(test)]
mod tests {
    use crate::jpeg::decode::parse::{BitReader, Component, HuffTable};
    use crate::jpeg::ZIGZAG;
    use crate::jpeg::decode::scan::{ac_first, ac_refine, dc_first, dc_refine};

    // ---- an explicit MSB-first bit builder --------------------------------
    // The entropy layer reads bits high-to-low, so a test that states its bits
    // one field at a time can never drift from the decoder's expectations.
    struct Bits {
        acc: Vec<u8>,
        n: u32,
    }

    impl Bits {
        fn new() -> Bits { Bits { acc: Vec::new(), n: 0 } }

        // append the low `width` bits of `v`, MSB first
        fn push(&mut self, v: u32, width: u32) {
            for i in (0..width).rev() {
                let bit: u8 = ((v >> i) & 1) as u8;
                self.acc.push(bit);
                self.n += 1;
            }
        }

        // pad the final byte with 1-bits (the decoder's own padding rule)
        fn finish(mut self) -> Vec<u8> {
            while self.acc.len() % 8 != 0 { self.acc.push(1); }
            let mut out: Vec<u8> = Vec::with_capacity(self.acc.len() / 8);
            for chunk in self.acc.chunks(8) {
                let mut byte: u8 = 0;
                for &b in chunk { byte = (byte << 1) | b; }
                out.push(byte);
            }
            out
        }
    }

    // a two-symbol table: both codes one bit long, so `sym` is code 0 and
    // EOB (0x00) is code 1. Two symbols are needed because every legal AC band
    // ends with an EOB — a one-symbol table can never terminate a scan.
    fn two_symbol(sym: u8) -> HuffTable {
        let mut counts: [u8; 17] = [0; 17];
        counts[1] = 2;
        HuffTable::build(&counts, vec![sym, 0x00]).expect("two one-bit codes fit")
    }

    // a one-symbol table, for the passes that must refuse before an EOB
    fn one_symbol(sym: u8) -> HuffTable {
        let mut counts: [u8; 17] = [0; 17];
        counts[1] = 1;
        HuffTable::build(&counts, vec![sym]).expect("a one-symbol table is always valid")
    }

    fn blank() -> Component {
        Component {
            id: 1, h: 1, v: 1, tq: 0, dc_sel: 0, ac_sel: 0, dc_pred: 0,
            blocks_x: 1, blocks_y: 1, tile_x: 1, tile_y: 1,
            coefs: vec![0i16; 64], plane: Vec::new(), plane_w: 0, plane_h: 0
        }
    }

    fn reader(data: &[u8]) -> BitReader<'_> {
        BitReader { data, pos: 0, bits: 0, nbits: 0 }
    }

    // ---- dc_first --------------------------------------------------------
    #[test]
    fn dc_first_writes_the_decoded_predictor() {
        // code (1 bit) → category 3; then 3 magnitude bits = 0b101 = 5, which is
        // above 2^(3-1), so extend leaves it positive
        let mut b = Bits::new();
        b.push(0, 1);
        b.push(5, 3);
        let data: Vec<u8> = b.finish();
        let dc: HuffTable = one_symbol(3);
        let mut comp: Component = blank();
        dc_first(&mut comp, &mut reader(&data), &dc, 0, 0, 0).expect("dc_first");
        assert_eq!(comp.block(0, 0)[0], 5);
    }

    #[test]
    fn dc_first_scales_by_the_approximation_level() {
        // category 2, magnitude bits 0b11 = 3, Al=2 → 3 << 2 = 12
        let mut b = Bits::new();
        b.push(0, 1);
        b.push(3, 2);
        let data: Vec<u8> = b.finish();
        let dc: HuffTable = one_symbol(2);
        let mut comp: Component = blank();
        dc_first(&mut comp, &mut reader(&data), &dc, 2, 0, 0).expect("dc_first");
        assert_eq!(comp.block(0, 0)[0], 12);
    }

    #[test]
    fn dc_first_reads_a_negative_difference() {
        // category 3 with magnitude 0b010 = 2, which is below 4 → 2-8+1 = -5
        let mut b = Bits::new();
        b.push(0, 1);
        b.push(2, 3);
        let data: Vec<u8> = b.finish();
        let dc: HuffTable = one_symbol(3);
        let mut comp: Component = blank();
        dc_first(&mut comp, &mut reader(&data), &dc, 0, 0, 0).expect("dc_first");
        assert_eq!(comp.block(0, 0)[0], -5);
    }

    #[test]
    fn dc_refine_ors_the_correction_bit() {
        let mut b = Bits::new();
        b.push(1, 1);
        let data: Vec<u8> = b.finish();
        let mut comp: Component = blank();
        comp.block(0, 0)[0] = 8;
        dc_refine(&mut comp, &mut reader(&data), 1, 0, 0).expect("dc_refine");
        assert_eq!(comp.block(0, 0)[0], 10, "a set bit adds 1<<Al");
    }

    // ---- ac_first --------------------------------------------------------
    #[test]
    fn ac_first_records_an_eob_run() {
        // symbol 0x30 = run 3, size 0 (an EOB); then r=3 extra bits of the run
        let mut b = Bits::new();
        b.push(0, 1);
        b.push(0, 3);
        let data: Vec<u8> = b.finish();
        let ac: HuffTable = one_symbol(0x30);
        let mut coef: [i16; 64] = [0; 64];
        let mut eobrun: u32 = 0;
        ac_first(&mut coef, &mut reader(&data), &ac, 1, 63, 0, &mut eobrun).expect("ac_first");
        assert!(eobrun > 0, "an EOB run must be recorded, got {eobrun}");
        assert!(coef.iter().all(|&c| c == 0), "nothing may be written");
    }

    #[test]
    fn a_block_inside_an_eob_run_reads_nothing() {
        // an empty stream: reading anything at all would still succeed (the
        // reader pads), so assert on the counter instead
        let data: Vec<u8> = Vec::new();
        let ac: HuffTable = one_symbol(0x00);
        let mut coef: [i16; 64] = [0; 64];
        let mut eobrun: u32 = 2;
        ac_first(&mut coef, &mut reader(&data), &ac, 1, 63, 0, &mut eobrun).expect("inside a run");
        assert_eq!(eobrun, 1, "the run must count down without decoding a symbol");
    }

    #[test]
    fn ac_first_writes_a_positive_coefficient() {
        // code 0 → symbol 0x01 (run 0, size 1); magnitude bit 1 → +1; then
        // code 1 → EOB, which ends the band
        let mut b = Bits::new();
        b.push(0, 1);
        b.push(1, 1);
        b.push(1, 1);
        let data: Vec<u8> = b.finish();
        let ac: HuffTable = two_symbol(0x01);
        let mut coef: [i16; 64] = [0; 64];
        let mut eobrun: u32 = 0;
        ac_first(&mut coef, &mut reader(&data), &ac, 1, 63, 0, &mut eobrun).expect("ac_first");
        // the band walks zigzag order, so slot 1 is ZIGZAG[1]
        assert_eq!(coef[1], 1, "the coefficient lands at zigzag slot 1");
    }

    #[test]
    fn ac_first_rejects_a_band_overrun() {
        // run 2 with size 1 pushes k past a band that ends at 2
        let mut b = Bits::new();
        b.push(0, 1);
        b.push(1, 1);
        let data: Vec<u8> = b.finish();
        let ac: HuffTable = one_symbol(0x21);
        let mut coef: [i16; 64] = [0; 64];
        let mut eobrun: u32 = 0;
        assert!(ac_first(&mut coef, &mut reader(&data), &ac, 1, 2, 0, &mut eobrun).is_err(),
                "a coefficient past the band must be refused");
    }

    // ---- ac_refine -------------------------------------------------------
    #[test]
    fn ac_refine_tail_only_refines_existing_coefficients() {
        // inside a run: each non-zero coefficient in the band takes one bit
        let mut b = Bits::new();
        b.push(1, 1);
        b.push(1, 1);
        let data: Vec<u8> = b.finish();
        let ac: HuffTable = one_symbol(0x01);
        // the band walks zigzag order: slots 1 and 2 are ZIGZAG[1] and ZIGZAG[2]
        let mut coef: [i16; 64] = [0; 64];
        coef[ZIGZAG[1]] = 4;
        coef[ZIGZAG[2]] = -4;
        let mut eobrun: u32 = 2;
        ac_refine(&mut coef, &mut reader(&data), &ac, 1, 3, 0, &mut eobrun).expect("tail refine");
        assert_eq!(eobrun, 1);
        assert_eq!(coef[ZIGZAG[1]], 5, "a set correction bit raises a positive value");
        assert_eq!(coef[ZIGZAG[2]], -5, "and lowers a negative one");
    }

    #[test]
    fn ac_refine_rejects_a_magnitude_other_than_one() {
        // symbol 0x02 = run 0, size 2 — illegal for a refinement pass
        let mut b = Bits::new();
        b.push(0, 1);
        let data: Vec<u8> = b.finish();
        let ac: HuffTable = one_symbol(0x02);
        let mut coef: [i16; 64] = [0; 64];
        let mut eobrun: u32 = 0;
        assert!(ac_refine(&mut coef, &mut reader(&data), &ac, 1, 5, 0, &mut eobrun).is_err());
    }

    #[test]
    fn ac_refine_places_a_new_coefficient() {
        // code 0 → symbol 0x01 (run 0, size 1), sign bit 1 → +1; then EOB
        let mut b = Bits::new();
        b.push(0, 1);
        b.push(1, 1);
        b.push(1, 1);
        let data: Vec<u8> = b.finish();
        let ac: HuffTable = two_symbol(0x01);
        let mut coef: [i16; 64] = [0; 64];
        let mut eobrun: u32 = 0;
        ac_refine(&mut coef, &mut reader(&data), &ac, 1, 5, 0, &mut eobrun).expect("new coefficient");
        assert_eq!(coef[1], 1);
    }

    #[test]
    fn ac_refine_zrl_advances_over_sixteen_zeros() {
        // code 0 → symbol 0xF0 (a ZRL over sixteen zeros), then EOB
        let mut b = Bits::new();
        b.push(0, 1);
        b.push(1, 1);
        let data: Vec<u8> = b.finish();
        let ac: HuffTable = two_symbol(0xF0);
        let mut coef: [i16; 64] = [0; 64];
        let mut eobrun: u32 = 0;
        ac_refine(&mut coef, &mut reader(&data), &ac, 1, 63, 0, &mut eobrun).expect("ZRL");
        assert!(coef.iter().all(|&c| c == 0));
    }

    #[test]
    fn ac_refine_eobn_refines_the_rest_of_the_band() {
        // symbol 0x10 = run 1, size 0 → EOBn, then the band's correction bits
        let mut b = Bits::new();
        b.push(0, 1);
        b.push(0, 1); // the single EOBn run bit
        b.push(1, 1); // the correction bit for coef[3]
        let data: Vec<u8> = b.finish();
        let ac: HuffTable = one_symbol(0x10);
        let mut coef: [i16; 64] = [0; 64];
        coef[ZIGZAG[3]] = 2;
        let mut eobrun: u32 = 0;
        ac_refine(&mut coef, &mut reader(&data), &ac, 1, 5, 0, &mut eobrun).expect("EOBn");
        assert!(eobrun > 0, "the run must be recorded");
        assert_eq!(coef[ZIGZAG[3]], 3, "the band's existing coefficient is refined");
    }

    #[test]
    fn ac_refine_rejects_a_band_overrun() {
        // run 2 in a band ending at 2: the new coefficient lands past the end
        let mut b = Bits::new();
        b.push(0, 1);
        b.push(1, 1);
        let data: Vec<u8> = b.finish();
        let ac: HuffTable = one_symbol(0x21);
        let mut coef: [i16; 64] = [0; 64];
        let mut eobrun: u32 = 0;
        assert!(ac_refine(&mut coef, &mut reader(&data), &ac, 1, 2, 0, &mut eobrun).is_err());
    }
}
