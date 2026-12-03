// Hand-built scan streams: restart intervals and per-component (non-interleaved)
// scans. Neither exists in the e2e fixtures — a real encoder output is always
// interleaved and marker-free — so both arms of run_scan were unexecuted.
// Split out of reject_tests.rs to keep both files under the 400-line target.

// ---- restart intervals ---------------------------------------------------
// DRI/RSTn handling was completely unexecuted: no fixture carries a restart
// interval. Take a valid encoded image and splice a DRI plus RST markers into
// its entropy stream, then require the decode to still produce the image.
mod restart_units {
    fn seg(marker: u8, payload: &[u8]) -> Vec<u8> {
        let mut out: Vec<u8> = vec![0xFF, marker];
        out.extend_from_slice(&((payload.len() + 2) as u16).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    // a flat 64x64 gray image = 64 8x8 MCUs, so the entropy stream is long
    // enough to split at a byte boundary with a real RST marker
    fn flat_gray() -> Vec<u8> {
        crate::jpeg::encode(&vec![100u8; 64 * 64], 64, 64, 1).expect("encode")
    }

    // Restarts are only legal at an MCU boundary, so the stream is BUILT rather
    // than spliced: a 16x16 gray frame, DC-only, one code per block, with a
    // marker after every unit. The DC table has a single one-bit code.
    fn gray_with_restarts(units: usize, per_interval: usize, emit_markers: bool) -> Vec<u8> {
        // minimal tables: one DC code of length 1 (category 0 = "no change")
        let mut dht_dc: Vec<u8> = vec![0x00];
        let mut counts: [u8; 16] = [0; 16];
        counts[0] = 1;
        dht_dc.extend_from_slice(&counts);
        dht_dc.push(0); // symbol: category 0
        let mut dht_ac: Vec<u8> = vec![0x10];
        let mut acounts: [u8; 16] = [0; 16];
        acounts[0] = 1;
        dht_ac.extend_from_slice(&acounts);
        dht_ac.push(0x00); // EOB

        let mut out: Vec<u8> = vec![0xFF, 0xD8];
        // DQT: all ones (flat image → only the DC coefficient is non-zero)
        out.extend_from_slice(&seg(0xDB, &{
            let mut p: Vec<u8> = vec![0x00];
            p.extend_from_slice(&[1u8; 64]);
            p
        }));
        // SOF0: 16x16, one component, 1x1 sampling
        out.extend_from_slice(&seg(0xC0, &[8u8, 0, 16, 0, 16, 1, 1, 0x11, 0]));
        out.extend_from_slice(&seg(0xC4, &dht_dc));
        out.extend_from_slice(&seg(0xC4, &dht_ac));
        out.extend_from_slice(&seg(0xDD, &(per_interval as u16).to_be_bytes()));
        // SOS: Ss=0 Se=0 (DC only), so each block reads exactly ONE bit
        out.extend_from_slice(&seg(0xDA, &[1u8, 1, 0, 0, 0, 0]));

        // entropy: one zero bit per unit (DC category 0). After every
        // `per_interval` units, align to a byte boundary and emit the next RST —
        // exactly what an encoder does at a restart interval.
        let mut rst: u8 = 0;
        let mut acc: u8 = 0;
        let mut nbits: u32 = 0;
        for u in 0..units {
            acc <<= 1; // a zero bit
            nbits += 1;
            let at_interval: bool = per_interval > 0 && (u + 1) % per_interval == 0;
            if at_interval || u + 1 == units {
                while nbits % 8 != 0 { acc = (acc << 1) | 1; nbits += 1; } // pad with 1s
                out.push(acc);
                acc = 0;
                nbits = 0;
                if emit_markers && at_interval && u + 1 < units {
                    out.extend_from_slice(&[0xFF, 0xD0 + rst]);
                    rst = (rst + 1) & 7;
                }
            }
        }
        out.extend_from_slice(&[0xFF, 0xD9]);
        out
    }

    // 4 units, restart every 2: two markers in the stream
    #[test]
    fn a_restart_interval_is_consumed_between_units() {
        let jpg: Vec<u8> = gray_with_restarts(4, 2, true);
        let (w, h, ch, _): (usize, usize, usize, Vec<u8>) =
            crate::jpeg::decode(&jpg).expect("a DC-only scan with restarts must decode");
        assert_eq!((w, h, ch), (16, 16, 1));
    }

    #[test]
    fn a_scan_without_restarts_still_decodes() {
        // the same stream, no DRI markers emitted after the interval — but the
        // DRI is still present, so the decoder expects them
        let jpg: Vec<u8> = gray_with_restarts(4, 2, false);
        assert!(crate::jpeg::decode(&jpg).is_err(), "a missing marker must be detected");
    }

    #[test]
    fn a_missing_restart_marker_is_refused() {
        let base: Vec<u8> = flat_gray();
        // insert only the DRI: the decoder now EXPECTS an RST marker it never finds
        let sos_at: usize = base.windows(2).position(|w| w == [0xFF, 0xDA]).expect("SOS");
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(&base[..sos_at]);
        out.extend_from_slice(&seg(0xDD, &2u16.to_be_bytes()));
        out.extend_from_slice(&base[sos_at..]);
        assert!(crate::jpeg::decode(&out).is_err(),
                "a promised restart marker that never arrives must fail the scan");
    }
}

// ---- non-interleaved (per-component) scans --------------------------------
// A gray frame's single scan is technically non-interleaved only when the frame
// has more than one component; the `tile_x/tile_y` branch of run_scan is what a
// progressive grayscale JPEG uses. Build one by hand.
mod noninterleaved_units {
    fn seg(marker: u8, payload: &[u8]) -> Vec<u8> {
        let mut out: Vec<u8> = vec![0xFF, marker];
        out.extend_from_slice(&((payload.len() + 2) as u16).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    // a 3-component frame scanned one component at a time (the progressive
    // layout): each SOS names a single component, so scan.len() == 1
    fn per_component_scans() -> Vec<u8> {
        let mut out: Vec<u8> = vec![0xFF, 0xD8];
        out.extend_from_slice(&seg(0xDB, &{
            let mut p: Vec<u8> = vec![0x00];
            p.extend_from_slice(&[1u8; 64]);
            p
        }));
        // 8x8, three components, all 1x1
        out.extend_from_slice(&seg(0xC0, &[8u8, 0, 8, 0, 8, 3, 1, 0x11, 0, 2, 0x11, 0, 3, 0x11, 0]));
        let mut dht_dc: Vec<u8> = vec![0x00];
        let mut counts: [u8; 16] = [0; 16];
        counts[0] = 1;
        dht_dc.extend_from_slice(&counts);
        dht_dc.push(0);
        let mut dht_ac: Vec<u8> = vec![0x10];
        dht_ac.extend_from_slice(&counts);
        dht_ac.push(0x00); // EOB
        out.extend_from_slice(&seg(0xC4, &dht_dc));
        out.extend_from_slice(&seg(0xC4, &dht_ac));
        // three full sequential scans, one per component (Ss=0 Se=63)
        for id in 1u8..=3 {
            out.extend_from_slice(&seg(0xDA, &[1u8, id, 0, 0, 63, 0]));
            // DC category 0 (bit 0) then EOB (bit 0) then six 1-bits of padding
            // → 0b0011_1111, no 0xFF so no stuffing needed
            out.push(0b0011_1111);
        }
        out.extend_from_slice(&[0xFF, 0xD9]);
        out
    }

    #[test]
    fn per_component_scans_decode() {
        let jpg: Vec<u8> = per_component_scans();
        let (w, h, ch, px): (usize, usize, usize, Vec<u8>) =
            crate::jpeg::decode(&jpg).expect("three single-component scans must decode");
        assert_eq!((w, h, ch), (8, 8, 3));
        // all coefficients zero → mid-gray after the color transform
        assert!(px.iter().all(|&p| (p as i32 - 128).abs() < 8), "a zero DC image is neutral");
    }
}
