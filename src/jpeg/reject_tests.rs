// JPEG reject paths: malformed markers, dimensions, tables and scan headers.
// Kept apart from tests.rs so neither file outgrows the 400-line target.

use crate::jpeg::decode;

fn seg(marker: u8, payload: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = vec![0xFF, marker];
    out.extend_from_slice(&((payload.len() + 2) as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

// SOF0 with the given dimensions and component list, each (id, sampling, tq)
fn sof0(w: usize, h: usize, comps: &[(u8, u8, u8)]) -> Vec<u8> {
    let mut p: Vec<u8> = Vec::new();
    p.push(8);                                   // precision
    p.extend_from_slice(&(h as u16).to_be_bytes());
    p.extend_from_slice(&(w as u16).to_be_bytes());
    p.push(comps.len() as u8);
    for (id, samp, tq) in comps {
        p.push(*id);
        p.push(*samp);
        p.push(*tq);
    }
    seg(0xC0, &p)
}

fn jpeg(markers: &[Vec<u8>]) -> Vec<u8> {
    let mut out: Vec<u8> = vec![0xFF, 0xD8];
    for m in markers { out.extend_from_slice(m); }
    out.extend_from_slice(&[0xFF, 0xD9]);
    out
}

#[test]
fn rejects_non_jpeg_bytes() {
    for bad in [&b""[..], b"\xFF", b"\xFF\xD9", b"notajpeg"] {
        assert!(decode(bad).is_err(), "non-JPEG must be refused");
    }
}

#[test]
fn rejects_a_marker_that_is_not_a_marker() {
    // SOI followed by a byte that is not 0xFF
    let data: Vec<u8> = vec![0xFF, 0xD8, 0x00, 0x00];
    assert!(decode(&data).is_err());
}

#[test]
fn rejects_zero_or_absurd_dimensions() {
    // zero width
    assert!(decode(&jpeg(&[sof0(0, 8, &[(1, 0x11, 0)])])).is_err());
    // zero height
    assert!(decode(&jpeg(&[sof0(8, 0, &[(1, 0x11, 0)])])).is_err());
    // more than 64 megapixels
    assert!(decode(&jpeg(&[sof0(8000, 9000, &[(1, 0x11, 0)])])).is_err());
    // four components (CMYK is not supported)
    assert!(decode(&jpeg(&[sof0(8, 8, &[(1, 0x11, 0), (2, 0x11, 0), (3, 0x11, 0), (4, 0x11, 0)])])).is_err());
    // two components (muxed, unsupported)
    assert!(decode(&jpeg(&[sof0(8, 8, &[(1, 0x11, 0), (2, 0x11, 0)])])).is_err());
}

#[test]
fn rejects_a_zero_sampling_factor() {
    // the divide-by-zero guard: h=0 or v=0 would panic in upsample
    assert!(decode(&jpeg(&[sof0(8, 8, &[(1, 0x01, 0)])])).is_err(), "vertical factor 0");
    assert!(decode(&jpeg(&[sof0(8, 8, &[(1, 0x10, 0)])])).is_err(), "horizontal factor 0");
}

#[test]
fn rejects_a_sampling_factor_above_four() {
    assert!(decode(&jpeg(&[sof0(8, 8, &[(1, 0x55, 0)])])).is_err());
    assert!(decode(&jpeg(&[sof0(8, 8, &[(1, 0x15, 0)])])).is_err());
}

#[test]
fn rejects_lossless_and_arithmetic_frames() {
    for marker in [0xC3u8, 0xC5, 0xC9, 0xCF] {
        let mut p: Vec<u8> = vec![8, 0, 8, 0, 8, 1, 1, 0x11, 0];
        let data: Vec<u8> = jpeg(&[seg(marker, &p)]);
        assert!(decode(&data).is_err(), "SOF marker {marker:#x} must be refused");
        p.clear();
    }
}

#[test]
fn rejects_a_sof_whose_length_disagrees_with_its_components() {
    // three components declared but the segment is sized for one
    let mut p: Vec<u8> = Vec::new();
    p.push(8);
    p.extend_from_slice(&8u16.to_be_bytes());
    p.extend_from_slice(&8u16.to_be_bytes());
    p.push(3);
    p.extend_from_slice(&[1, 0x11, 0]);
    assert!(decode(&jpeg(&[seg(0xC0, &p)])).is_err());
}

#[test]
fn rejects_a_quant_table_with_a_bad_precision_or_destination() {
    // pq > 1
    let mut p: Vec<u8> = vec![0x20];
    p.extend_from_slice(&[1u8; 64]);
    assert!(decode(&jpeg(&[seg(0xDB, &p)])).is_err());
    // tq > 3
    let mut p2: Vec<u8> = vec![0x04];
    p2.extend_from_slice(&[1u8; 64]);
    assert!(decode(&jpeg(&[seg(0xDB, &p2)])).is_err());
}

#[test]
fn rejects_a_truncated_quant_table() {
    // declares a 64-byte table but supplies four bytes
    let p: Vec<u8> = vec![0x00, 1, 2, 3, 4];
    assert!(decode(&jpeg(&[seg(0xDB, &p)])).is_err());
}

#[test]
fn rejects_a_huffman_table_with_a_bad_class_or_destination() {
    // tc > 1
    let mut p: Vec<u8> = vec![0x20];
    p.extend_from_slice(&[0u8; 16]);
    assert!(decode(&jpeg(&[seg(0xC4, &p)])).is_err());
    // th > 3
    let mut p2: Vec<u8> = vec![0x04];
    p2.extend_from_slice(&[0u8; 16]);
    assert!(decode(&jpeg(&[seg(0xC4, &p2)])).is_err());
}

#[test]
fn rejects_an_overfull_huffman_table() {
    // every one of the sixteen lengths claims 255 codes — the canonical code
    // would overflow its width
    let mut p: Vec<u8> = vec![0x00];
    p.extend_from_slice(&[255u8; 16]);
    assert!(decode(&jpeg(&[seg(0xC4, &p)])).is_err());
}

#[test]
fn rejects_a_dc_symbol_above_fifteen() {
    // one DC code of length 1 whose symbol is 16 — a magnitude the bit reader
    // cannot supply
    let mut p: Vec<u8> = vec![0x00];
    let mut counts: [u8; 16] = [0; 16];
    counts[0] = 1;
    p.extend_from_slice(&counts);
    p.push(16);
    assert!(decode(&jpeg(&[seg(0xC4, &p)])).is_err());
}

#[test]
fn rejects_a_dht_that_promises_more_symbols_than_it_carries() {
    let mut p: Vec<u8> = vec![0x00];
    let mut counts: [u8; 16] = [0; 16];
    counts[0] = 4; // four symbols of length 1
    p.extend_from_slice(&counts);
    p.push(1);     // but only one follows
    assert!(decode(&jpeg(&[seg(0xC4, &p)])).is_err());
}

#[test]
fn rejects_a_dri_with_the_wrong_length() {
    assert!(decode(&jpeg(&[seg(0xDD, &[0u8; 3])])).is_err());
}

#[test]
fn rejects_a_scan_selector_for_an_unknown_component() {
    let sof: Vec<u8> = sof0(8, 8, &[(1, 0x11, 0)]);
    // ns=1, component id 9 (does not exist), then ss/se/ah/al
    let sos: Vec<u8> = seg(0xDA, &[1, 9, 0, 0, 63, 0]);
    assert!(decode(&jpeg(&[sof, sos])).is_err());
}

#[test]
fn rejects_a_scan_header_of_the_wrong_length() {
    let sof: Vec<u8> = sof0(8, 8, &[(1, 0x11, 0)]);
    // two components declared in a segment sized for one
    let sos: Vec<u8> = seg(0xDA, &[2, 1, 0, 0, 63, 0]);
    assert!(decode(&jpeg(&[sof, sos])).is_err());
}

#[test]
fn rejects_an_out_of_range_spectral_selection() {
    for (ss, se, ah, al) in [(64u8, 63u8, 0u8, 0u8), (0, 64, 0, 0), (0, 63, 14, 0), (0, 63, 0, 14), (5, 3, 0, 0)] {
        let sof: Vec<u8> = sof0(8, 8, &[(1, 0x11, 0)]);
        let sos: Vec<u8> = seg(0xDA, &[1, 1, 0, ss, se, (ah << 4) | al]);
        assert!(decode(&jpeg(&[sof, sos])).is_err(), "ss={ss} se={se} ah={ah} al={al} must be refused");
    }
}

#[test]
fn rejects_an_eoi_before_any_scan() {
    // SOF then EOI: no image data at all
    let data: Vec<u8> = jpeg(&[sof0(8, 8, &[(1, 0x11, 0)])]);
    assert!(decode(&data).is_err());
}

#[test]
fn rejects_a_segment_that_runs_past_the_file() {
    // an APP0 whose declared length exceeds the file
    let mut data: Vec<u8> = vec![0xFF, 0xD8, 0xFF, 0xE0, 0xFF, 0xFF];
    data.extend_from_slice(&[0u8; 4]);
    assert!(decode(&data).is_err());
}

#[test]
fn rejects_a_scan_that_ends_without_a_complete_image() {
    // a valid header whose entropy data is cut short
    let mut p: Vec<u8> = vec![0u8; 4];
    p.extend_from_slice(&[0u8; 8]);
    p.extend_from_slice(&[0u8; 8]);
    p.extend_from_slice(&(1u32).to_be_bytes());
    p.extend_from_slice(&1u32.to_be_bytes());
    p.extend_from_slice(&[0u8; 64]);
    let dqt: Vec<u8> = seg(0xDB, &p);
    let mut h: Vec<u8> = vec![0x00];
    h.extend_from_slice(&[0u8; 16]);
    let dht: Vec<u8> = seg(0xC4, &h);
    let data: Vec<u8> = jpeg(&[sof0(8, 8, &[(1, 0x11, 0)]), dqt, dht,
                              seg(0xDA, &[1, 1, 0, 0, 63, 0])]);
    assert!(decode(&data).is_err(), "an empty entropy stream must not decode");
}

// ---- resampling kernels -------------------------------------------------
// The decoder only reaches these through real fixtures; the edge cases below
// (odd widths, a 1-pixel plane, odd heights) are exactly where an off-by-one
// would read past the plane.

mod upsample_units {
    use crate::jpeg::decode::upsample::{crop, upsample};

    #[test]
    fn crop_takes_the_leftmost_columns() {
        // 3-pixel-wide rows padded to 4
        let plane: Vec<u8> = vec![1, 2, 3, 9, 4, 5, 6, 9];
        assert_eq!(crop(&plane, 4, 3, 2), vec![1, 2, 3, 4, 5, 6]);
    }

    #[test]
    fn zero_sampling_factors_are_refused() {
        assert!(upsample(&[0u8; 16], 4, 4, 0, 1, 1, 1, 4, 4).is_none());
        assert!(upsample(&[0u8; 16], 4, 4, 1, 0, 1, 1, 4, 4).is_none());
    }

    #[test]
    fn h2v2_doubles_a_plane() {
        // 2x2 plane → 4x4 output; a constant plane must stay constant
        let plane: Vec<u8> = vec![50u8; 4];
        let out: Vec<u8> = upsample(&plane, 2, 2, 1, 1, 2, 2, 4, 4).expect("h2v2");
        assert_eq!(out.len(), 16);
        assert!(out.iter().all(|&v| v == 50), "a flat plane must resample flat, got {out:?}");
    }

    #[test]
    fn h2v2_handles_an_odd_output_width() {
        // w=3 exercises the `i*2+1 < w` guard on the last column
        let plane: Vec<u8> = vec![10u8; 4];
        let out: Vec<u8> = upsample(&plane, 2, 2, 1, 1, 2, 2, 3, 4).expect("h2v2 odd");
        assert_eq!(out.len(), 12);
        assert!(out.iter().all(|&v| v == 10));
    }

    #[test]
    fn h2v2_handles_an_odd_output_height() {
        // oh=3 takes the dy=0 branch on the final row
        let plane: Vec<u8> = vec![20u8; 4];
        let out: Vec<u8> = upsample(&plane, 2, 2, 1, 1, 2, 2, 4, 3).expect("h2v2 odd h");
        assert_eq!(out.len(), 12);
        assert!(out.iter().all(|&v| v == 20));
    }

    #[test]
    fn h2v1_doubles_width_only() {
        let plane: Vec<u8> = vec![80u8; 4];
        let out: Vec<u8> = upsample(&plane, 2, 2, 1, 1, 2, 1, 4, 2).expect("h2v1");
        assert_eq!(out.len(), 8);
        assert!(out.iter().all(|&v| v == 80));
    }

    #[test]
    fn h2v1_handles_a_one_pixel_wide_plane() {
        // pw=1 makes every `min(pw - 1)` clamp hit the same byte
        let plane: Vec<u8> = vec![33u8; 1];
        let out: Vec<u8> = upsample(&plane, 1, 1, 1, 1, 2, 1, 2, 1).expect("h2v1 narrow");
        assert_eq!(out, vec![33, 33]);
    }

    #[test]
    fn h2v1_handles_an_odd_width() {
        let plane: Vec<u8> = vec![60u8; 3];
        let out: Vec<u8> = upsample(&plane, 3, 1, 1, 1, 2, 1, 5, 1).expect("h2v1 odd");
        assert_eq!(out.len(), 5);
        assert!(out.iter().all(|&v| v == 60));
    }

    #[test]
    fn plain_kernel_replicates_for_exotic_ratios() {
        // 4:1 horizontal, 1:1 vertical — neither fancy kernel applies
        let plane: Vec<u8> = vec![1, 2, 3, 4];
        let out: Vec<u8> = upsample(&plane, 4, 1, 1, 1, 4, 1, 16, 1).expect("plain");
        assert_eq!(out.len(), 16);
        // nearest neighbour: each source pixel repeated four times
        assert_eq!(out, vec![1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4]);
    }

    #[test]
    fn plain_kernel_handles_vertical_replication() {
        // 1:2 vertical
        let plane: Vec<u8> = vec![7, 8];
        let out: Vec<u8> = upsample(&plane, 2, 1, 1, 1, 1, 2, 2, 2).expect("plain vertical");
        assert_eq!(out.len(), 4);
        assert_eq!(out, vec![7, 8, 7, 8], "rows repeat, columns stay");
    }
}
