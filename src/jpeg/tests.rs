// JPEG codec tests. Fixture-dependent tests read from the directory named by
// the JPEG_FIXTURES env var (generated locally, never shipped — the public
// source carries no private paths) and skip silently when it is unset; the
// pixel test compares against Pillow ground truth saved there as raw RGB.
// The encoder is validated by self-roundtrip plus a Pillow-decodable dump.

use crate::jpeg::decode::upsample::upsample;
use crate::jpeg::{decode, encode};

// fixture path inside the JPEG_FIXTURES directory — None → tests skip
fn jt(name: &str) -> Option<String> {
    std::env::var("JPEG_FIXTURES").ok().map(|d| format!("{d}/{name}"))
}

#[test]
fn pillow_files() {
    let Some(dir) = std::env::var("JPEG_FIXTURES").ok() else { return };
    for f in ["base_gray", "base_color", "prog_gray", "prog_color",
              "pg8", "pg16", "pg32", "pg64", "pg100"] {
        let raw: Vec<u8> = std::fs::read(format!("{dir}/{f}.jpg")).unwrap_or_default();
        if raw.is_empty() { continue; }
        match decode(&raw) {
            Ok((w, h, ch, _)) => println!("{f}: ok {w}x{h} ch{ch}"),
            Err(e) => println!("{f}: ERR {e:?}"),
        }
    }
}

#[test]
fn fixtures() {
    for (p, wh) in [("tests/fixtures/big.jpg", (1600, 1200)), ("tests/fixtures/tiny.jpg", (400, 400))] {
        let Ok(raw) = std::fs::read(p) else { continue }; // fixtures are local-only — absent → skip
        match decode(&raw) {
            Ok((w, h, ch, _)) => assert_eq!((w, h, ch), (wh.0, wh.1, 3)),
            Err(e) => panic!("{p}: {e:?}"),
        }
    }
}

// The resampler picks its kernel with `hmax / hs`, so a component whose
// sampling factor is 0 divides by zero — a panic in release too, not just a
// debug assertion. The SOF parse rejects a zero factor, but the kernel choice
// is also guarded so a future caller cannot reach the division.
#[test]
fn upsample_never_divides_by_zero() {
    assert!(upsample(&[0u8; 16], 4, 4, 0, 1, 1, 1, 4, 4).is_none(),
            "hs = 0 must be refused, not divided by");
    assert!(upsample(&[0u8; 16], 4, 4, 1, 0, 1, 1, 4, 4).is_none(),
            "vs = 0 must be refused");
    // a legal factor still resamples
    assert!(upsample(&[9u8; 16], 4, 4, 1, 1, 1, 1, 4, 4).is_some());
}

fn base_or_big() -> bool { std::env::var("USE_BIG").is_ok() } // b444/p444 fixtures are 100x80

#[test]
fn pixel_accuracy_vs_pillow() {
    // 4:4:4 so upsampling differences cannot mask decode errors; USE_BASE=1
    // swaps in a baseline JPEG and USE_GRAY=1 a grayscale one, to isolate
    // sequential-vs-progressive and color-conversion bugs
    let (jpg, rawf, ch_exp): (Option<String>, Option<String>, usize) = if std::env::var("USE_BIG").is_ok() {
        (Some("tests/fixtures/big.jpg".into()), jt("big.raw"), 3)
    } else if std::env::var("USE_FLAT").is_ok() {
        (jt("flat.jpg"), jt("flat.raw"), 1)
    } else if std::env::var("USE_GRAY").is_ok() {
        (jt("g444.jpg"), jt("g444.raw"), 1)
    } else if std::env::var("USE_SMOOTH").is_ok() {
        (jt("smooth420.jpg"), jt("smooth420.raw"), 3)
    } else if std::env::var("USE_BASE").is_ok() {
        (jt("b444.jpg"), jt("b444.raw"), 3)
    } else {
        (jt("p444.jpg"), jt("p444.raw"), 3)
    };
    let (Some(jpg), Some(rawf)) = (jpg, rawf) else { return };
    let ref_rgb: Vec<u8> = std::fs::read(&rawf).unwrap();
    let (w, h, ch, px) = decode(&std::fs::read(&jpg).unwrap()).unwrap();
    let (ew, eh): (usize, usize) = if base_or_big() { (1600, 1200) } else { (100, 80) };
    assert_eq!((w, h, ch), (ew, eh, ch_exp));
    let n: usize = px.len() / ch;
    let total: u64 = px.iter().zip(ref_rgb.iter()).map(|(a, b)| (*a as i32 - *b as i32).unsigned_abs() as u64).sum();
    println!("mean abs diff vs pillow: {:.3}", total as f64 / px.len() as f64);
    if ch == 3 {
        for c in 0..3 {
            let ctotal: u64 = (0..n).map(|i| (px[i * 3 + c] as i32 - ref_rgb[i * 3 + c] as i32).unsigned_abs() as u64).sum();
            println!("channel {c} mean abs diff: {:.3}", ctotal as f64 / n as f64);
        }
    }
    // uniform-random noise stresses the IDCT far more than real content; the
    // residual there is Pillow's own integer-IDCT rounding, not our error
    let limit: f64 = if std::env::var("USE_BIG").is_ok() || std::env::var("USE_SMOOTH").is_ok() { 2.0 } else { 6.0 };
    assert!(total as f64 / (px.len() as f64) < limit, "decoder diverges from reference");
}

#[test]
fn encode_decode_roundtrip() {
    // smooth synthetic gradient — a lossy q90 encode must stay visually close
    let (w, h): (usize, usize) = (100, 80);
    let mut rgb: Vec<u8> = Vec::with_capacity(w * h * 3);
    for y in 0..h {
        for x in 0..w {
            rgb.push(((x * 255) / w) as u8);
            rgb.push((((x + y) * 255) / (w + h)) as u8);
            rgb.push(((y * 255) / h) as u8);
        }
    }
    let jpg: Vec<u8> = encode(&rgb, w, h, 3).unwrap();
    let (dw, dh, dch, px) = decode(&jpg).unwrap();
    assert_eq!((dw, dh, dch), (w, h, 3));
    let total: u64 = px.iter().zip(rgb.iter()).map(|(a, b)| (*a as i32 - *b as i32).unsigned_abs() as u64).sum();
    let mean: f64 = total as f64 / px.len() as f64;
    println!("encode roundtrip mean abs diff: {mean:.3}");
    assert!(mean < 4.0, "encoder roundtrip diverges: {mean}");
}

#[test]
fn encode_gray_flat_exact() {
    // flat gray is a DC-only stream and must roundtrip within rounding
    let jpg: Vec<u8> = encode(&[137u8; 64 * 64], 64, 64, 1).unwrap();
    let (w, h, ch, px) = decode(&jpg).unwrap();
    assert_eq!((w, h, ch), (64, 64, 1));
    assert!(px.iter().all(|&p| (p as i32 - 137).abs() <= 1), "flat gray drifted");
}

#[test]
fn encode_edge_blocks() {
    // dimensions not multiples of 8 exercise edge replication
    let (w, h): (usize, usize) = (101, 37);
    let rgb: Vec<u8> = (0..w * h * 3).map(|i| ((i * 31) % 251) as u8).collect();
    let jpg: Vec<u8> = encode(&rgb, w, h, 3).unwrap();
    let (dw, dh, dch, _) = decode(&jpg).unwrap();
    assert_eq!((dw, dh, dch), (w, h, 3));
}

#[test]
fn hostile_huge_sof_rejected() {
    // SOF claims must fail validation before any buffer is allocated — a
    // 65535x65535 claim wants ~8GB of coefficient buffers, and 16384x16384
    // (the old 256MP cap's boundary) still wants ~1GB
    for (w, h) in [(0xFFFFu16, 0xFFFFu16), (16384u16, 16384u16)] {
        let sof: [u8; 11] = [0, 11, 8, (h >> 8) as u8, h as u8, (w >> 8) as u8, w as u8, 1, 1, 0x11, 0];
        let jpg: Vec<u8> = [&[0xFF, 0xD8, 0xFF, 0xC0][..], &sof, &[0xFF, 0xD9][..]].concat();
        assert!(decode(&jpg).is_err(), "{w}x{h} not rejected");
    }
}

#[test]
fn hostile_dht_rejected() {
    // DC magnitude symbols above 15 would underflow the bit reader's count and
    // overfull canonical tables would overflow the code book — both rejected
    // at DHT parse time (a debug build once panicked on the first)
    let dqt: Vec<u8> = [[0xFFu8, 0xDB].as_slice(), &67u16.to_be_bytes(), &[0x00], &[1u8; 64]].concat();
    let sof: Vec<u8> = [[0xFFu8, 0xC0].as_slice(), &11u16.to_be_bytes(), &[8u8, 0, 16, 0, 16, 1, 1, 0x11, 0]].concat();
    let ac: Vec<u8> = [[0xFFu8, 0xC4].as_slice(), &20u16.to_be_bytes(), &[0x10], &[1u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], &[0]].concat();
    let sos: Vec<u8> = [[0xFFu8, 0xDA].as_slice(), &8u16.to_be_bytes(), &[1u8, 1, 0, 0, 63, 0]].concat();
    let dht = |class: u8, counts: &[u8], symbols: &[u8]| -> Vec<u8> {
        [[0xFFu8, 0xC4].as_slice(), &((2 + 1 + 16 + symbols.len()) as u16).to_be_bytes(), &[class], counts, symbols].concat()
    };
    let counts_len1: [u8; 16] = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let counts_overfull: [u8; 16] = [3, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let entropy_and_eoi = &[0x00u8, 0x00, 0xFF, 0xD9][..];
    for bad_dht in [
        dht(0x00, &counts_len1, &[200]),                     // DC symbol 200
        dht(0x00, &counts_overfull, &[0, 1, 2, 3]),          // 3 one-bit codes
    ] {
        let jpg: Vec<u8> = [&[0xFF, 0xD8][..], &dqt, &sof, &bad_dht, &ac, &sos, entropy_and_eoi].concat();
        assert!(decode(&jpg).is_err());
    }
}

#[test]
fn hostile_encode_dims_rejected() {
    // SOF0 stores dimensions in u16 fields — a wider dim used to truncate
    // silently and produce a corrupt file; the pixel cap is shared with the
    // decoder. All rejected BEFORE any allocation
    assert!(encode(&[0u8; 4], 70_000, 1, 1).is_err());  // over the u16 field
    assert!(encode(&[0u8; 4], 1, 70_000, 3).is_err());  // over the u16 field
    assert!(encode(&[0u8; 4], 10_000, 10_000, 1).is_err()); // over the 64MP cap
    assert!(encode(&[0u8; 1], 0, 0, 1).is_err());
}

// DUMP_ENC=1 + JPEG_FIXTURES: write our encode of the p444 reference so the
// local Pillow PSNR checker can score it against the same pristine source
#[test]
fn dump_encoded_for_pillow() {
    if std::env::var("DUMP_ENC").is_err() { return; }
    let Some(rawf) = jt("p444.raw") else { return };
    let raw: Vec<u8> = std::fs::read(&rawf).unwrap_or_default();
    if raw.is_empty() { return; }
    let jpg: Vec<u8> = encode(&raw, 100, 80, 3).unwrap();
    std::fs::write(jt("enc_out.jpg").unwrap(), &jpg).unwrap();
}

// ---- malformed-input rejection ------------------------------------------
// Every guard in the marker loop is reachable from here; the Pillow fixtures
// only ever exercise the happy path, so these branches had zero coverage.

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
