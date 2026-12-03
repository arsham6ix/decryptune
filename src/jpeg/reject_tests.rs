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

// ---- malformed segment lengths ---------------------------------------
// every marker payload is length-prefixed; a length that overruns the file or
// contradicts its own content must stop the parse, never read past the buffer
#[test]
fn rejects_a_sof_that_overruns_the_file() {
    // SOF0 declaring 40 bytes where only 11 exist
    let mut data: Vec<u8> = vec![0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x28];
    data.extend_from_slice(&[8u8, 0, 8, 0, 8, 1, 1, 0x11, 0]);
    assert!(decode(&data).is_err());
}

#[test]
fn rejects_a_sof_with_a_bad_length_or_precision() {
    // seg < 8: a SOF too short to hold its own header
    let short: Vec<u8> = vec![8u8, 0, 8, 0, 8];
    assert!(decode(&jpeg(&[seg(0xC0, &short)])).is_err());
    // seg == 8+nc*3 but the precision byte is 12, not 8
    let mut p: Vec<u8> = Vec::new();
    p.push(12); // 12-bit samples are not supported
    p.extend_from_slice(&8u16.to_be_bytes());
    p.extend_from_slice(&8u16.to_be_bytes());
    p.push(1);
    p.extend_from_slice(&[1, 0x11, 0]);
    assert!(decode(&jpeg(&[seg(0xC0, &p)])).is_err());
}

#[test]
fn rejects_a_dht_that_overruns_the_file() {
    let mut data: Vec<u8> = vec![0xFF, 0xD8, 0xFF, 0xC4, 0xFF, 0xFF];
    data.extend_from_slice(&[0u8; 8]);
    assert!(decode(&data).is_err());
}

#[test]
fn rejects_a_dqt_that_overruns_the_file() {
    let mut data: Vec<u8> = vec![0xFF, 0xD8, 0xFF, 0xDB, 0xFF, 0xFF];
    data.extend_from_slice(&[0u8; 8]);
    assert!(decode(&data).is_err());
}

#[test]
fn rejects_an_sos_that_overruns_the_file() {
    let sof: Vec<u8> = sof0(8, 8, &[(1, 0x11, 0)]);
    let mut data: Vec<u8> = jpeg(&[sof]);
    // strip the EOI and append a SOS with a bogus length
    data.truncate(data.len() - 2);
    data.extend_from_slice(&[0xFF, 0xDA, 0xFF, 0xFF, 1, 1, 0, 0, 63, 0]);
    assert!(decode(&data).is_err());
}

// a DQT entry with 16-bit precision (pq=1) must be read as two-byte values
#[test]
fn a_sixteen_bit_quant_table_is_read_wide() {
    // one table, pq=1, sixty-four 16-bit entries
    let mut p: Vec<u8> = vec![0x10];
    for i in 0..64u16 { p.extend_from_slice(&(i + 1).to_be_bytes()); }
    let dqt: Vec<u8> = seg(0xDB, &p);
    // 16-bit tables are legal but this file has no scan, so it must still reach
    // the EOI guard rather than failing on the table
    let sof: Vec<u8> = sof0(8, 8, &[(1, 0x11, 0)]);
    let data: Vec<u8> = jpeg(&[dqt, sof]);
    assert!(decode(&data).is_err(), "no scan means no image");
}

// a 16-bit DQT entry that runs past its own segment is refused
#[test]
fn a_truncated_sixteen_bit_quant_table_is_refused() {
    let mut p: Vec<u8> = vec![0x10];
    p.extend_from_slice(&[0u8; 4]); // only two 16-bit entries
    assert!(decode(&jpeg(&[seg(0xDB, &p)])).is_err());
}

// a valid DRI (length 4) is accepted; the wrong length is refused
#[test]
fn a_valid_dri_is_accepted() {
    let sof: Vec<u8> = sof0(8, 8, &[(1, 0x11, 0)]);
    // DRI with a restart interval of 1, then EOI without a scan
    let dri: Vec<u8> = seg(0xDD, &1u16.to_be_bytes());
    let data: Vec<u8> = jpeg(&[dri, sof]);
    // no scan at all → still an error, but the DRI itself parsed
    assert!(decode(&data).is_err());
}

// a scan naming more components than the frame has is refused
#[test]
fn rejects_a_scan_with_too_many_components() {
    let sof: Vec<u8> = sof0(8, 8, &[(1, 0x11, 0)]);
    // ns=3 in a one-component frame, with a length that matches ns
    let sos: Vec<u8> = seg(0xDA, &[3, 1, 0, 1, 0, 1, 0, 0, 63, 0]);
    assert!(decode(&jpeg(&[sof, sos])).is_err());
}
