// Guard tests for the container primitives and the small leaf modules: the
// largesize header form, the chi² zero-length shortcut, the tag and cover caps,
// and the encoder's own range checks. None of these is reachable through the
// e2e surface — a real file never carries a 4GB box or a 32MB title.

#[cfg(test)]
mod tests {
    use crate::boxes::{header_len, parse, parse_full, write_header, Writer, MAX_BOXES};
    use crate::process::{chi2, chi2_hist};

    // ---- the largesize (64-bit) header form ------------------------------
    #[test]
    fn largesize_header_is_chosen_above_the_u32_range() {
        // header_len switches to 16 exactly when content + 8 overflows u32
        assert_eq!(header_len(0), 8);
        assert_eq!(header_len(u32::MAX as usize - 8), 8, "largest u32 box");
        assert_eq!(header_len(u32::MAX as usize - 7), 16, "one byte over");
    }

    #[test]
    fn write_header_emits_the_largesize_form() {
        let mut out: Vec<u8> = Vec::new();
        write_header(&mut out, b"mdat", u32::MAX as usize - 7);
        assert_eq!(out.len(), 16, "a 16-byte header");
        assert_eq!(&out[..4], &1u32.to_be_bytes(), "size 1 marks the largesize form");
        assert_eq!(&out[4..8], b"mdat");
        assert_eq!(u64::from_be_bytes(out[8..16].try_into().unwrap()),
                   (u32::MAX as u64 - 7) + 16, "largesize counts its own header");
    }

    #[test]
    fn writer_count_mode_matches_the_byte_buffer() {
        // the measure pass must add exactly what the buffer pass writes
        let payload: &[u8] = b"abcdef";
        let mut buf: Vec<u8> = vec![0u8; 64];
        let mut w: Writer<'_> = Writer::Buf { buf: &mut buf, pos: 0 };
        w.header(b"moov", payload.len());
        w.put(payload);
        let n: usize = w.len();
        let mut c: Writer<'_> = Writer::Count(0);
        c.header(b"moov", payload.len());
        c.put(payload);
        assert_eq!(c.len(), n, "Count and Buf must agree on the size");
    }

    #[test]
    fn writer_largesize_matches_the_count_mode() {
        let big: usize = u32::MAX as usize - 7;
        let mut buf: Vec<u8> = vec![0u8; 16];
        let mut w: Writer<'_> = Writer::Buf { buf: &mut buf, pos: 0 };
        w.header(b"mdat", big);
        let mut c: Writer<'_> = Writer::Count(0);
        c.header(b"mdat", big);
        assert_eq!(c.len(), w.len());
    }

    // a largesize box whose 64-bit size is truncated must stop the walk
    #[test]
    fn truncated_largesize_box_is_not_complete() {
        let mut data: Vec<u8> = Vec::new();
        data.extend_from_slice(&1u32.to_be_bytes());
        data.extend_from_slice(b"mdat");
        data.extend_from_slice(&[0u8; 4]); // only four of the eight size bytes
        let (boxes, complete): (Vec<_>, bool) = parse_full(&data, 0, data.len());
        assert!(boxes.is_empty());
        assert!(!complete);
    }

    // a valid 64-bit box: size 1 in the u32 slot, then the real largesize at +8.
    // The parser reads the typ at +4 and skips the 16-byte header.
    #[test]
    fn largesize_box_parses_with_a_sixteen_byte_header() {
        let mut data: Vec<u8> = Vec::new();
        data.extend_from_slice(&1u32.to_be_bytes());        // "see largesize"
        data.extend_from_slice(b"free");                    // typ
        data.extend_from_slice(&((16u64 + 13).to_be_bytes())); // header + 13 bytes
        data.extend_from_slice(&[7u8; 13]);
        let boxes: Vec<_> = parse(&data, 0, data.len());
        assert_eq!(boxes.len(), 1);
        assert_eq!(boxes[0].content_start, 16, "content starts after the wide header");
        assert_eq!(boxes[0].end, data.len());
    }

    // a box that claims a size below its own header, or one that runs past the
    // end of the file, both stop the walk as incomplete
    #[test]
    fn an_undersized_or_overrunning_box_stops_the_walk() {
        // size 4 is smaller than the 8-byte header
        let mut short: Vec<u8> = Vec::new();
        short.extend_from_slice(&4u32.to_be_bytes());
        short.extend_from_slice(b"free");
        let (boxes, complete): (Vec<_>, bool) = parse_full(&short, 0, short.len());
        assert!(boxes.is_empty(), "a box smaller than its header is not a box");
        assert!(!complete);

        // a 100-byte box with only 16 bytes behind it
        let mut over: Vec<u8> = Vec::new();
        over.extend_from_slice(&100u32.to_be_bytes());
        over.extend_from_slice(b"free");
        over.extend_from_slice(&[0u8; 8]);
        let (boxes, complete): (Vec<_>, bool) = parse_full(&over, 0, over.len());
        assert!(boxes.is_empty(), "a box past the end is not complete");
        assert!(!complete);
    }

    // ---- MAX_BOXES saturation -------------------------------------------
    // (a real 2M-box stream would need 16MB of input; the cap is checked by
    // building a stream of zero-size boxes? — zero size means "to EOF", so use
    // the smallest legal header: size 8, no payload)
    #[test]
    fn parse_stops_at_the_box_cap() {
        let n: usize = MAX_BOXES + 1;
        let mut data: Vec<u8> = Vec::with_capacity(n * 8);
        for _ in 0..n {
            data.extend_from_slice(&8u32.to_be_bytes());
            data.extend_from_slice(b"free");
        }
        let (boxes, complete): (Vec<_>, bool) = parse_full(&data, 0, data.len());
        assert_eq!(boxes.len(), MAX_BOXES, "the walk must stop at the cap");
        assert!(!complete, "a saturated walk is not a complete walk");
    }

    // ---- chi² zero-length shortcut --------------------------------------
    #[test]
    fn chi2_of_an_empty_slice_is_zero() {
        assert_eq!(chi2(&[]), 0.0, "no bytes means no statistic, not a division by zero");
        assert_eq!(chi2_hist(&[0u64; 256], 0), 0.0);
    }

    // ---- cover caps ------------------------------------------------------
    #[test]
    fn an_oversized_cover_is_refused() {
        let raw: Vec<u8> = vec![0u8; 32 * 1024 * 1024 + 1];
        assert!(matches!(crate::cover::prepare(&raw), Err(crate::Err::CoverTooLarge)));
    }

    #[test]
    fn a_cover_that_is_neither_jpeg_nor_png_is_refused() {
        assert!(matches!(crate::cover::prepare(b"GIF89a"), Err(crate::Err::BadCover)));
        assert!(matches!(crate::cover::prepare(b""), Err(crate::Err::BadCover)));
    }

    // ---- tag caps --------------------------------------------------------
    #[test]
    fn an_oversized_tag_is_refused() {
        let mut m: crate::meta::CoreMeta = blank_meta();
        m.title = Some("x".repeat(32 * 1024 * 1024 + 1));
        let mut buf: Vec<u8> = vec![0u8; 64];
        let mut w: Writer<'_> = Writer::Buf { buf: &mut buf, pos: 0 };
        assert!(matches!(crate::meta::append_moov_with_meta(&mut w, b"", &m), Err(crate::Err::TagTooLarge)));
    }

    fn blank_meta() -> crate::meta::CoreMeta {
        crate::meta::CoreMeta {
            title: None, date: None, artists: None, isrc: None, track: None,
            track_total: None, disc: None, disc_total: None, album: None, genre: None,
            lyrics: None, composer: None, cover: None, cover_ready: None
        }
    }

    #[test]
    fn an_oversized_freeform_name_is_refused() {
        let mut m: crate::meta::CoreMeta = blank_meta();
        m.isrc = Some("x".repeat(32 * 1024 * 1024 + 1));
        let mut buf: Vec<u8> = vec![0u8; 64];
        let mut w: Writer<'_> = Writer::Buf { buf: &mut buf, pos: 0 };
        assert!(matches!(crate::meta::append_moov_with_meta(&mut w, b"", &m), Err(crate::Err::TagTooLarge)));
    }

    // an artist list pushes every name plus the album-artist aART
    #[test]
    fn a_multi_artist_list_writes_every_name_and_aart() {
        let mut m: crate::meta::CoreMeta = blank_meta();
        m.artists = Some(vec!["one".into(), "two".into()]);
        let mut buf: Vec<u8> = vec![0u8; 4096];
        let mut w: Writer<'_> = Writer::Buf { buf: &mut buf, pos: 0 };
        crate::meta::append_moov_with_meta(&mut w, b"", &m).expect("append");
        let n: usize = w.len();
        let out: &[u8] = &buf[..n];
        let art: [u8; 4] = [0xA9, b'A', b'R', b'T']; // the ©ART fourcc
        let arts: usize = out.windows(4).filter(|x| *x == art).count();
        assert_eq!(arts, 2, "one artist tag per artist, got {arts}");
        assert!(out.windows(4).any(|x| x == b"aART"), "the album artist must be the first one");
    }

    // a cover given as a path is read from disk; a missing path is its own code
    #[test]
    fn a_missing_cover_path_is_its_own_error() {
        let mut m: crate::meta::CoreMeta = blank_meta();
        m.cover = Some(crate::meta::RawCover::Path("\0/definitely/not/here.jpg".into()));
        assert!(matches!(crate::meta::pre_resolve_cover(&mut m), Err(crate::Err::CoverNotFound)));
    }

    // ---- cover prepare: PNG passthrough and a fitting JPEG --------------
    #[test]
    fn a_png_cover_passes_through_zero_copy() {
        let raw: Vec<u8> = [&[0x89, 0x50, 0x4E, 0x47][..], &[0u8; 16]].concat();
        let c: crate::meta::Cover<'_> = crate::cover::prepare(&raw).expect("a PNG is accepted as-is");
        assert_eq!(c.kind, 14, "PNG is ilst type 14");
        assert_eq!(c.data.as_ref(), &raw[..], "and is not re-encoded");
    }

    // a JPEG that already fits MAX_EDGE must come back untouched
    #[test]
    fn a_fitting_jpeg_passes_through() {
        let pix: Vec<u8> = vec![90u8; 16 * 16];
        let jpg: Vec<u8> = crate::jpeg::encode(&pix, 16, 16, 1).expect("encode");
        let c: crate::meta::Cover<'_> = crate::cover::prepare(&jpg).expect("a small JPEG is accepted");
        assert_eq!(c.kind, 13, "JPEG is ilst type 13");
        assert_eq!(c.data.as_ref(), &jpg[..], "a fitting JPEG must not be re-encoded");
    }

    // a tall JPEG (h > MAX_EDGE, w <= MAX_EDGE) must also be downscaled —
    // the guard is `w <= MAX_EDGE && h <= MAX_EDGE`, so a tall one falls out
    #[test]
    fn a_tall_jpeg_is_downscaled_too() {
        let (w, h): (usize, usize) = (40, 1200);
        let pix: Vec<u8> = vec![40u8; w * h];
        let jpg: Vec<u8> = crate::jpeg::encode(&pix, w, h, 1).expect("encode");
        let c: crate::meta::Cover<'_> = crate::cover::prepare(&jpg).expect("prepare");
        let (dw, dh, _, _): (usize, usize, usize, Vec<u8>) =
            crate::jpeg::decode(c.data.as_ref()).expect("the re-encode must decode");
        assert_eq!(dw.max(dh), 1000, "the long edge is capped");
    }

    // an oversized JPEG is downscaled and re-encoded, never passed through
    #[test]
    fn an_oversized_jpeg_is_downscaled() {
        let (w, h): (usize, usize) = (1200, 40);
        let pix: Vec<u8> = vec![40u8; w * h];
        let jpg: Vec<u8> = crate::jpeg::encode(&pix, w, h, 1).expect("encode");
        let c: crate::meta::Cover<'_> = crate::cover::prepare(&jpg).expect("prepare");
        assert_eq!(c.kind, 13);
        let (dw, dh, dch, _): (usize, usize, usize, Vec<u8>) =
            crate::jpeg::decode(c.data.as_ref()).expect("the re-encode must decode");
        assert_eq!(dch, 1);
        assert_eq!(dw.max(dh), 1000, "the long edge is capped at MAX_EDGE");
    }

    // ---- all tag fields land in the ilst --------------------------------
    #[test]
    fn every_tag_field_is_written() {
        let mut m: crate::meta::CoreMeta = blank_meta();
        m.title = Some("t".into());
        m.date = Some("2026".into());
        m.artists = Some(vec!["a".into()]);
        m.isrc = Some("ISRC123".into());
        m.track = Some(3);
        m.track_total = Some(9);
        m.disc = Some(1);
        m.disc_total = Some(2);
        m.album = Some("al".into());
        m.genre = Some("g".into());
        m.lyrics = Some("l".into());
        m.composer = Some("c".into());
        m.cover_ready = Some((vec![0xFF, 0xD8, 0xFF, 0xD9], 13));
        let mut buf: Vec<u8> = vec![0u8; 8192];
        let mut w: Writer<'_> = Writer::Buf { buf: &mut buf, pos: 0 };
        crate::meta::append_moov_with_meta(&mut w, b"", &m).expect("append");
        let n: usize = w.len();
        let out: &[u8] = &buf[..n];
        for fourcc in [b"trkn", b"disk", b"covr", b"data", b"ilst"] {
            assert!(out.windows(4).any(|x| x == fourcc),
                    "missing {fourcc:?} in the ilst");
        }
        for tag in [[0xA9u8, b'n', b'a', b'm'], [0xA9, b'd', b'a', b'y'], [0xA9, b'a', b'l', b'b'],
                    [0xA9, b'g', b'e', b'n'], [0xA9, b'l', b'y', b'r'], [0xA9, b'w', b'r', b't']] {
            assert!(out.windows(4).any(|x| x == tag), "missing tag {tag:?}");
        }
        assert!(out.windows(4).any(|x| x == b"----"), "the ISRC freeform item must be written");
    }

    // a raw cover that was never pre-resolved is materialized and prepared lazily
    #[test]
    fn an_unprepared_cover_is_prepared_at_build_time() {
        let jpg: Vec<u8> = crate::jpeg::encode(&[7u8; 64], 8, 8, 1).expect("encode");
        let mut m: crate::meta::CoreMeta = blank_meta();
        m.cover = Some(crate::meta::RawCover::Bytes(jpg));
        assert!(m.cover_ready.is_none(), "nothing prepared yet");
        let mut buf: Vec<u8> = vec![0u8; 8192];
        let mut w: Writer<'_> = Writer::Buf { buf: &mut buf, pos: 0 };
        crate::meta::append_moov_with_meta(&mut w, b"", &m).expect("append");
        let n: usize = w.len();
        assert!(buf[..n].windows(4).any(|x| x == b"covr"), "the lazy cover must reach the ilst");
    }

    #[test]
    fn pre_resolve_cover_is_idempotent() {
        let jpg: Vec<u8> = crate::jpeg::encode(&[7u8; 64], 8, 8, 1).expect("encode");
        let mut m: crate::meta::CoreMeta = blank_meta();
        m.title = Some("t".into());
        m.cover = Some(crate::meta::RawCover::Bytes(jpg));
        crate::meta::pre_resolve_cover(&mut m).expect("first resolve");
        crate::meta::pre_resolve_cover(&mut m).expect("second resolve");
    }

    // ---- jpeg encoder's own range checks --------------------------------
    #[test]
    fn encoder_refuses_bad_channels() {
        // ch = 2 and ch = 4 are not encodable
        assert!(matches!(crate::jpeg::encode(&[0u8; 16], 2, 2, 2), Err(crate::Err::BadCover)));
        assert!(matches!(crate::jpeg::encode(&[0u8; 16], 2, 2, 4), Err(crate::Err::BadCover)));
        // and a pixel buffer too short for the declared dimensions
        assert!(matches!(crate::jpeg::encode(&[0u8; 3], 4, 4, 1), Err(crate::Err::BadCover)));
    }
}
