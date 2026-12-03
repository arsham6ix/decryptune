// Box-spam saturation: every parser stops at MAX_BOXES and every caller must
// treat a saturated parse as hostile. A real file never carries two million
// boxes, so none of these arms had a test. Each case builds the smallest
// buffer that saturates the cap (8-byte boxes, 16 MB) and asks the caller to
// refuse it.

#[cfg(test)]
mod tests {
    use crate::boxes::{parse_full, write_header, MAX_BOXES};

    // `n` empty boxes = n * 8 bytes; the parse stops exactly at MAX_BOXES
    fn spam(n: usize) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::with_capacity(n * 8);
        for _ in 0..n {
            out.extend_from_slice(&8u32.to_be_bytes());
            out.extend_from_slice(b"free");
        }
        out
    }

    fn box_bytes(typ: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        write_header(&mut out, typ, payload.len());
        out.extend_from_slice(payload);
        out
    }

    // exactly MAX_BOXES boxes end the walk by running out of input, which IS a
    // complete read — the cap only truncates when more input follows
    #[test]
    fn a_saturated_parse_is_never_complete() {
        let exact: Vec<u8> = spam(MAX_BOXES);
        let (boxes, complete): (Vec<_>, bool) = parse_full(&exact, 0, exact.len());
        assert_eq!(boxes.len(), MAX_BOXES);
        assert!(complete, "MAX_BOXES exactly consumes the file");

        let over: Vec<u8> = spam(MAX_BOXES + 1);
        let (boxes, complete): (Vec<_>, bool) = parse_full(&over, 0, over.len());
        assert_eq!(boxes.len(), MAX_BOXES);
        assert!(!complete, "a capped walk cannot claim to have read the file");
    }

    #[test]
    fn polish_refuses_a_box_spam_file() {
        let data: Vec<u8> = spam(MAX_BOXES);
        assert!(crate::polish::polish(&data).is_none(),
                "a saturated top-level parse is not a layout to rewrite");
    }

    #[test]
    fn polish_refuses_a_box_spam_moov() {
        let children: Vec<u8> = spam(MAX_BOXES);
        let mut data: Vec<u8> = Vec::new();
        data.extend_from_slice(&box_bytes(b"ftyp", b"M4A \0\0\0\0M4A mp42isom"));
        data.extend_from_slice(&box_bytes(b"moov", &children));
        data.extend_from_slice(&box_bytes(b"mdat", &[0u8; 8]));
        assert!(crate::polish::polish(&data).is_none(),
                "a moov with two million children must not be rebuilt");
    }

    #[test]
    fn defrag_refuses_a_box_spam_file() {
        let data: Vec<u8> = spam(MAX_BOXES);
        assert!(matches!(crate::defrag::defragment(&data), Err(crate::Err::ClassicUnsupported)));
    }

    #[test]
    fn defrag_refuses_a_box_spam_moov() {
        let children: Vec<u8> = spam(MAX_BOXES);
        let mut data: Vec<u8> = Vec::new();
        data.extend_from_slice(&box_bytes(b"ftyp", b"M4A \0\0\0\0M4A mp42isom"));
        data.extend_from_slice(&box_bytes(b"moov", &children));
        data.extend_from_slice(&box_bytes(b"moof", &box_bytes(b"traf", &[0u8; 8])));
        assert!(matches!(crate::defrag::defragment(&data), Err(crate::Err::ClassicUnsupported)));
    }

    #[test]
    fn the_decrypt_walk_refuses_a_box_spam_file() {
        let data: Vec<u8> = spam(MAX_BOXES);
        assert!(matches!(crate::process::measure(&data, None), Err(crate::Err::InvalidMp4)));
    }

    #[test]
    fn the_sanitizer_passes_box_spam_through_verbatim() {
        // rebuild_container refuses to sanitize a saturated container and
        // returns its bytes untouched rather than allocating a second copy
        let children: Vec<u8> = spam(MAX_BOXES);
        let out: Vec<u8> = crate::process::rebuild_container(&children, 0, children.len(), 0);
        assert_eq!(out.len(), children.len(), "the raw bytes pass through");
    }

    #[test]
    fn the_tag_writer_refuses_a_box_spam_moov() {
        let children: Vec<u8> = spam(MAX_BOXES);
        let meta: crate::meta::CoreMeta = crate::meta::CoreMeta {
            title: Some("t".into()), date: None, artists: None, isrc: None, track: None,
            track_total: None, disc: None, disc_total: None, album: None, genre: None,
            lyrics: None, composer: None, cover: None, cover_ready: None
        };
        let mut buf: Vec<u8> = vec![0u8; 64];
        let mut w: crate::boxes::Writer<'_> = crate::boxes::Writer::Buf { buf: &mut buf, pos: 0 };
        assert!(matches!(crate::meta::append_moov_with_meta(&mut w, &children, &meta),
                         Err(crate::Err::InvalidMp4)),
                "a saturated udta map cannot be trusted");
    }

    #[test]
    fn a_box_spam_traf_is_treated_as_opaque() {
        // a moof whose traf parses to the cap: the planner must not try to
        // decrypt it, and the fragment passes through
        let traf_children: Vec<u8> = spam(MAX_BOXES);
        let mut data: Vec<u8> = Vec::new();
        data.extend_from_slice(&box_bytes(b"ftyp", b"M4A \0\0\0\0M4A mp42isom"));
        data.extend_from_slice(&box_bytes(b"moov", &{
            let mut p: Vec<u8> = vec![0u8; 8];
            p.extend_from_slice(&1000u32.to_be_bytes());
            p.extend_from_slice(&0u32.to_be_bytes());
            p.extend_from_slice(&[0u8; 80]);
            box_bytes(b"mvhd", &p)
        }));
        data.extend_from_slice(&box_bytes(b"moof", &box_bytes(b"traf", &traf_children)));
        data.extend_from_slice(&box_bytes(b"mdat", &[0u8; 8]));
        let len: usize = crate::process::measure(&data, None).expect("measure");
        let mut buf: Vec<u8> = vec![0u8; len];
        let stats: Vec<_> = crate::process::build(&data, None, false, None, &mut buf).expect("build");
        assert!(!stats.is_empty(), "the mdat is still staged");
        assert!(!stats[0].encrypted, "a saturated traf must never be decrypted");
    }
}
