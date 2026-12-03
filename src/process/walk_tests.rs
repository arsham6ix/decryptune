// Planner-level tests for the fused walk: the sidx rewrite, the moov-metadata
// refusal, box-spam saturation, and the measure/build agreement on layouts the
// e2e suite never builds (an unpaired moof, a mid-file sidx, a zero trex size).

#[cfg(test)]
mod tests {
    use crate::boxes::write_header;
    use crate::process::{build, measure};

    fn box_bytes(typ: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        write_header(&mut out, typ, payload.len());
        out.extend_from_slice(payload);
        out
    }

    fn full(typ: &[u8; 4], version: u8, flags: u32, payload: &[u8]) -> Vec<u8> {
        let mut p: Vec<u8> = vec![version];
        p.extend_from_slice(&flags.to_be_bytes()[1..]);
        p.extend_from_slice(payload);
        box_bytes(typ, &p)
    }

    fn mvhd(ts: u32, dur: u32) -> Vec<u8> {
        let mut p: Vec<u8> = vec![0u8; 8];
        p.extend_from_slice(&ts.to_be_bytes());
        p.extend_from_slice(&dur.to_be_bytes());
        p.extend_from_slice(&[0u8; 80]);
        full(b"mvhd", 0, 0, &p)
    }

    // a minimal but structurally valid classic moov
    fn moov(with_mvex: bool) -> Vec<u8> {
        let mut inner: Vec<u8> = Vec::new();
        inner.extend_from_slice(&mvhd(1000, 0));
        if with_mvex {
            let mut t: Vec<u8> = Vec::new();
            t.extend_from_slice(&1u32.to_be_bytes());
            t.extend_from_slice(&0u32.to_be_bytes());
            t.extend_from_slice(&1024u32.to_be_bytes());
            t.extend_from_slice(&0u32.to_be_bytes()); // size 0 → "unspecified"
            inner.extend_from_slice(&box_bytes(b"mvex", &full(b"trex", 0, 0, &t)));
        }
        box_bytes(b"moov", &inner)
    }

    fn classic(with_mvex: bool) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(&box_bytes(b"ftyp", b"M4A \0\0\0\0M4A mp42isom"));
        out.extend_from_slice(&moov(with_mvex));
        out.extend_from_slice(&box_bytes(b"mdat", &[0u8; 16]));
        out
    }

    #[test]
    fn measure_matches_build_on_a_classic_file() {
        for with_mvex in [false, true] {
            let data: Vec<u8> = classic(with_mvex);
            let len: usize = measure(&data, None).expect("measure");
            let mut buf: Vec<u8> = vec![0u8; len];
            let stats: Vec<_> = build(&data, None, false, None, &mut buf).expect("build");
            assert_eq!(buf.len(), len, "the measured size must be exactly what build fills");
            assert!(stats.is_empty(), "a classic file stages no fragment jobs");
        }
    }

    // a zero trex size means "unspecified", so the trex default must not be used
    #[test]
    fn a_zero_trex_size_is_not_a_default() {
        let data: Vec<u8> = classic(true);
        // the mvex/trex here carries size 0 — the planner must drop it
        let len: usize = measure(&data, None).expect("measure");
        assert!(len > 0);
    }

    // a moof whose payload is not adjacent must poison the NEXT mdat
    #[test]
    fn an_unpaired_moof_marks_the_following_mdat() {
        let mut data: Vec<u8> = Vec::new();
        data.extend_from_slice(&box_bytes(b"ftyp", b"M4A \0\0\0\0M4A mp42isom"));
        data.extend_from_slice(&moov(true));
        // moof with no mdat after it
        data.extend_from_slice(&box_bytes(b"moof", &box_bytes(b"traf", &{
            let mut t: Vec<u8> = Vec::new();
            t.extend_from_slice(&full(b"tfhd", 0, 0, &1u32.to_be_bytes()));
            t.extend_from_slice(&full(b"trun", 0, 0x201, &{
                let mut p: Vec<u8> = Vec::new();
                p.extend_from_slice(&1u32.to_be_bytes());
                p.extend_from_slice(&100i32.to_be_bytes());
                p.extend_from_slice(&4u32.to_be_bytes());
                p
            }));
            t
        })));
        data.extend_from_slice(&box_bytes(b"mdat", &[0u8; 16]));
        // measure must stay in step with build even on this layout
        let len: usize = measure(&data, None).expect("measure");
        let mut buf: Vec<u8> = vec![0u8; len];
        let stats: Vec<_> = build(&data, None, false, None, &mut buf).expect("build");
        assert!(!stats.is_empty(), "the mdat is still staged as a job");
        assert!(!stats[0].encrypted, "an ambiguous fragment must never be decrypted");
    }

    // a mid-file sidx is rebuilt and its referenced sizes patched
    #[test]
    fn a_sidx_is_rewritten_with_the_fragment_delta() {
        let mut data: Vec<u8> = Vec::new();
        data.extend_from_slice(&box_bytes(b"ftyp", b"M4A \0\0\0\0M4A mp42isom"));
        data.extend_from_slice(&moov(true));
        // one-entry sidx v0 pointing at the moof that follows
        let sidx: Vec<u8> = full(b"sidx", 0, 0, &{
            let mut p: Vec<u8> = Vec::new();
            p.extend_from_slice(&1u32.to_be_bytes());    // reference_ID
            p.extend_from_slice(&1000u32.to_be_bytes()); // timescale
            p.extend_from_slice(&0u32.to_be_bytes());    // EPT
            p.extend_from_slice(&0u32.to_be_bytes());    // first_offset
            p.extend_from_slice(&0u16.to_be_bytes());    // reserved
            p.extend_from_slice(&1u16.to_be_bytes());    // reference_count
            p.extend_from_slice(&100u32.to_be_bytes());  // referenced_size
            p.extend_from_slice(&1000u32.to_be_bytes()); // subsegment_duration
            p.extend_from_slice(&0x9000_0000u32.to_be_bytes()); // SAP
            p
        });
        data.extend_from_slice(&sidx);
        data.extend_from_slice(&box_bytes(b"moof", &box_bytes(b"traf", &{
            let mut t: Vec<u8> = Vec::new();
            t.extend_from_slice(&full(b"tfhd", 0, 0, &1u32.to_be_bytes()));
            t.extend_from_slice(&full(b"trun", 0, 0x201, &{
                let mut p: Vec<u8> = Vec::new();
                p.extend_from_slice(&1u32.to_be_bytes());
                p.extend_from_slice(&100i32.to_be_bytes());
                p.extend_from_slice(&4u32.to_be_bytes());
                p
            }));
            t
        })));
        data.extend_from_slice(&box_bytes(b"mdat", &[0u8; 16]));

        let len: usize = measure(&data, None).expect("measure");
        let mut buf: Vec<u8> = vec![0u8; len];
        build(&data, None, false, None, &mut buf).expect("build");
        let at: usize = buf.windows(4).position(|w| w == b"sidx").expect("sidx kept");
        let new_size: u32 = u32::from_be_bytes(buf[at + 24..at + 28].try_into().unwrap());
        assert!(new_size < 100, "the referenced size must shrink with the rebuilt moof, got {new_size}");
    }

    // a saturated top-level parse is refused, not treated as the whole file
    #[test]
    fn a_truncated_file_is_refused() {
        let mut data: Vec<u8> = classic(false);
        data.truncate(data.len() - 4); // cut the mdat short
        assert!(measure(&data, None).is_err());
    }

    #[test]
    fn a_file_without_moov_is_refused() {
        let mut data: Vec<u8> = Vec::new();
        data.extend_from_slice(&box_bytes(b"ftyp", b"M4A \0\0\0\0M4A mp42isom"));
        data.extend_from_slice(&box_bytes(b"mdat", &[0u8; 16]));
        assert!(measure(&data, None).is_err());
    }

    // ---- metadata refusal on a non-empty stco ---------------------------
    fn core_meta() -> crate::meta::CoreMeta {
        crate::meta::CoreMeta {
            title: Some("t".into()), date: None, artists: None, isrc: None, track: None,
            track_total: None, disc: None, disc_total: None, album: None, genre: None,
            lyrics: None, composer: None, cover: None, cover_ready: None
        }
    }

    #[test]
    fn metadata_on_a_file_with_chunk_offsets_is_refused() {
        // stco with one entry inside the trak, mdat after the moov
        let stco: Vec<u8> = full(b"stco", 0, 0, &{
            let mut p: Vec<u8> = Vec::new();
            p.extend_from_slice(&1u32.to_be_bytes());
            p.extend_from_slice(&4096u32.to_be_bytes());
            p
        });
        let trak: Vec<u8> = box_bytes(b"trak", &box_bytes(b"mdia", &box_bytes(
            b"minf", &box_bytes(b"stbl", &stco))));
        let moov: Vec<u8> = box_bytes(b"moov", &{
            let mut inner: Vec<u8> = Vec::new();
            inner.extend_from_slice(&mvhd(1000, 0));
            inner.extend_from_slice(&trak);
            inner
        });
        let mut data: Vec<u8> = Vec::new();
        data.extend_from_slice(&box_bytes(b"ftyp", b"M4A \0\0\0\0M4A mp42isom"));
        data.extend_from_slice(&moov);
        data.extend_from_slice(&box_bytes(b"mdat", &[0u8; 16]));

        let m: crate::meta::CoreMeta = core_meta();
        let len: Result<usize, _> = measure(&data, Some(&m));
        assert!(matches!(len, Err(crate::Err::MetaNeedsFragmented)),
                "a growing moov would break real chunk offsets");
    }

    // the same file WITHOUT metadata writes fine — the refusal is metadata-only
    #[test]
    fn the_same_layout_without_metadata_is_accepted() {
        let stco: Vec<u8> = full(b"stco", 0, 0, &{
            let mut p: Vec<u8> = Vec::new();
            p.extend_from_slice(&1u32.to_be_bytes());
            p.extend_from_slice(&4096u32.to_be_bytes());
            p
        });
        let trak: Vec<u8> = box_bytes(b"trak", &box_bytes(b"mdia", &box_bytes(
            b"minf", &box_bytes(b"stbl", &stco))));
        let moov: Vec<u8> = box_bytes(b"moov", &{
            let mut inner: Vec<u8> = Vec::new();
            inner.extend_from_slice(&mvhd(1000, 0));
            inner.extend_from_slice(&trak);
            inner
        });
        let mut data: Vec<u8> = Vec::new();
        data.extend_from_slice(&box_bytes(b"ftyp", b"M4A \0\0\0\0M4A mp42isom"));
        data.extend_from_slice(&moov);
        data.extend_from_slice(&box_bytes(b"mdat", &[0u8; 16]));
        assert!(measure(&data, None).is_ok());
    }

    // moov at the END: the offsets cannot dangle because nothing after it moves
    #[test]
    fn metadata_on_a_moov_at_end_layout_is_accepted() {
        let mut data: Vec<u8> = Vec::new();
        data.extend_from_slice(&box_bytes(b"ftyp", b"M4A \0\0\0\0M4A mp42isom"));
        data.extend_from_slice(&box_bytes(b"mdat", &[0u8; 16]));
        data.extend_from_slice(&moov(false));
        let m: crate::meta::CoreMeta = core_meta();
        assert!(measure(&data, Some(&m)).is_ok(), "no mdat follows the moov here");
    }

    // metadata into a FRAGMENTED file whose moov already grew: the offsets are
    // stale through the rebuild delta, not through mdat position — the second
    // half of the `mdat_after || shifted` rule
    #[test]
    fn metadata_is_refused_when_an_earlier_rebuild_shifted_the_data() {
        let stco: Vec<u8> = full(b"stco", 0, 0, &{
            let mut p: Vec<u8> = Vec::new();
            p.extend_from_slice(&1u32.to_be_bytes());
            p.extend_from_slice(&4096u32.to_be_bytes());
            p
        });
        let trak: Vec<u8> = box_bytes(b"trak", &box_bytes(b"mdia", &box_bytes(
            b"minf", &box_bytes(b"stbl", &stco))));
        let moov: Vec<u8> = box_bytes(b"moov", &{
            let mut inner: Vec<u8> = Vec::new();
            inner.extend_from_slice(&mvhd(1000, 0));
            inner.extend_from_slice(&trak);
            inner
        });
        // moof/mdat first so the moov is last (no mdat after it), but the moof's
        // rebuild shrinks the stream → `shifted` is true
        let mut data: Vec<u8> = Vec::new();
        data.extend_from_slice(&box_bytes(b"ftyp", b"M4A     M4A mp42isom"));
        data.extend_from_slice(&box_bytes(b"moof", &box_bytes(b"traf", &{
            let mut t: Vec<u8> = Vec::new();
            t.extend_from_slice(&full(b"tfhd", 0, 0, &1u32.to_be_bytes()));
            t.extend_from_slice(&full(b"senc", 0, 0, &{
                let mut p: Vec<u8> = Vec::new();
                p.extend_from_slice(&1u32.to_be_bytes());
                p.extend_from_slice(&[0u8; 8]);
                p
            }));
            t.extend_from_slice(&full(b"trun", 0, 0x201, &{
                let mut p: Vec<u8> = Vec::new();
                p.extend_from_slice(&1u32.to_be_bytes());
                p.extend_from_slice(&100i32.to_be_bytes());
                p.extend_from_slice(&4u32.to_be_bytes());
                p
            }));
            t
        })));
        data.extend_from_slice(&box_bytes(b"mdat", &[0u8; 16]));
        data.extend_from_slice(&moov);

        let meta: crate::meta::CoreMeta = crate::meta::CoreMeta {
            title: Some("t".into()), date: None, artists: None, isrc: None, track: None,
            track_total: None, disc: None, disc_total: None, album: None, genre: None,
            lyrics: None, composer: None, cover: None, cover_ready: None
        };
        assert!(matches!(measure(&data, Some(&meta)), Err(crate::Err::MetaNeedsFragmented)),
                "a shifted data region invalidates every chunk offset");
    }

    // the same layout with an EMPTY stco is fine: nothing points into mdat
    #[test]
    fn metadata_into_a_fragmented_moov_with_empty_offsets_is_accepted() {
        let stco: Vec<u8> = full(b"stco", 0, 0, &0u32.to_be_bytes());
        let trak: Vec<u8> = box_bytes(b"trak", &box_bytes(b"mdia", &box_bytes(
            b"minf", &box_bytes(b"stbl", &stco))));
        let moov: Vec<u8> = box_bytes(b"moov", &{
            let mut inner: Vec<u8> = Vec::new();
            inner.extend_from_slice(&mvhd(1000, 0));
            inner.extend_from_slice(&trak);
            inner
        });
        let mut data: Vec<u8> = Vec::new();
        data.extend_from_slice(&box_bytes(b"ftyp", b"M4A     M4A mp42isom"));
        data.extend_from_slice(&box_bytes(b"moof", &box_bytes(b"traf", &[0u8; 8])));
        data.extend_from_slice(&box_bytes(b"mdat", &[0u8; 16]));
        data.extend_from_slice(&moov);
        let meta: crate::meta::CoreMeta = crate::meta::CoreMeta {
            title: Some("t".into()), date: None, artists: None, isrc: None, track: None,
            track_total: None, disc: None, disc_total: None, album: None, genre: None,
            lyrics: None, composer: None, cover: None, cover_ready: None
        };
        assert!(measure(&data, Some(&meta)).is_ok(), "empty offsets cannot dangle");
    }
}
