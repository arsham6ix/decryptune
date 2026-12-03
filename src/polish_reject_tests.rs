// Header-polish reject paths: the guards that pass a file through unchanged.
// Kept apart from polish_tests.rs so neither file outgrows the 400-line target;
// the builders below are duplicated deliberately (test-only, twelve lines) so
// the two modules stay independent.

#[cfg(test)]
mod tests {
    use super::super::*;
    use crate::boxes::{parse, write_header};

    fn box_bytes(typ: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        write_header(&mut out, typ, payload.len());
        out.extend_from_slice(payload);
        out
    }

    fn mvhd(ts: u32, dur: u32) -> Vec<u8> {
        let mut p: Vec<u8> = vec![0u8; 4];
        p.extend_from_slice(&[0; 8]);
        p.extend_from_slice(&ts.to_be_bytes());
        p.extend_from_slice(&dur.to_be_bytes());
        p.extend_from_slice(&[0u8; 80]);
        box_bytes(b"mvhd", &p)
    }

    // ftyp + moov(mvhd, trak(tkhd, mdia(mdhd, stbl(stco)))) + mdat, with the
    // stco entries pointing at the real payload
    fn fixture(major: &[u8; 4], brands: &[&[u8; 4]]) -> Vec<u8> {
        let mut ftyp_p: Vec<u8> = Vec::new();
        ftyp_p.extend_from_slice(major);
        ftyp_p.extend_from_slice(&0u32.to_be_bytes());
        for b in brands { ftyp_p.extend_from_slice(&**b); }
        let ftyp: Vec<u8> = box_bytes(b"ftyp", &ftyp_p);

        let mut tkhd_p: Vec<u8> = vec![0u8; 4];
        tkhd_p.extend_from_slice(&[0; 8]);
        tkhd_p.extend_from_slice(&[0; 8]);
        tkhd_p.extend_from_slice(&7812096u32.to_be_bytes());
        tkhd_p.extend_from_slice(&[0u8; 60]);
        let tkhd: Vec<u8> = box_bytes(b"tkhd", &tkhd_p);

        let mdhd: Vec<u8> = {
            let mut p: Vec<u8> = vec![0u8; 4];
            p.extend_from_slice(&[0; 8]);
            p.extend_from_slice(&44100u32.to_be_bytes());
            p.extend_from_slice(&7812096u32.to_be_bytes());
            p.extend_from_slice(&[0u8; 4]);
            box_bytes(b"mdhd", &p)
        };
        let stco: Vec<u8> = {
            let mut p: Vec<u8> = vec![0u8; 4];
            p.extend_from_slice(&2u32.to_be_bytes());
            p.extend_from_slice(&[0u8; 8]);
            box_bytes(b"stco", &p)
        };
        let stbl: Vec<u8> = box_bytes(b"stbl", &stco);
        let mdia: Vec<u8> = box_bytes(b"mdia", &{
            let mut m: Vec<u8> = Vec::new();
            m.extend_from_slice(&mdhd);
            m.extend_from_slice(&stbl);
            m
        });
        let trak: Vec<u8> = box_bytes(b"trak", &{
            let mut t: Vec<u8> = Vec::new();
            t.extend_from_slice(&tkhd);
            t.extend_from_slice(&mdia);
            t
        });
        let moov: Vec<u8> = box_bytes(b"moov", &{
            let mut m: Vec<u8> = Vec::new();
            m.extend_from_slice(&mvhd(1000, 177145));
            m.extend_from_slice(&trak);
            m
        });

        let mdat_payload_at: usize = ftyp.len() + moov.len() + 8;
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(&ftyp);
        out.extend_from_slice(&moov);
        let sample_at: u32 = (mdat_payload_at + 4) as u32;
        if let Some(pos) = out.windows(4).position(|w| w == b"stco").map(|p| p - 4) {
            out[pos + 16..pos + 20].copy_from_slice(&sample_at.to_be_bytes());
            out[pos + 20..pos + 24].copy_from_slice(&(sample_at + 8).to_be_bytes());
        }
        out.extend_from_slice(&box_bytes(b"mdat", &[0u8; 16]));
        out
    }

    // The e2e suite exercises one dirty file and one clean one. Every guard in
    // polish() was unexecuted by any test: no ftyp, duplicate boxes, a short
    // ftyp, an unknown mvhd version, a zero timescale, a truncated mvhd.

    #[test]
    fn short_ftyp_is_not_clean() {
        assert!(!ftyp_is_clean(&[]));
        assert!(!ftyp_is_clean(b"M4A "));
        assert!(!ftyp_is_clean(b"M4A \0\0\0\0"));
        assert!(!ftyp_is_clean(b"mp41\0\0\0\0M4A mp42isom"));  // wrong major brand
        assert!(!ftyp_is_clean(b"M4A \0\0\0\0M4A mp42"));      // too few compatible brands
        assert!(!ftyp_is_clean(b"M4A \0\0\0\0M4A mp42isomdash")); // too many
        assert!(ftyp_is_clean(b"M4A \0\0\0\0M4A mp42isom"));
    }

    #[test]
    fn out_of_bounds_writes_are_refused() {
        assert!(!write_u32(&mut [0u8; 4], 1, 7));
        assert!(!write_u32(&mut [0u8; 4], 4, 7));
        assert!(write_u32(&mut [0u8; 4], 0, 7));
        assert!(!write_u64(&mut [0u8; 8], 1, 7));
        assert!(!write_u64(&mut [0u8; 8], 8, 7));
        assert!(write_u64(&mut [0u8; 8], 0, 7));
    }

    #[test]
    fn unknown_box_version_has_no_duration_offset() {
        assert!(duration_offset(&[2u8], 12, 20).is_none());
        assert!(duration_offset(&[], 12, 20).is_none());
        assert_eq!(duration_offset(&[0u8], 12, 20), Some((12, false)));
        assert_eq!(duration_offset(&[1u8], 12, 20), Some((20, true)));
    }

    #[test]
    fn report_touched_tracks_any_field() {
        assert!(!Report { ftyp: false, dropped_meta: false, elst: false }.touched());
        assert!(Report { ftyp: true, dropped_meta: false, elst: false }.touched());
        assert!(Report { ftyp: false, dropped_meta: true, elst: false }.touched());
        assert!(Report { ftyp: false, dropped_meta: false, elst: true }.touched());
    }

    #[test]
    fn missing_top_level_boxes_pass_through() {
        let base: Vec<u8> = fixture(b"M4A ", &[b"M4A ", b"mp42", b"isom"]);
        let top: Vec<Box> = parse(&base, 0, base.len());

        let ftyp: Box = *top.iter().find(|b| b.is(b"ftyp")).unwrap();
        let mut no_ftyp: Vec<u8> = base.clone();
        no_ftyp.drain(ftyp.start..ftyp.end);
        assert!(polish(&no_ftyp).is_none(), "no ftyp means nothing to inspect");

        let moov: Box = *top.iter().find(|b| b.is(b"moov")).unwrap();
        let mut no_moov: Vec<u8> = base.clone();
        no_moov.drain(moov.start..moov.end);
        assert!(polish(&no_moov).is_none(), "no moov means nothing to patch");

        let mdat: Box = *top.iter().find(|b| b.is(b"mdat")).unwrap();
        let mut no_mdat: Vec<u8> = base.clone();
        no_mdat.drain(mdat.start..mdat.end);
        assert!(polish(&no_mdat).is_none(), "no mdat means the offsets cannot be fixed up");
    }

    #[test]
    fn duplicate_top_level_boxes_are_refused() {
        let base: Vec<u8> = fixture(b"M4A ", &[b"M4A ", b"mp42", b"isom"]);
        let top: Vec<Box> = parse(&base, 0, base.len());

        for typ in [b"ftyp", b"moov", b"mdat"] {
            let b: Box = *top.iter().find(|c| c.is(typ)).unwrap();
            let bytes: Vec<u8> = base[b.start..b.end].to_vec();
            let mut dup: Vec<u8> = base.clone();
            dup.splice(b.end..b.end, bytes);
            assert!(polish(&dup).is_none(), "two {typ:?} is not a layout we model");
        }
    }

    #[test]
    fn moov_without_mvhd_is_refused() {
        let src: Vec<u8> = fixture(b"M4A ", &[b"M4A ", b"mp42", b"isom"]);
        let top: Vec<Box> = parse(&src, 0, src.len());
        let moov: Box = *top.iter().find(|b| b.is(b"moov")).unwrap();
        let kids: Vec<Box> = parse(&src, moov.content_start, moov.end);
        let mv: Box = *kids.iter().find(|b| b.is(b"mvhd")).unwrap();
        let mut out: Vec<u8> = src.clone();
        out.drain(mv.start..mv.end);
        let new_size: u32 = (moov.end - moov.start - (mv.end - mv.start)) as u32;
        out[moov.start..moov.start + 4].copy_from_slice(&new_size.to_be_bytes());
        assert!(polish(&out).is_none(), "no mvhd means no movie timescale");
    }

    #[test]
    fn truncated_mvhd_is_refused() {
        let short_mvhd: Vec<u8> = {
            let mut p: Vec<u8> = vec![0u8; 4];             // ver/flags
            p.extend_from_slice(&[0; 8]);                   // create + modify
            p.extend_from_slice(&1000u32.to_be_bytes());    // timescale
            // no duration field at all
            box_bytes(b"mvhd", &p)
        };
        let mut src: Vec<u8> = Vec::new();
        src.extend_from_slice(&box_bytes(b"ftyp", b"M4A \0\0\0\0M4A mp42isom"));
        src.extend_from_slice(&box_bytes(b"moov", &short_mvhd));
        src.extend_from_slice(&box_bytes(b"mdat", &[0u8; 8]));
        assert!(polish(&src).is_none(), "a truncated mvhd must not be patched");
    }

    #[test]
    fn zero_movie_timescale_is_refused() {
        let mut src: Vec<u8> = Vec::new();
        src.extend_from_slice(&box_bytes(b"ftyp", b"M4A \0\0\0\0M4A mp42isom"));
        src.extend_from_slice(&box_bytes(b"moov", &mvhd(0, 1000)));
        src.extend_from_slice(&box_bytes(b"mdat", &[0u8; 8]));
        assert!(polish(&src).is_none(), "a zero movie timescale cannot express durations");
    }

    #[test]
    fn clean_ftyp_is_kept_verbatim() {
        // add an over-long elst so polish has real work; a file it refuses
        // would return None and the ftyp handling would stay unobservable
        let mut src: Vec<u8> = fixture(b"M4A ", &[b"M4A ", b"mp42", b"isom"]);
        let moov: Box = *parse(&src, 0, src.len()).iter().find(|b| b.is(b"moov")).unwrap();
        let trak: Box = *parse(&src, moov.content_start, moov.end).iter().find(|b| b.is(b"trak")).unwrap();
        let mut elst_p: Vec<u8> = vec![0u8; 4];
        elst_p.extend_from_slice(&1u32.to_be_bytes());
        elst_p.extend_from_slice(&7812096u32.to_be_bytes());
        elst_p.extend_from_slice(&1600i32.to_be_bytes());
        elst_p.extend_from_slice(&0x00010000u32.to_be_bytes());
        let edts: Vec<u8> = box_bytes(b"edts", &box_bytes(b"elst", &elst_p));
        let delta: u32 = edts.len() as u32;
        src.splice(trak.end..trak.end, edts);
        for at in [moov.start, trak.start] {
            let old: u32 = u32::from_be_bytes(src[at..at + 4].try_into().unwrap());
            src[at..at + 4].copy_from_slice(&(old + delta).to_be_bytes());
        }
        let (out, report): (Vec<u8>, Report) = polish(&src).expect("a clean header still rebuilds");
        let top: Vec<Box> = parse(&out, 0, out.len());
        let ftyp: Box = *top.iter().find(|b| b.is(b"ftyp")).unwrap();
        let src_ftyp: Box = *parse(&src, 0, src.len()).iter().find(|b| b.is(b"ftyp")).unwrap();
        assert_eq!(&out[ftyp.start..ftyp.end], &src[src_ftyp.start..src_ftyp.end]);
        assert!(!report.ftyp, "an already-clean ftyp must not be rewritten");
    }
}
