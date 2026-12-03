// Header-polish unit tests: brand/meta/elst/stco behavior on synthetic
// moov structures.

#[cfg(test)]
mod tests {
    use super::super::*;
    use crate::boxes::write_header;

    fn box_bytes(typ: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        write_header(&mut out, typ, payload.len());
        out.extend_from_slice(payload);
        out
    }

    fn mvhd(ts: u32, dur: u32) -> Vec<u8> {
        // v0: ver/flags(4) create(4) modify(4) timescale(4) duration(4) …
        let mut p: Vec<u8> = vec![0u8; 4];
        p.extend_from_slice(&[0; 8]);
        p.extend_from_slice(&ts.to_be_bytes());
        p.extend_from_slice(&dur.to_be_bytes());
        p.extend_from_slice(&[0u8; 80]);
        box_bytes(b"mvhd", &p)
    }

    fn mdhd(ts: u32, dur: u32) -> Vec<u8> {
        let mut p: Vec<u8> = vec![0u8; 4];
        p.extend_from_slice(&[0; 8]);
        p.extend_from_slice(&ts.to_be_bytes());
        p.extend_from_slice(&dur.to_be_bytes());
        p.extend_from_slice(&[0u8; 4]);
        box_bytes(b"mdhd", &p)
    }

    fn elst(seg: u32, media_time: i32) -> Vec<u8> {
        let mut p: Vec<u8> = vec![0u8; 4];
        p.extend_from_slice(&1u32.to_be_bytes());
        p.extend_from_slice(&seg.to_be_bytes());
        p.extend_from_slice(&media_time.to_be_bytes());
        p.extend_from_slice(&0x00010000u32.to_be_bytes());
        box_bytes(b"elst", &p)
    }

    fn stco(offsets: &[u32]) -> Vec<u8> {
        let mut p: Vec<u8> = vec![0u8; 4];
        p.extend_from_slice(&(offsets.len() as u32).to_be_bytes());
        for o in offsets { p.extend_from_slice(&o.to_be_bytes()); }
        box_bytes(b"stco", &p)
    }

    fn fixture(major: &[u8; 4], brands: &[&[u8; 4]], with_id32: bool, with_elst: bool) -> Vec<u8> {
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

        let mut mdia_p: Vec<u8> = Vec::new();
        mdia_p.extend_from_slice(&mdhd(44100, 7812096));
        let mut stbl_p: Vec<u8> = Vec::new();
        stbl_p.extend_from_slice(&stco(&[0, 0]));
        mdia_p.extend_from_slice(&box_bytes(b"stbl", &stbl_p));
        let mdia: Vec<u8> = box_bytes(b"mdia", &mdia_p);

        let mut trak_children: Vec<u8> = Vec::new();
        trak_children.extend_from_slice(&tkhd);
        trak_children.extend_from_slice(&mdia);
        if with_elst {
            let edts: Vec<u8> = {
                let e = elst(7812096, 1600);
                box_bytes(b"edts", &e)
            };
            trak_children.extend_from_slice(&edts);
        }
        let trak: Vec<u8> = box_bytes(b"trak", &trak_children);

        let mut moov_children: Vec<u8> = Vec::new();
        moov_children.extend_from_slice(&mvhd(1000, 177145));
        if with_id32 {
            let hdlr: Vec<u8> = {
                let mut p: Vec<u8> = vec![0u8; 4];
                p.extend_from_slice(&[0u8; 4]);
                p.extend_from_slice(b"ID32");
                p.extend_from_slice(&[0u8; 8]);
                box_bytes(b"hdlr", &p)
            };
            let id32: Vec<u8> = box_bytes(b"ID32", b"pack");
            let mut meta_p: Vec<u8> = vec![0u8; 4];
            meta_p.extend_from_slice(&hdlr);
            meta_p.extend_from_slice(&id32);
            moov_children.extend_from_slice(&box_bytes(b"meta", &meta_p));
        }
        moov_children.extend_from_slice(&trak);
        let moov: Vec<u8> = box_bytes(b"moov", &moov_children);

        // stco must point at the real mdat payload position
        let mdat_payload_at: usize = ftyp.len() + moov.len() + 8;
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(&ftyp);
        out.extend_from_slice(&moov);
        let sample_at: u32 = (mdat_payload_at + 4) as u32;
        // patch the two stco entries we wrote as 0
        if let Some(pos) = find_stco(&out) {
            out[pos + 16..pos + 20].copy_from_slice(&sample_at.to_be_bytes());
            out[pos + 20..pos + 24].copy_from_slice(&(sample_at + 8).to_be_bytes());
        }
        out.extend_from_slice(&box_bytes(b"mdat", &[0u8; 16]));
        out
    }

    fn find_stco(buf: &[u8]) -> Option<usize> {
        buf.windows(4).position(|w| w == b"stco").map(|p| p - 4)
    }

    #[test]
    fn dirty_header_gets_polished() {
        let src: Vec<u8> = fixture(b"mp41", &[b"iso8", b"isom", b"mp41", b"dash", b"cmfc"], true, true);
        let (out, report) = polish(&src).expect("a dirty header must be rewritten");

        assert!(report.ftyp, "brands must be rewritten");
        assert!(report.dropped_meta, "the ID32 fingerprint must go");
        assert!(report.elst, "the over-long edit list must be clipped");

        let f: Box = parse(&out, 0, out.len()).into_iter().find(|b| b.is(b"ftyp")).unwrap();
        assert_eq!(&out[f.content_start..f.content_start + 4], b"M4A ");
        assert!(!out.windows(4).any(|w| w == b"dash"), "the DASH claim must be gone");
        assert!(!out.windows(4).any(|w| w == b"cmfc"), "the CMAF claim must be gone");
        assert!(!out.windows(5).any(|w| w == b"ID32\0"), "the packager box must be gone");

        // the elst must now fit inside the media. Both numbers are in the
        // MOVIE timescale (mvhd=1000 here) while media_time came from the MEDIA
        // clock (44100) — this assertion is the timescale conversion, so it
        // must be computed the same way the writer does it
        let top: Vec<Box> = parse(&out, 0, out.len());
        let moov: &Box = top.iter().find(|b| b.is(b"moov")).unwrap();
        let mut seg: u32 = 0;
        for c in parse(&out, moov.content_start, moov.end) {
            if !c.is(b"trak") { continue }
            for t in parse(&out, c.content_start, c.end) {
                if !t.is(b"edts") { continue }
                for e in parse(&out, t.content_start, t.end).iter().filter(|b| b.is(b"elst")) {
                    seg = read_u32(&out, e.content_start + 8).unwrap();
                }
            }
        }

        let media_ts: u64 = 44100;
        let movie_ts: u64 = 1000;
        let media_dur: u64 = 7_812_096;      // media clock
        let media_time: u64 = 1_600;         // media clock
        let media_movie: u64 = media_dur * movie_ts / media_ts;
        let start_movie: u64 = media_time * movie_ts / media_ts;
        assert_eq!(seg as u64, media_movie - start_movie,
                   "segment_duration must be media - media_time, both in the MOVIE clock");

        // mvhd and tkhd must report the corrected total
        let mvhd_payload_at = moov.content_start + 8;
        assert_eq!(read_u32(&out, mvhd_payload_at + 16).unwrap() as u64, media_movie - start_movie,
                   "mvhd duration must equal the clipped edit list");
        let trak: Box = *parse(&out, moov.content_start, moov.end).iter().find(|b| b.is(b"trak")).unwrap();
        let tkhd: Box = *parse(&out, trak.content_start, trak.end).iter().find(|b| b.is(b"tkhd")).unwrap();
        assert_eq!(read_u32(&out, tkhd.content_start + 20).unwrap() as u64, media_movie - start_movie,
                   "tkhd duration must equal the clipped edit list");
    }

    #[test]
    fn clean_header_is_left_alone() {
        let src: Vec<u8> = fixture(b"M4A ", &[b"M4A ", b"mp42", b"isom"], false, false);
        assert!(polish(&src).is_none(), "an already-clean file must not be rewritten");
    }

    #[test]
    fn foreign_meta_is_kept() {
        // a moov-level meta whose handler is not ID32 is not ours to drop
        let mut moov_children: Vec<u8> = Vec::new();
        moov_children.extend_from_slice(&mvhd(1000, 177145));
        let hdlr: Vec<u8> = {
            let mut p: Vec<u8> = vec![0u8; 4];
            p.extend_from_slice(&[0u8; 4]);
            p.extend_from_slice(b"mdta");
            p.extend_from_slice(&[0u8; 8]);
            box_bytes(b"hdlr", &p)
        };
        let mut meta_p: Vec<u8> = vec![0u8; 4];
        meta_p.extend_from_slice(&hdlr);
        moov_children.extend_from_slice(&box_bytes(b"meta", &meta_p));
        let moov: Vec<u8> = box_bytes(b"moov", &moov_children);

        let src: Vec<u8> = {
            let mut o: Vec<u8> = Vec::new();
            let ftyp_p: Vec<u8> = {
                let mut p: Vec<u8> = Vec::new();
                p.extend_from_slice(b"mp41");
                p.extend_from_slice(&0u32.to_be_bytes());
                p.extend_from_slice(b"dash");
                p
            };
            o.extend_from_slice(&box_bytes(b"ftyp", &ftyp_p));
            o.extend_from_slice(&moov);
            o.extend_from_slice(&box_bytes(b"mdat", &[0u8; 16]));
            o
        };
        let (out, report) = polish(&src).expect("the dirty ftyp alone must trigger a rewrite");
        assert!(report.ftyp);
        assert!(!report.dropped_meta);
        assert!(out.windows(4).any(|w| w == b"mdta"), "a foreign meta must survive");
    }

    #[test]
    fn offsets_follow_the_shift() {
        // shrinking ftyp + dropping ID32 moves mdat; stale stco would misplace audio
        let src: Vec<u8> = fixture(b"mp41", &[b"iso8", b"isom", b"mp41", b"dash", b"cmfc"], true, true);
        let (out, _) = polish(&src).unwrap();

        let old_at: Vec<u32> = stco_entries(&src);
        let new_at: Vec<u32> = stco_entries(&out);
        assert_eq!(old_at.len(), new_at.len());

        let shift: i64 = out.len() as i64 - src.len() as i64;
        for (o, n) in old_at.iter().zip(new_at.iter()) {
            assert_eq!(*n as i64, *o as i64 + shift, "every chunk offset must move with the file");
        }
        // and they must still land inside mdat
        let top: Vec<Box> = parse(&out, 0, out.len());
        let mdat: Box = *top.iter().find(|b| b.is(b"mdat")).unwrap();
        for n in new_at {
            let at: usize = n as usize;
            assert!(at >= mdat.content_start && at < mdat.end, "offset escaped mdat");
        }
    }

    fn stco_entries(buf: &[u8]) -> Vec<u32> {
        let top: Vec<Box> = parse(buf, 0, buf.len());
        let moov: &Box = top.iter().find(|b| b.is(b"moov")).unwrap();
        fn find(buf: &[u8], lo: usize, hi: usize, depth: usize, out: &mut Vec<u32>) {
            if depth > 8 { return }
            for b in parse(buf, lo, hi) {
                if b.is(b"stco") {
                    let n = read_u32(buf, b.content_start + 4).unwrap() as usize;
                    for i in 0..n {
                        out.push(read_u32(buf, b.content_start + 8 + i * 4).unwrap());
                    }
                } else if b.is(b"trak") || b.is(b"mdia") || b.is(b"minf") || b.is(b"stbl") {
                    find(buf, b.content_start, b.end, depth + 1, out);
                }
            }
        }
        let mut out: Vec<u32> = Vec::new();
        find(buf, moov.content_start, moov.end, 0, &mut out);
        out
    }

    #[test]
    fn unknown_layout_is_untouched() {
        // moov after mdat: the faststart assumption fails, so nothing may change
        let mut src: Vec<u8> = fixture(b"mp41", &[b"iso8", b"isom", b"mp41", b"dash", b"cmfc"], true, true);
        // move mdat before moov by hand
        let top: Vec<Box> = parse(&src, 0, src.len());
        let ftyp: &Box = top.iter().find(|b| b.is(b"ftyp")).unwrap();
        let moov: &Box = top.iter().find(|b| b.is(b"moov")).unwrap();
        let mdat: &Box = top.iter().find(|b| b.is(b"mdat")).unwrap();
        let mut reordered: Vec<u8> = Vec::new();
        reordered.extend_from_slice(&src[ftyp.start..ftyp.end]);
        reordered.extend_from_slice(&src[mdat.start..mdat.end]);
        reordered.extend_from_slice(&src[moov.start..moov.end]);
        src = reordered;
        assert!(polish(&src).is_none(), "a layout we do not model must pass through");
    }

    // a u64::MAX segment_duration must still be clipped — `seg + start`
    // wrapped and the over-long edit list survived
    #[test]
    fn huge_segment_duration_still_clipped() {
        let mut body: Vec<u8> = {
            let mut p: Vec<u8> = vec![1u8];
            p.extend_from_slice(&[0u8; 3]);
            p.extend_from_slice(&1u32.to_be_bytes());
            p.extend_from_slice(&u64::MAX.to_be_bytes());
            p.extend_from_slice(&1000i64.to_be_bytes());
            p.extend_from_slice(&0x00010000u32.to_be_bytes());
            p
        };
        let changed: bool = fix_elst_body(&mut body, 44100, 8192, 1000).expect("body");
        assert!(changed, "a u64::MAX segment must be clipped, not left alone");
        let seg: u64 = u64::from_be_bytes(body[8..16].try_into().unwrap());
        // media_movie = 8192 * 1000/44100 = 185, start_movie = 1000 * 1000/44100 = 22
        assert_eq!(seg, 163, "clipped to media_movie - start_movie");
    }

    // a truncated tkhd (12-byte payload, v0 duration needs 20) must not have
    // its duration written at all — the write would land in the next box
    #[test]
    fn truncated_tkhd_is_not_patched() {
        assert!(patch_one(&mut [0u8; 32], &Box { typ: *b"tkhd", start: 0, content_start: 8, end: 20 },
                          20, 28, 185).is_none());
        // and a well-formed one still is
        let mut buf: Vec<u8> = vec![0u8; 64];
        buf[8] = 0; // version 0
        assert!(patch_one(&mut buf, &Box { typ: *b"tkhd", start: 0, content_start: 8, end: 48 },
                          20, 28, 185).is_some());
        assert_eq!(u32::from_be_bytes(buf[28..32].try_into().unwrap()), 185);
    }

    // every tkhd must keep ITS OWN length; mvhd gets the longest one. Writing
    // one shared (max) value shortened a 1000-tick audio track to a 500-tick
    // subtitle track's length on a two-track file.
    #[test]
    fn each_tkhd_keeps_its_own_duration() {
        let mut buf: Vec<u8> = {
            let mv = mvhd(1000, 500);
            let t1 = box_bytes(b"trak", &{
                let mut p: Vec<u8> = vec![0u8; 4];
                p.extend_from_slice(&[0; 8]);
                p.extend_from_slice(&[0; 8]);
                p.extend_from_slice(&1000u32.to_be_bytes());
                p.extend_from_slice(&[0u8; 60]);
                box_bytes(b"tkhd", &p)
            });
            let t2 = box_bytes(b"trak", &{
                let mut p: Vec<u8> = vec![0u8; 4];
                p.extend_from_slice(&[0; 8]);
                p.extend_from_slice(&[0; 8]);
                p.extend_from_slice(&500u32.to_be_bytes());
                p.extend_from_slice(&[0u8; 60]);
                box_bytes(b"tkhd", &p)
            });
            let mut moov_p: Vec<u8> = Vec::new();
            moov_p.extend_from_slice(&mv);
            moov_p.extend_from_slice(&t1);
            moov_p.extend_from_slice(&t2);
            box_bytes(b"moov", &moov_p)
        };
        patch_durations(&mut buf, &[185, 500], 500).expect("patch");

        let top: Vec<Box> = parse(&buf, 0, buf.len());
        let moov: Box = *top.iter().find(|b| b.is(b"moov")).unwrap();
        let mut tkhd_durs: Vec<u32> = Vec::new();
        let mut mvhd_dur: u32 = 0;
        for b in parse(&buf, moov.content_start, moov.end) {
            if b.is(b"mvhd") { mvhd_dur = read_u32(&buf, b.content_start + 16).unwrap(); }
            if b.is(b"trak") {
                for t in parse(&buf, b.content_start, b.end) {
                    if t.is(b"tkhd") { tkhd_durs.push(read_u32(&buf, t.content_start + 20).unwrap()); }
                }
            }
        }
        assert_eq!(tkhd_durs, vec![185, 500], "each tkhd keeps its own length");
        assert_eq!(mvhd_dur, 500, "mvhd reports the longest track");
    }

    #[test]
    fn hostile_input_never_panics() {
        for junk in [&b""[..], b"\x00\x00\x00\x08ftyp", b"\xff\xff\xff\xffmoov", b"not an mp4 at all"] {
            let _ = polish(junk);
        }
    }

    // ---- reject / partial paths ------------------------------------------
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
        let base: Vec<u8> = fixture(b"M4A ", &[b"M4A ", b"mp42", b"isom"], false, false);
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
        let base: Vec<u8> = fixture(b"M4A ", &[b"M4A ", b"mp42", b"isom"], false, false);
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
        let src: Vec<u8> = fixture(b"M4A ", &[b"M4A ", b"mp42", b"isom"], false, false);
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
        // the default fixture's ftyp is already M4A/mp42/isom, so only the
        // elst (if present) may change — the ftyp must survive byte-for-byte
        let src: Vec<u8> = fixture(b"M4A ", &[b"M4A ", b"mp42", b"isom"], false, true);
        let (out, report): (Vec<u8>, Report) = polish(&src).expect("a clean header still rebuilds");
        let top: Vec<Box> = parse(&out, 0, out.len());
        let ftyp: Box = *top.iter().find(|b| b.is(b"ftyp")).unwrap();
        assert_eq!(&out[ftyp.start..ftyp.end], &src[0..ftyp.end - ftyp.start]);
        assert!(!report.ftyp, "an already-clean ftyp must not be rewritten");
    }
}
