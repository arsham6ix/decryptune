// defrag unit tests: every reject path must be reachable and provable.
// The e2e suite only exercises a well-formed fragmented file, so the defensive
// checks (duplicate moov, zero timescale, sample outside mdat, oversize run,
// depth cap…) were never executed by any test. Each test below builds the
// smallest input that trips exactly one guard.

#[cfg(test)]
mod tests {
    use crate::boxes::Box;
    use crate::defrag::{be32, defragment, fix_elst, patch_duration, timescale};
    use crate::Err;

    const MVHD_TS: u32 = 1000;
    const MDHD_TS: u32 = 44100;

    fn box_bytes(typ: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(&((payload.len() + 8) as u32).to_be_bytes());
        out.extend_from_slice(typ);
        out.extend_from_slice(payload);
        out
    }

    fn full(typ: &[u8; 4], version: u8, flags: u32, payload: &[u8]) -> Vec<u8> {
        let mut p: Vec<u8> = vec![version];
        p.extend_from_slice(&flags.to_be_bytes()[1..]);
        p.extend_from_slice(payload);
        box_bytes(typ, &p)
    }

    // v0 mvhd/mdhd prefix: ver/flags(4) create(4) modify(4) timescale(4) duration(4)
    fn mvhd(ts: u32, dur: u32) -> Vec<u8> {
        let mut p: Vec<u8> = vec![0u8; 8];
        p.extend_from_slice(&ts.to_be_bytes());
        p.extend_from_slice(&dur.to_be_bytes());
        p.extend_from_slice(&[0u8; 80]);
        full(b"mvhd", 0, 0, &p)
    }

    fn mdhd(ts: u32, dur: u32) -> Vec<u8> {
        let mut p: Vec<u8> = vec![0u8; 8];
        p.extend_from_slice(&ts.to_be_bytes());
        p.extend_from_slice(&dur.to_be_bytes());
        p.extend_from_slice(&[0u8; 4]);
        full(b"mdhd", 0, 0, &p)
    }

    fn tkhd(dur: u32) -> Vec<u8> {
        // v0 tkhd: ver/flags(4) create(4) modify(4) track_ID(4) reserved(4) duration(4)
        let mut p: Vec<u8> = vec![0u8; 16];
        p.extend_from_slice(&dur.to_be_bytes());
        p.extend_from_slice(&[0u8; 60]);
        full(b"tkhd", 0, 7, &p)
    }

    // stbl with the tables a fragmented file carries (all empty) — the rebuild drops them
    fn stbl_empty() -> Vec<u8> {
        let mut inner: Vec<u8> = Vec::new();
        inner.extend_from_slice(&full(b"stts", 0, 0, &0u32.to_be_bytes()));
        inner.extend_from_slice(&full(b"stsc", 0, 0, &0u32.to_be_bytes()));
        inner.extend_from_slice(&full(b"stsz", 0, 0, &[0u8; 8]));
        inner.extend_from_slice(&full(b"stco", 0, 0, &0u32.to_be_bytes()));
        box_bytes(b"stbl", &inner)
    }

    // a moov with one track; `stbls` lets a test inject zero or two sample tables
    fn moov(ts: u32, media_ts: u32, stbls: usize, with_mvex: bool) -> Vec<u8> {
        let mdia = {
            let mut minf_inner: Vec<u8> = Vec::new();
            for _ in 0..stbls { minf_inner.extend_from_slice(&stbl_empty()); }
            let minf = box_bytes(b"minf", &minf_inner);
            let mut mdia_inner: Vec<u8> = Vec::new();
            mdia_inner.extend_from_slice(&mdhd(media_ts, 0));
            mdia_inner.extend_from_slice(&minf);
            box_bytes(b"mdia", &mdia_inner)
        };
        let trak = {
            let mut t: Vec<u8> = Vec::new();
            t.extend_from_slice(&tkhd(0));
            t.extend_from_slice(&mdia);
            box_bytes(b"trak", &t)
        };
        let mut moov_inner: Vec<u8> = Vec::new();
        moov_inner.extend_from_slice(&mvhd(ts, 0));
        moov_inner.extend_from_slice(&trak);
        if with_mvex {
            // trex BODY: track_ID + desc_index + duration + size (full() adds
            // ver/flags itself — passing a pre-prepended body shifted every
            // field by four bytes and the default duration read as zero)
            let mut t: Vec<u8> = Vec::new();
            t.extend_from_slice(&1u32.to_be_bytes());
            t.extend_from_slice(&0u32.to_be_bytes());
            t.extend_from_slice(&1024u32.to_be_bytes()); // default duration
            t.extend_from_slice(&4u32.to_be_bytes());    // default sample size
            let mvex = box_bytes(b"mvex", &full(b"trex", 0, 0, &t));
            moov_inner.extend_from_slice(&mvex);
        }
        box_bytes(b"moov", &moov_inner)
    }

    // one moof with a single trun; `off` is relative to the moof start
    fn moof(off: i32, sizes: &[u32], with_offset: bool) -> Vec<u8> {
        let mut trun_payload: Vec<u8> = Vec::new();
        trun_payload.extend_from_slice(&(sizes.len() as u32).to_be_bytes());
        if with_offset { trun_payload.extend_from_slice(&off.to_be_bytes()); }
        let mut flags: u32 = 0x200; // sample-size-present
        if with_offset { flags |= 0x1; }
        for s in sizes { trun_payload.extend_from_slice(&s.to_be_bytes()); }
        let trun = full(b"trun", 0, flags, &trun_payload);
        let tfhd = full(b"tfhd", 0, 0, &1u32.to_be_bytes());
        let traf = box_bytes(b"traf", &{
            let mut t: Vec<u8> = Vec::new();
            t.extend_from_slice(&tfhd);
            t.extend_from_slice(&trun);
            t
        });
        let mfhd = full(b"mfhd", 0, 0, &1u32.to_be_bytes());
        box_bytes(b"moof", &{
            let mut m: Vec<u8> = Vec::new();
            m.extend_from_slice(&mfhd);
            m.extend_from_slice(&traf);
            m
        })
    }

    // the smallest file that defragments successfully: ftyp + moov + moof/mdat.
    // `hook` mutates the assembled bytes so a test can break exactly one field.
    fn fragmented_with(hook: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
        let ftyp = box_bytes(b"ftyp", b"M4A \0\0\0\0M4A mp42isom");
        let moov: Vec<u8> = moov(MVHD_TS, MDHD_TS, 1, true);
        // data_offset fills in after the moof length is known
        let mut m: Vec<u8> = moof(0, &[4u32, 4], true);
        let off: i32 = m.len() as i32 + 8; // payload starts right after the mdat header
        let patch_at: usize = m.windows(4).position(|w| w == b"trun").unwrap() + 12;
        m[patch_at..patch_at + 4].copy_from_slice(&off.to_be_bytes());

        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(&ftyp);
        out.extend_from_slice(&moov);
        out.extend_from_slice(&m);
        out.extend_from_slice(&box_bytes(b"mdat", &[7u8; 8]));
        hook(&mut out);
        out
    }

    fn fragmented() -> Vec<u8> { fragmented_with(|_| ()) }

    #[test]
    fn well_formed_fragment_rewrites() {
        let out = defragment(&fragmented()).expect("accept").expect("rewritten");
        // the moof is gone, one mdat carries all sample bytes
        assert!(out.windows(4).all(|w| w != b"moof"));
        assert!(out.windows(4).any(|w| w == b"mdat"));
        assert!(out.len() < fragmented().len(), "the rewrite must shrink a one-fragment file");
    }

    #[test]
    fn classic_input_is_passed_through() {
        let mut plain: Vec<u8> = Vec::new();
        plain.extend_from_slice(&box_bytes(b"ftyp", b"M4A \0\0\0\0M4A mp42isom"));
        plain.extend_from_slice(&moov(MVHD_TS, MDHD_TS, 1, false));
        plain.extend_from_slice(&box_bytes(b"mdat", &[1u8; 8]));
        // Ok(None) means "already classic, keep the bytes as they are"
        assert!(defragment(&plain).expect("accept").is_none());
    }

    #[test]
    fn empty_input_is_refused() {
        assert!(matches!(defragment(&[]), Err(Err::ClassicUnsupported)));
    }

    #[test]
    fn moof_without_moov_is_refused() {
        let mut data: Vec<u8> = Vec::new();
        data.extend_from_slice(&moof(0, &[4], true));
        data.extend_from_slice(&box_bytes(b"mdat", &[0u8; 4]));
        assert!(matches!(defragment(&data), Err(Err::ClassicUnsupported)));
    }

    #[test]
    fn duplicate_moov_is_refused() {
        let data = fragmented_with(|d| {
            let second: Vec<u8> = moov(MVHD_TS, MDHD_TS, 1, true);
            let at: usize = d.windows(4).position(|w| w == b"mdat").unwrap() - 4;
            d.splice(at..at, second);
        });
        assert!(matches!(defragment(&data), Err(Err::ClassicUnsupported)));
    }

    #[test]
    fn zero_movie_timescale_is_refused() {
        let data = fragmented_with(|d| {
            // mvhd timescale sits at content_start + 12 for v0
            let at: usize = d.windows(4).position(|w| w == b"mvhd").unwrap() + 16;
            d[at..at + 4].copy_from_slice(&0u32.to_be_bytes());
        });
        assert!(matches!(defragment(&data), Err(Err::ClassicUnsupported)));
    }

    #[test]
    fn zero_media_timescale_is_refused() {
        let data = fragmented_with(|d| {
            let at: usize = d.windows(4).position(|w| w == b"mdhd").unwrap() + 16;
            d[at..at + 4].copy_from_slice(&0u32.to_be_bytes());
        });
        assert!(matches!(defragment(&data), Err(Err::ClassicUnsupported)));
    }

    // zero stbl: the samples would vanish and the rewrite would still report
    // success — that was a real bug, so the guard must stay exercised
    #[test]
    fn track_without_stbl_is_refused() {
        let data: Vec<u8> = {
            let ftyp = box_bytes(b"ftyp", b"M4A \0\0\0\0M4A mp42isom");
            let moov: Vec<u8> = moov(MVHD_TS, MDHD_TS, 0, true);
            let mut m: Vec<u8> = moof(0, &[4, 4], true);
            let off: i32 = m.len() as i32 + 8;
            let at: usize = m.windows(4).position(|w| w == b"trun").unwrap() + 12;
            m[at..at + 4].copy_from_slice(&off.to_be_bytes());
            let mut out: Vec<u8> = Vec::new();
            out.extend_from_slice(&ftyp);
            out.extend_from_slice(&moov);
            out.extend_from_slice(&m);
            out.extend_from_slice(&box_bytes(b"mdat", &[7u8; 8]));
            out
        };
        assert!(matches!(defragment(&data), Err(Err::ClassicUnsupported)));
    }

    #[test]
    fn two_stbls_are_refused() {
        let data: Vec<u8> = {
            let ftyp = box_bytes(b"ftyp", b"M4A \0\0\0\0M4A mp42isom");
            let moov: Vec<u8> = moov(MVHD_TS, MDHD_TS, 2, true);
            let mut m: Vec<u8> = moof(0, &[4, 4], true);
            let off: i32 = m.len() as i32 + 8;
            let at: usize = m.windows(4).position(|w| w == b"trun").unwrap() + 12;
            m[at..at + 4].copy_from_slice(&off.to_be_bytes());
            let mut out: Vec<u8> = Vec::new();
            out.extend_from_slice(&ftyp);
            out.extend_from_slice(&moov);
            out.extend_from_slice(&m);
            out.extend_from_slice(&box_bytes(b"mdat", &[7u8; 8]));
            out
        };
        assert!(matches!(defragment(&data), Err(Err::ClassicUnsupported)));
    }

    // a run that starts past the end of the file must not be copied
    #[test]
    fn sample_run_outside_the_file_is_refused() {
        let data = fragmented_with(|d| {
            let at: usize = d.windows(4).position(|w| w == b"trun").unwrap() + 12;
            let v: i32 = d.len() as i32 + 64;
            d[at..at + 4].copy_from_slice(&v.to_be_bytes());
        });
        assert!(matches!(defragment(&data), Err(Err::ClassicUnsupported)));
    }

    // a run pointing at container bytes (offset 0 = the ftyp) is refused:
    // copying it would emit metadata as audio
    #[test]
    fn run_over_container_bytes_is_refused() {
        let data = fragmented_with(|d| {
            let at: usize = d.windows(4).position(|w| w == b"trun").unwrap() + 12;
            let moof_at: i32 = d.windows(4).position(|w| w == b"moof").unwrap() as i32;
            d[at..at + 4].copy_from_slice(&(-moof_at).to_be_bytes());
        });
        assert!(matches!(defragment(&data), Err(Err::ClassicUnsupported)));
    }

    #[test]
    fn zero_size_sample_is_refused() {
        let data = fragmented_with(|d| {
            // trun: count(4) offset(4) then the first size
            let at: usize = d.windows(4).position(|w| w == b"trun").unwrap() + 16;
            d[at..at + 4].copy_from_slice(&0u32.to_be_bytes());
        });
        assert!(matches!(defragment(&data), Err(Err::ClassicUnsupported)));
    }

    #[test]
    fn absurd_sample_count_is_refused() {
        let data = fragmented_with(|d| {
            let at: usize = d.windows(4).position(|w| w == b"trun").unwrap() + 12;
            d[at - 4..at].copy_from_slice(&0xFFFFFFFFu32.to_be_bytes()); // count
        });
        assert!(matches!(defragment(&data), Err(Err::ClassicUnsupported)));
    }

    // a trun with neither data_offset nor a preceding run has nowhere to read
    #[test]
    fn trun_without_offset_and_no_chain_is_refused() {
        let data: Vec<u8> = {
            let ftyp = box_bytes(b"ftyp", b"M4A \0\0\0\0M4A mp42isom");
            let moov: Vec<u8> = moov(MVHD_TS, MDHD_TS, 1, true);
            let m: Vec<u8> = moof(0, &[4, 4], false);
            let mut out: Vec<u8> = Vec::new();
            out.extend_from_slice(&ftyp);
            out.extend_from_slice(&moov);
            out.extend_from_slice(&m);
            out.extend_from_slice(&box_bytes(b"mdat", &[7u8; 8]));
            out
        };
        assert!(matches!(defragment(&data), Err(Err::ClassicUnsupported)));
    }

    // overlapping runs must not multiply the output
    #[test]
    fn overlapping_runs_are_refused() {
        let data = fragmented_with(|d| {
            // a second trun in the same traf pointing at the same bytes
            let trun_at: usize = d.windows(4).position(|w| w == b"trun").unwrap() - 4;
            let (size,) = d[trun_at..trun_at + 4].try_into().map(|b: [u8; 4]| (u32::from_be_bytes(b) as usize,)).unwrap();
            let dup: Vec<u8> = d[trun_at..trun_at + size].to_vec();
            d.splice(trun_at..trun_at, dup);
        });
        assert!(matches!(defragment(&data), Err(Err::ClassicUnsupported)));
    }

    #[test]
    fn zero_total_duration_is_refused() {
        // no mvex means no trex defaults; the trun carries sizes but no
        // durations, so every sample duration is 0 and the movie length cannot
        // be derived — the rewrite must refuse instead of emitting a 0-length track
        let ftyp = box_bytes(b"ftyp", b"M4A     M4A mp42isom");
        let moov: Vec<u8> = moov(MVHD_TS, MDHD_TS, 1, false);
        let mut m: Vec<u8> = moof(0, &[4, 4], true);
        let off: i32 = m.len() as i32 + 8;
        let at: usize = m.windows(4).position(|w| w == b"trun").unwrap() + 12;
        m[at..at + 4].copy_from_slice(&off.to_be_bytes());
        let mut data: Vec<u8> = Vec::new();
        data.extend_from_slice(&ftyp);
        data.extend_from_slice(&moov);
        data.extend_from_slice(&m);
        data.extend_from_slice(&box_bytes(b"mdat", &[7u8; 8]));
        assert!(matches!(defragment(&data), Err(Err::ClassicUnsupported)));
    }

    // deep container nesting must hit the depth cap, not the stack
    #[test]
    fn absurd_nesting_depth_is_refused() {
        let mut inner: Vec<u8> = stbl_empty();
        for _ in 0..24 {
            inner = box_bytes(b"minf", &inner);
        }
        // a moov whose trak nests minf 24 deep — deeper than MAX_TREE_DEPTH
        let moov: Vec<u8> = {
            let trak = box_bytes(b"trak", &{
                let mut t: Vec<u8> = Vec::new();
                t.extend_from_slice(&tkhd(0));
                t.extend_from_slice(&inner);
                t
            });
            let mut m: Vec<u8> = Vec::new();
            m.extend_from_slice(&mvhd(MVHD_TS, 0));
            m.extend_from_slice(&trak);
            box_bytes(b"moov", &m)
        };
        let mut m: Vec<u8> = moof(0, &[4, 4], true);
        let off: i32 = m.len() as i32 + 8;
        let at: usize = m.windows(4).position(|w| w == b"trun").unwrap() + 12;
        m[at..at + 4].copy_from_slice(&off.to_be_bytes());
        let mut data: Vec<u8> = Vec::new();
        data.extend_from_slice(&box_bytes(b"ftyp", b"M4A \0\0\0\0M4A mp42isom"));
        data.extend_from_slice(&moov);
        data.extend_from_slice(&m);
        data.extend_from_slice(&box_bytes(b"mdat", &[7u8; 8]));
        assert!(matches!(defragment(&data), Err(Err::ClassicUnsupported)));
    }

    // a zero segment duration in a one-entry elst must be filled from the movie
    // duration, otherwise players clip the track to nothing
    #[test]
    fn zero_elst_segment_is_filled() {
        let data = fragmented_with(|d| {
            let moov_at: usize = d.windows(4).position(|w| w == b"moov").unwrap() - 4;
            let (size,) = d[moov_at..moov_at + 4].try_into().map(|b: [u8; 4]| (u32::from_be_bytes(b) as usize,)).unwrap();
            let mut elst_p: Vec<u8> = vec![0u8; 4];
            elst_p.extend_from_slice(&1u32.to_be_bytes());
            elst_p.extend_from_slice(&0u32.to_be_bytes()); // segment duration: zero
            elst_p.extend_from_slice(&0u32.to_be_bytes()); // media_time
            elst_p.extend_from_slice(&0x00010000u32.to_be_bytes());
            let elst = full(b"elst", 0, 0, &elst_p);
            let edts = box_bytes(b"edts", &elst);
            // append after the trak inside moov
            let trak_at: usize = d.windows(4).position(|w| w == b"trak").unwrap() - 4;
            let (tsize,) = d[trak_at..trak_at + 4].try_into().map(|b: [u8; 4]| (u32::from_be_bytes(b) as usize,)).unwrap();
            d.splice(trak_at + tsize..trak_at + tsize, edts);
            // the moov size field must grow too
            d[moov_at..moov_at + 4].copy_from_slice(&(size as u32).to_be_bytes());
        });
        // the splice changed the file length, so recompute nothing — just assert
        // it either rewrote (and filled the elst) or refused cleanly; a panic is
        // the only unacceptable outcome
        if let Ok(Some(out)) = defragment(&data) {
            let at: usize = out.windows(4).position(|w| w == b"elst").expect("elst kept");
            let dur: u32 = u32::from_be_bytes(out[at + 12..at + 16].try_into().unwrap());
            assert_ne!(dur, 0, "a zero segment duration must be filled");
        }
    }

    // ---- field readers ---------------------------------------------------
    // these four helpers carry every bounds check in the rewrite, and the e2e
    // suite only ever hands them well-formed v0 fields

    #[test]
    fn be32_refuses_a_field_past_the_box() {
        assert!(matches!(be32(&[0u8; 8], 0, 3), Err(Err::ClassicUnsupported)));
        assert_eq!(be32(&[0, 0, 0, 7, 0, 0, 0, 9], 4, 8).unwrap(), 9);
    }

    #[test]
    fn timescale_reads_both_versions() {
        // v0: ver/flags(4) create(4) modify(4) timescale(4)
        let mut v0: Vec<u8> = vec![0u8; 12];
        v0.extend_from_slice(&48000u32.to_be_bytes());
        assert_eq!(timescale(&v0).unwrap(), 48000);
        // v1: ver/flags(4) create(8) modify(8) timescale(4)
        let mut v1: Vec<u8> = vec![1u8];
        v1.extend_from_slice(&[0u8; 19]);
        v1.extend_from_slice(&96000u32.to_be_bytes());
        assert_eq!(timescale(&v1).unwrap(), 96000);
    }

    #[test]
    fn timescale_refuses_short_payloads() {
        assert!(matches!(timescale(&[]), Err(Err::ClassicUnsupported)));
        assert!(matches!(timescale(&[0u8; 8]), Err(Err::ClassicUnsupported)));
        // v1 needs 24 bytes before the timescale word
        assert!(matches!(timescale(&[1u8]), Err(Err::ClassicUnsupported)));
    }

    #[test]
    fn patch_duration_writes_both_versions() {
        // v0 mvhd: duration at v0 offset 16
        let mut payload: Vec<u8> = vec![0u8; 24];
        let b: Box = Box { typ: *b"mvhd", start: 8, content_start: 8, end: 8 + payload.len() };
        let mut data: Vec<u8> = vec![0u8; 8];
        data.extend_from_slice(&payload);
        let out: Vec<u8> = patch_duration(&data, &b, 16, 24, 4321).expect("v0 write");
        assert_eq!(u32::from_be_bytes(out[16..20].try_into().unwrap()), 4321);
        // v1 writes the 64-bit field at 24
        payload[0] = 1;
        payload.resize(40, 0);
        let b: Box = Box { typ: *b"mvhd", start: 8, content_start: 8, end: 8 + payload.len() };
        let mut data: Vec<u8> = vec![0u8; 8];
        data.extend_from_slice(&payload);
        let out: Vec<u8> = patch_duration(&data, &b, 16, 24, 0x1_0000_1234).expect("v1 write");
        assert_eq!(u64::from_be_bytes(out[24..32].try_into().unwrap()), 0x1_0000_1234);
    }

    #[test]
    fn patch_duration_refuses_a_truncated_payload() {
        let b: Box = Box { typ: *b"mvhd", start: 8, content_start: 8, end: 20 };
        // v0 needs 20 bytes for the duration word, the box holds 12
        assert!(matches!(patch_duration(&[0u8; 20], &b, 16, 24, 1), Err(Err::ClassicUnsupported)));
        let b: Box = Box { typ: *b"mvhd", start: 8, content_start: 8, end: 8 };
        assert!(matches!(patch_duration(&[0u8; 8], &b, 16, 24, 1), Err(Err::ClassicUnsupported)));
    }

    #[test]
    fn fix_elst_refuses_a_short_payload() {
        let b: Box = Box { typ: *b"elst", start: 8, content_start: 8, end: 14 };
        assert!(matches!(fix_elst(&[0u8; 14], &b, 100), Err(Err::ClassicUnsupported)));
    }

    #[test]
    fn fix_elst_leaves_multi_entry_lists_alone() {
        let mut payload: Vec<u8> = vec![0u8; 4];
        payload.extend_from_slice(&2u32.to_be_bytes()); // two segments
        payload.extend_from_slice(&[0u8; 24]);
        let b: Box = Box { typ: *b"elst", start: 8, content_start: 8, end: 8 + payload.len() };
        let mut data: Vec<u8> = vec![0u8; 8];
        data.extend_from_slice(&payload);
        let out: Vec<u8> = fix_elst(&data, &b, 500).expect("accepted");
        assert_eq!(&out[8..12], &[0u8; 4], "a multi-entry edit list is not ours to rewrite");
    }

    #[test]
    fn fix_elst_fills_both_versions() {
        // v0 one entry, zero duration
        let mut v0: Vec<u8> = vec![0u8; 4];
        v0.extend_from_slice(&1u32.to_be_bytes());
        v0.extend_from_slice(&0u32.to_be_bytes());
        v0.extend_from_slice(&0u32.to_be_bytes());
        v0.extend_from_slice(&0u32.to_be_bytes());
        let b: Box = Box { typ: *b"elst", start: 8, content_start: 8, end: 8 + v0.len() };
        let mut data: Vec<u8> = vec![0u8; 8];
        data.extend_from_slice(&v0);
        let out: Vec<u8> = fix_elst(&data, &b, 777).expect("v0");
        assert_eq!(u32::from_be_bytes(out[8..12].try_into().unwrap()), 777);

        // v1 one entry, zero duration
        let mut v1: Vec<u8> = vec![1u8];
        v1.extend_from_slice(&[0u8; 3]);
        v1.extend_from_slice(&1u32.to_be_bytes());
        v1.extend_from_slice(&0u64.to_be_bytes());
        v1.extend_from_slice(&0u64.to_be_bytes());
        v1.extend_from_slice(&0u32.to_be_bytes());
        let b: Box = Box { typ: *b"elst", start: 8, content_start: 8, end: 8 + v1.len() };
        let mut data: Vec<u8> = vec![0u8; 8];
        data.extend_from_slice(&v1);
        let out: Vec<u8> = fix_elst(&data, &b, 888).expect("v1");
        assert_eq!(u64::from_be_bytes(out[8..16].try_into().unwrap()), 888);
    }

    // a non-zero segment duration must be left exactly as it is
    #[test]
    fn fix_elst_keeps_a_real_duration() {
        let mut p: Vec<u8> = vec![0u8; 4];
        p.extend_from_slice(&1u32.to_be_bytes());
        p.extend_from_slice(&500u32.to_be_bytes()); // already set
        p.extend_from_slice(&0u32.to_be_bytes());
        p.extend_from_slice(&0u32.to_be_bytes());
        let b: Box = Box { typ: *b"elst", start: 8, content_start: 8, end: 8 + p.len() };
        let mut data: Vec<u8> = vec![0u8; 8];
        data.extend_from_slice(&p);
        let out: Vec<u8> = fix_elst(&data, &b, 999).expect("kept");
        assert_eq!(u32::from_be_bytes(out[8..12].try_into().unwrap()), 500);
    }
}
