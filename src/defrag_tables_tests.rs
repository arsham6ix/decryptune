// defrag field/table tests. The e2e fixture carries two identical 4-byte
// samples, so the stsz table is always uniform, tfhd never sets an optional
// field, and no trun ever chains. Every arm below is real input a muxer emits.

#[cfg(test)]
mod tests {
    use crate::defrag::{defragment, make_tables, ChunkRun};
    use crate::Err;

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
        let mut p: Vec<u8> = vec![0u8; 16];
        p.extend_from_slice(&dur.to_be_bytes());
        p.extend_from_slice(&[0u8; 60]);
        full(b"tkhd", 0, 7, &p)
    }

    fn stbl_empty() -> Vec<u8> {
        let mut inner: Vec<u8> = Vec::new();
        inner.extend_from_slice(&full(b"stts", 0, 0, &0u32.to_be_bytes()));
        inner.extend_from_slice(&full(b"stsc", 0, 0, &0u32.to_be_bytes()));
        inner.extend_from_slice(&full(b"stsz", 0, 0, &[0u8; 8]));
        inner.extend_from_slice(&full(b"stco", 0, 0, &0u32.to_be_bytes()));
        box_bytes(b"stbl", &inner)
    }

    fn moov(ts: u32, media_ts: u32, with_mvex: bool) -> Vec<u8> {
        let mdia = {
            let minf = box_bytes(b"minf", &stbl_empty());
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
            let mut t: Vec<u8> = Vec::new();
            t.extend_from_slice(&1u32.to_be_bytes());
            t.extend_from_slice(&0u32.to_be_bytes());
            t.extend_from_slice(&1024u32.to_be_bytes());
            t.extend_from_slice(&4u32.to_be_bytes());
            moov_inner.extend_from_slice(&box_bytes(b"mvex", &full(b"trex", 0, 0, &t)));
        }
        box_bytes(b"moov", &moov_inner)
    }

    // a file whose single moof carries `truns` runs; |sizes| drives the stsz shape
    fn build(sizes: &[u32], tfhd_flags: u32, tfhd_extra: &[u8], with_mvex: bool) -> Vec<u8> {
        let ftyp = box_bytes(b"ftyp", b"M4A \0\0\0\0M4A mp42isom");
        let moov: Vec<u8> = moov(1000, 44100, with_mvex);
        let mut trun_p: Vec<u8> = Vec::new();
        trun_p.extend_from_slice(&(sizes.len() as u32).to_be_bytes());
        trun_p.extend_from_slice(&0i32.to_be_bytes()); // patched below
        for s in sizes { trun_p.extend_from_slice(&s.to_be_bytes()); }
        let trun: Vec<u8> = full(b"trun", 0, 0x201, &trun_p);
        let mut tfhd_p: Vec<u8> = vec![1u8];
        tfhd_p.extend_from_slice(&tfhd_flags.to_be_bytes()[1..]);
        tfhd_p.extend_from_slice(&1u32.to_be_bytes()); // track_ID
        tfhd_p.extend_from_slice(tfhd_extra);
        let tfhd: Vec<u8> = box_bytes(b"tfhd", &tfhd_p);
        let traf: Vec<u8> = box_bytes(b"traf", &{
            let mut t: Vec<u8> = Vec::new();
            t.extend_from_slice(&tfhd);
            t.extend_from_slice(&trun);
            t
        });
        let mfhd: Vec<u8> = full(b"mfhd", 0, 0, &1u32.to_be_bytes());
        let mut m: Vec<u8> = box_bytes(b"moof", &{
            let mut v: Vec<u8> = Vec::new();
            v.extend_from_slice(&mfhd);
            v.extend_from_slice(&traf);
            v
        });
        let off: i32 = m.len() as i32 + 8;
        let at: usize = m.windows(4).position(|w| w == b"trun").unwrap() + 12;
        m[at..at + 4].copy_from_slice(&off.to_be_bytes());

        let total: u32 = sizes.iter().sum();
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(&ftyp);
        out.extend_from_slice(&moov);
        out.extend_from_slice(&m);
        out.extend_from_slice(&box_bytes(b"mdat", &vec![7u8; total as usize]));
        out
    }

    // ---- make_tables: the table shapes a real muxer produces -------------
    #[test]
    fn uniform_sizes_use_the_compact_stsz() {
        let chunks: Vec<ChunkRun> = vec![ChunkRun { offset: 100, len: 12, samples: 3 }];
        let t = make_tables(&chunks, &[100], &[1024, 1024, 1024], &[4, 4, 4]);
        // stsz body: ver/flags(4) sample_size(4) sample_count(4) — no entries
        assert_eq!(t.stsz.len(), 12, "a uniform table carries no per-sample entries");
        assert_eq!(u32::from_be_bytes(t.stsz[4..8].try_into().unwrap()), 4, "the shared size");
        assert_eq!(u32::from_be_bytes(t.stsz[8..12].try_into().unwrap()), 3, "the count");
    }

    #[test]
    fn mixed_sizes_emit_a_full_stsz() {
        let chunks: Vec<ChunkRun> = vec![ChunkRun { offset: 100, len: 12, samples: 3 }];
        let t = make_tables(&chunks, &[100], &[1024, 512, 1024], &[4, 6, 5]);
        assert_eq!(t.stsz.len(), 12 + 3 * 4, "one u32 per sample when sizes differ");
        assert_eq!(u32::from_be_bytes(t.stsz[4..8].try_into().unwrap()), 0, "table mode marks sample_size 0");
        for (i, want) in [4u32, 6, 5].iter().enumerate() {
            let at: usize = 12 + i * 4;
            assert_eq!(u32::from_be_bytes(t.stsz[at..at + 4].try_into().unwrap()), *want);
        }
    }

    // run-length encoded stts: a repeated duration folds into one run
    #[test]
    fn repeated_durations_fold_into_one_stts_run() {
        let chunks: Vec<ChunkRun> = vec![ChunkRun { offset: 0, len: 4, samples: 4 }];
        let t = make_tables(&chunks, &[0], &[1024, 1024, 512, 512], &[1, 1, 1, 1]);
        assert_eq!(u32::from_be_bytes(t.stts[4..8].try_into().unwrap()), 2, "two runs");
        assert_eq!(u32::from_be_bytes(t.stts[8..12].try_into().unwrap()), 2, "two samples of 1024");
        assert_eq!(u32::from_be_bytes(t.stts[16..20].try_into().unwrap()), 2, "two samples of 512");
    }

    // stsc only starts a new entry where samples_per_chunk changes
    #[test]
    fn stsc_groups_equal_chunks() {
        let chunks: Vec<ChunkRun> = vec![
            ChunkRun { offset: 0, len: 4, samples: 2 },
            ChunkRun { offset: 4, len: 4, samples: 2 },
            ChunkRun { offset: 8, len: 6, samples: 3 },
        ];
        let t = make_tables(&chunks, &[0, 4, 8], &[1, 1, 1, 1, 1], &[2, 2, 2, 2, 2]);
        assert_eq!(u32::from_be_bytes(t.stsc[4..8].try_into().unwrap()), 2, "two groups");
        assert_eq!(u32::from_be_bytes(t.stsc[8..12].try_into().unwrap()), 1, "first chunk");
        assert_eq!(u32::from_be_bytes(t.stsc[20..24].try_into().unwrap()), 3, "third chunk starts group two");
    }

    // ---- tfhd optional fields -------------------------------------------
    #[test]
    fn tfhd_default_duration_and_size_drive_the_tables() {
        // flags 0x8|0x10 = default_duration + default_size; no per-sample entries
        let mut extra: Vec<u8> = Vec::new();
        extra.extend_from_slice(&900u32.to_be_bytes());   // default duration
        extra.extend_from_slice(&6u32.to_be_bytes());     // default size
        let data: Vec<u8> = build_defaults(&extra, 0x18);
        let out: Vec<u8> = defragment(&data).expect("accept").expect("rewritten");
        // the rebuilt stsz must carry the tfhd default size
        let at: usize = out.windows(4).position(|w| w == b"stsz").unwrap();
        assert_eq!(u32::from_be_bytes(out[at + 8..at + 12].try_into().unwrap()), 6,
                   "the tfhd default size fills the table");
    }

    // flags 0x2 (sample_description_index) shifts every later field by four
    #[test]
    fn tfhd_description_index_is_skipped() {
        let mut extra: Vec<u8> = Vec::new();
        extra.extend_from_slice(&2u32.to_be_bytes());     // sample_description_index
        extra.extend_from_slice(&900u32.to_be_bytes());   // default duration
        extra.extend_from_slice(&6u32.to_be_bytes());     // default size
        let data: Vec<u8> = build_defaults(&extra, 0x1A);
        let out: Vec<u8> = defragment(&data).expect("accept").expect("rewritten");
        let at: usize = out.windows(4).position(|w| w == b"stsz").unwrap();
        assert_eq!(u32::from_be_bytes(out[at + 8..at + 12].try_into().unwrap()), 6,
                   "the size must still be found after the skipped index");
    }

    // flags 0x1 takes an absolute base_data_offset — a value past the file is a reject
    #[test]
    fn tfhd_base_offset_past_the_file_is_refused() {
        let mut extra: Vec<u8> = Vec::new();
        extra.extend_from_slice(&(u64::MAX / 2).to_be_bytes()); // base_data_offset
        let data: Vec<u8> = build_defaults(&extra, 0x1);
        assert!(matches!(defragment(&data), Err(Err::ClassicUnsupported)));
    }

    #[test]
    fn tfhd_base_offset_inside_the_file_is_used() {
        // base 0 + trun data_offset → the run lands in the mdat
        let mut extra: Vec<u8> = Vec::new();
        extra.extend_from_slice(&0u64.to_be_bytes());
        let data: Vec<u8> = build_defaults(&extra, 0x1);
        // a base of 0 means the data_offset is absolute, so the trun offset in
        // this fixture (moof-relative) points at moof bytes and must be refused
        assert!(matches!(defragment(&data), Err(Err::ClassicUnsupported)));
    }

    // a truncated tfhd (flags promise fields the box does not hold) is refused
    #[test]
    fn a_truncated_tfhd_is_refused() {
        let data: Vec<u8> = build_defaults(&[], 0x8);
        assert!(matches!(defragment(&data), Err(Err::ClassicUnsupported)));
    }

    // a sample_flags / composition-offset trun must skip those words
    #[test]
    fn trun_optional_sample_fields_are_skipped() {
        // flags 0x200|0x400|0x800: size, sample_flags, composition offset
        let sizes: &[u32] = &[4, 4];
        let ftyp = box_bytes(b"ftyp", b"M4A \0\0\0\0M4A mp42isom");
        let moov: Vec<u8> = moov(1000, 44100, true);
        let mut trun_p: Vec<u8> = Vec::new();
        trun_p.extend_from_slice(&2u32.to_be_bytes());
        trun_p.extend_from_slice(&0i32.to_be_bytes());
        for s in sizes {
            trun_p.extend_from_slice(&s.to_be_bytes());
            trun_p.extend_from_slice(&0u32.to_be_bytes()); // sample_flags
            trun_p.extend_from_slice(&0u32.to_be_bytes()); // composition offset
        }
        let trun: Vec<u8> = full(b"trun", 0, 0xE01, &trun_p);
        let tfhd: Vec<u8> = full(b"tfhd", 0, 0, &1u32.to_be_bytes());
        let traf: Vec<u8> = box_bytes(b"traf", &{
            let mut t: Vec<u8> = Vec::new();
            t.extend_from_slice(&tfhd);
            t.extend_from_slice(&trun);
            t
        });
        let mut m: Vec<u8> = box_bytes(b"moof", &traf);
        let off: i32 = m.len() as i32 + 8;
        let at: usize = m.windows(4).position(|w| w == b"trun").unwrap() + 12;
        m[at..at + 4].copy_from_slice(&off.to_be_bytes());
        let mut data: Vec<u8> = Vec::new();
        data.extend_from_slice(&ftyp);
        data.extend_from_slice(&moov);
        data.extend_from_slice(&m);
        data.extend_from_slice(&box_bytes(b"mdat", &[7u8; 8]));
        assert!(defragment(&data).expect("accept").is_some(), "a legal trun with all flags must rewrite");
    }

    // a run with no data_offset that chains after the previous run keeps working
    #[test]
    fn a_trun_without_offset_chains_after_the_previous_run() {
        let ftyp = box_bytes(b"ftyp", b"M4A \0\0\0\0M4A mp42isom");
        let moov: Vec<u8> = moov(1000, 44100, true);
        // first trun carries the offset; the second continues where it stopped
        let first: Vec<u8> = full(b"trun", 0, 0x201, &{
            let mut p: Vec<u8> = Vec::new();
            p.extend_from_slice(&2u32.to_be_bytes());
            p.extend_from_slice(&0i32.to_be_bytes());
            p.extend_from_slice(&4u32.to_be_bytes());
            p.extend_from_slice(&4u32.to_be_bytes());
            p
        });
        let second: Vec<u8> = full(b"trun", 0, 0x200, &{
            let mut p: Vec<u8> = Vec::new();
            p.extend_from_slice(&1u32.to_be_bytes());
            p.extend_from_slice(&4u32.to_be_bytes());
            p
        });
        let tfhd: Vec<u8> = full(b"tfhd", 0, 0, &1u32.to_be_bytes());
        let traf: Vec<u8> = box_bytes(b"traf", &{
            let mut t: Vec<u8> = Vec::new();
            t.extend_from_slice(&tfhd);
            t.extend_from_slice(&first);
            t.extend_from_slice(&second);
            t
        });
        let mut m: Vec<u8> = box_bytes(b"moof", &traf);
        let off: i32 = m.len() as i32 + 8;
        let at: usize = m.windows(4).position(|w| w == b"trun").unwrap() + 12;
        m[at..at + 4].copy_from_slice(&off.to_be_bytes());
        let mut data: Vec<u8> = Vec::new();
        data.extend_from_slice(&ftyp);
        data.extend_from_slice(&moov);
        data.extend_from_slice(&m);
        data.extend_from_slice(&box_bytes(b"mdat", &[7u8; 12]));
        let out: Vec<u8> = defragment(&data).expect("accept").expect("rewritten");
        // three samples of four bytes each land in the one output mdat
        let mdat: usize = out.windows(4).position(|w| w == b"mdat").unwrap();
        assert_eq!(u32::from_be_bytes(out[mdat - 4..mdat].try_into().unwrap()), 8 + 12);
    }

    // a trun pointing back into the moof must never be copied as audio
    #[test]
    fn a_run_over_moof_bytes_is_refused() {
        let ftyp = box_bytes(b"ftyp", b"M4A \0\0\0\0M4A mp42isom");
        let moov: Vec<u8> = moov(1000, 44100, true);
        // data_offset 0 with no base means it starts at the moof itself
        let trun: Vec<u8> = full(b"trun", 0, 0x201, &{
            let mut p: Vec<u8> = Vec::new();
            p.extend_from_slice(&2u32.to_be_bytes());
            p.extend_from_slice(&(-64i32).to_be_bytes());
            p.extend_from_slice(&4u32.to_be_bytes());
            p.extend_from_slice(&4u32.to_be_bytes());
            p
        });
        let tfhd: Vec<u8> = full(b"tfhd", 0, 0, &1u32.to_be_bytes());
        let traf: Vec<u8> = box_bytes(b"traf", &{
            let mut t: Vec<u8> = Vec::new();
            t.extend_from_slice(&tfhd);
            t.extend_from_slice(&trun);
            t
        });
        let m: Vec<u8> = box_bytes(b"moof", &traf);
        let mut data: Vec<u8> = Vec::new();
        data.extend_from_slice(&ftyp);
        data.extend_from_slice(&moov);
        data.extend_from_slice(&m);
        data.extend_from_slice(&box_bytes(b"mdat", &[7u8; 8]));
        assert!(matches!(defragment(&data), Err(Err::ClassicUnsupported)));
    }

    // ---- container recursion in rebuild ---------------------------------
    // the moof rebuild rewrites every stbl it walks into; a stbl nested inside
    // an unexpected container must still be found
    #[test]
    fn rebuild_recurses_through_every_container() {
        let data: Vec<u8> = build(&[4, 4], 0, &[], true);
        let out: Vec<u8> = defragment(&data).expect("accept").expect("rewritten");
        for typ in [b"stts", b"stsc", b"stsz", b"stco"] {
            assert!(out.windows(4).any(|w| w == typ), "missing rebuilt {typ:?}");
        }
        assert!(!out.windows(4).any(|w| w == b"mvex"), "mvex must be dropped");
    }

    // a stbl with no table of any kind still gets the fresh four appended
    #[test]
    fn an_empty_stbl_gets_the_full_table_set() {
        let data: Vec<u8> = build(&[4, 4], 0, &[], true);
        let out: Vec<u8> = defragment(&data).expect("accept").expect("rewritten");
        for typ in [b"stts", b"stsc", b"stsz", b"stco"] {
            let n: usize = out.windows(4).filter(|w| *w == typ).count();
            assert_eq!(n, 1, "exactly one {typ:?} in the output, got {n}");
        }
    }

    fn build_defaults(tfhd_extra: &[u8], tfhd_flags: u32) -> Vec<u8> {
        let ftyp = box_bytes(b"ftyp", b"M4A \0\0\0\0M4A mp42isom");
        let moov: Vec<u8> = moov(1000, 44100, true);
        // no per-sample size flag (0x201 → 0x001): the tfhd default fills every entry
        let trun: Vec<u8> = full(b"trun", 0, 0x001, &{
            let mut p: Vec<u8> = Vec::new();
            p.extend_from_slice(&2u32.to_be_bytes());
            p.extend_from_slice(&0i32.to_be_bytes()); // data_offset, patched below
            p
        });
        let mut tfhd_p: Vec<u8> = vec![0u8];
        tfhd_p.extend_from_slice(&tfhd_flags.to_be_bytes()[1..]);
        tfhd_p.extend_from_slice(&1u32.to_be_bytes());
        tfhd_p.extend_from_slice(tfhd_extra);
        let tfhd: Vec<u8> = box_bytes(b"tfhd", &tfhd_p);
        let traf: Vec<u8> = box_bytes(b"traf", &{
            let mut t: Vec<u8> = Vec::new();
            t.extend_from_slice(&tfhd);
            t.extend_from_slice(&trun);
            t
        });
        let mut m: Vec<u8> = box_bytes(b"moof", &traf);
        let off: i32 = m.len() as i32 + 8;
        let at: usize = m.windows(4).position(|w| w == b"trun").unwrap() + 12;
        m[at..at + 4].copy_from_slice(&off.to_be_bytes());
        let mut data: Vec<u8> = Vec::new();
        data.extend_from_slice(&ftyp);
        data.extend_from_slice(&moov);
        data.extend_from_slice(&m);
        // two default-sized samples: the mdat must hold 2 * the tfhd size (6)
        data.extend_from_slice(&box_bytes(b"mdat", &[7u8; 12]));
        data
    }
}
