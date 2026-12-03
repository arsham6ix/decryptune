// Helper-level tests for the polish rewrite: the v1 (64-bit) field layouts and
// the elst clip arithmetic. The e2e fixtures only produce v0 fields, so the
// whole 64-bit half of the pass sat unexecuted.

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

    // v1 elst body: ver/flags(4) count(4) then duration(8) time(8) rate(4)
    fn elst_v1(seg: u64, media_time: i64, count: u32) -> Vec<u8> {
        let mut p: Vec<u8> = vec![1u8];
        p.extend_from_slice(&[0u8; 3]);
        p.extend_from_slice(&count.to_be_bytes());
        p.extend_from_slice(&seg.to_be_bytes());
        p.extend_from_slice(&media_time.to_be_bytes());
        p.extend_from_slice(&0x00010000u32.to_be_bytes());
        p
    }

    fn elst_v0(seg: u32, media_time: i32, count: u32) -> Vec<u8> {
        let mut p: Vec<u8> = vec![0u8; 4];
        p.extend_from_slice(&count.to_be_bytes());
        p.extend_from_slice(&seg.to_be_bytes());
        p.extend_from_slice(&media_time.to_be_bytes());
        p.extend_from_slice(&0x00010000u32.to_be_bytes());
        p
    }

    // ---- timescale_and_duration -----------------------------------------
    #[test]
    fn timescale_reads_the_wide_v1_duration() {
        // v1 payload: ver/flags create(8) modify(8) ts(4) dur(8)
        let mut p: Vec<u8> = vec![1u8];
        p.extend_from_slice(&[0u8; 19]);
        p.extend_from_slice(&1000u32.to_be_bytes());
        p.extend_from_slice(&0x1_0000_0005u64.to_be_bytes());
        assert_eq!(timescale_and_duration(&p, 20, 24, true), Some((1000, 0x1_0000_0005)));
        // the narrow form reads a u32 and widens it
        let mut v0: Vec<u8> = vec![0u8; 12];
        v0.extend_from_slice(&44100u32.to_be_bytes());
        v0.extend_from_slice(&77u32.to_be_bytes());
        assert_eq!(timescale_and_duration(&v0, 12, 16, false), Some((44100, 77)));
    }

    #[test]
    fn timescale_refuses_a_truncated_wide_duration() {
        // v1 with the timescale but only four of the eight duration bytes
        let mut p: Vec<u8> = vec![1u8];
        p.extend_from_slice(&[0u8; 19]);
        p.extend_from_slice(&1000u32.to_be_bytes());
        p.extend_from_slice(&[0u8; 4]);
        assert_eq!(timescale_and_duration(&p, 20, 24, true), None);
    }

    // ---- fix_elst_body ---------------------------------------------------
    #[test]
    fn elst_zero_timescale_is_refused() {
        let mut body: Vec<u8> = elst_v0(10, 0, 1);
        assert_eq!(fix_elst_body(&mut body, 0, 100, 1000), None);
        let mut body: Vec<u8> = elst_v0(10, 0, 1);
        assert_eq!(fix_elst_body(&mut body, 44100, 100, 0), None);
    }

    #[test]
    fn elst_multi_entry_lists_are_left_alone() {
        let mut body: Vec<u8> = elst_v0(10, 0, 3);
        assert_eq!(fix_elst_body(&mut body, 44100, 100, 1000), Some(false));
        assert_eq!(read_u32(&body, 8), Some(10), "the segment must be untouched");
    }

    // a negative media_time is a pure delay with no media behind it — legal
    #[test]
    fn elst_negative_media_time_is_legal() {
        let mut body: Vec<u8> = elst_v0(10, -1, 1);
        assert_eq!(fix_elst_body(&mut body, 44100, 44100, 1000), Some(false));
        assert_eq!(read_u32(&body, 8), Some(10));
    }

    #[test]
    fn elst_zero_segment_is_left_alone() {
        let mut body: Vec<u8> = elst_v0(0, 0, 1);
        assert_eq!(fix_elst_body(&mut body, 44100, 44100, 1000), Some(false));
    }

    // an edit that already fits must not be widened or shortened
    #[test]
    fn elst_fitting_edit_is_kept() {
        // media 44100 ticks = 1000 movie ticks, start 0, seg exactly the length
        let mut body: Vec<u8> = elst_v0(1000, 0, 1);
        assert_eq!(fix_elst_body(&mut body, 44100, 44100, 1000), Some(false));
    }

    // media_time PAST the media duration: nothing to clip to
    #[test]
    fn elst_start_beyond_the_media_has_nothing_to_clip() {
        // media 44100 ticks = 1000 movie; start 100000 movie > media
        let mut body: Vec<u8> = elst_v0(500, 100_000, 1);
        assert_eq!(fix_elst_body(&mut body, 44100, 44100, 1000), Some(false));
    }

    #[test]
    fn elst_wide_clip_writes_eight_bytes() {
        // v1: media 44100 media-ticks = 1000 movie-ticks; start 1600 media-ticks
        // (36 movie) and an over-long 5000 segment → clip to 964
        let mut body: Vec<u8> = elst_v1(5000, 1600, 1);
        assert_eq!(fix_elst_body(&mut body, 44100, 44100, 1000), Some(true));
        assert_eq!(u64::from_be_bytes(body[8..16].try_into().unwrap()), 964);
    }

    #[test]
    fn elst_narrow_clip_writes_the_remaining_media() {
        // v0: media 1000 ticks = 1000 movie ticks, a 2000-tick segment with no
        // start offset → clip to the 1000 ticks the media actually holds
        let mut body: Vec<u8> = elst_v0(2000, 0, 1);
        assert_eq!(fix_elst_body(&mut body, 1000, 1000, 1000), Some(true));
        assert_eq!(read_u32(&body, 8), Some(1000));

        // a segment that already fits stays untouched
        let mut body: Vec<u8> = elst_v0(999, 0, 1);
        assert_eq!(fix_elst_body(&mut body, 1000, 1000, 1000), Some(false));
    }

    #[test]
    fn elst_short_body_is_refused() {
        assert_eq!(fix_elst_body(&mut [], 44100, 44100, 1000), None);
        // a body with a version but no count word
        assert_eq!(fix_elst_body(&mut [0u8; 4], 44100, 44100, 1000), None);
        // a count of one with no entry behind it
        let mut body: Vec<u8> = vec![0u8; 8];
        body[4..8].copy_from_slice(&1u32.to_be_bytes());
        assert_eq!(fix_elst_body(&mut body, 44100, 44100, 1000), None);
        // v1 needs 24 payload bytes for the two wide fields
        let mut short: Vec<u8> = vec![1u8];
        short.extend_from_slice(&[0u8; 3]);
        short.extend_from_slice(&1u32.to_be_bytes());
        short.extend_from_slice(&[0u8; 4]);
        assert_eq!(fix_elst_body(&mut short, 44100, 44100, 1000), None);
    }

    // ---- elst_movie_duration --------------------------------------------
    #[test]
    fn elst_movie_duration_reads_both_versions() {
        assert_eq!(elst_movie_duration(&elst_v0(777, 0, 1), 44100, 1000), Some(777));
        assert_eq!(elst_movie_duration(&elst_v1(888, 0, 1), 44100, 1000), Some(888));
    }

    #[test]
    fn elst_movie_duration_refuses_other_shapes() {
        assert_eq!(elst_movie_duration(&[], 44100, 1000), None, "no version byte");
        assert_eq!(elst_movie_duration(&elst_v0(1, 0, 2), 44100, 1000), None, "two entries");
        // a count word but nothing after it
        let mut body: Vec<u8> = vec![0u8; 8];
        body[4..8].copy_from_slice(&1u32.to_be_bytes());
        assert_eq!(elst_movie_duration(&body, 44100, 1000), None);
        let mut wide: Vec<u8> = vec![1u8];
        wide.extend_from_slice(&[0u8; 3]);
        wide.extend_from_slice(&1u32.to_be_bytes());
        wide.extend_from_slice(&[0u8; 4]);
        assert_eq!(elst_movie_duration(&wide, 44100, 1000), None, "truncated v1");
    }

    // ---- meta_is_id32 ----------------------------------------------------
    fn meta_with(hdlr_type: &[u8; 4]) -> Vec<u8> {
        let mut h: Vec<u8> = vec![0u8; 4];
        h.extend_from_slice(&[0u8; 4]);
        h.extend_from_slice(hdlr_type);
        h.extend_from_slice(&[0u8; 8]);
        let hdlr: Vec<u8> = box_bytes(b"hdlr", &h);
        let mut payload: Vec<u8> = vec![0u8; 4];
        payload.extend_from_slice(&hdlr);
        box_bytes(b"meta", &payload)
    }

    #[test]
    fn meta_that_is_not_id32_is_kept() {
        let data: Vec<u8> = meta_with(b"mdta");
        let b: Box = Box { typ: *b"meta", start: 0, content_start: 8, end: data.len() };
        assert!(!meta_is_id32(&data, &b), "only the ID32 packager box may be dropped");
    }

    #[test]
    fn meta_without_any_hdlr_is_kept() {
        let mut payload: Vec<u8> = vec![0u8; 4];
        payload.extend_from_slice(&box_bytes(b"free", &[0u8; 8]));
        let data: Vec<u8> = box_bytes(b"meta", &payload);
        let b: Box = Box { typ: *b"meta", start: 0, content_start: 8, end: data.len() };
        assert!(!meta_is_id32(&data, &b));
    }

    // a hdlr too short to carry the fourcc is not an ID32 marker
    #[test]
    fn truncated_hdlr_is_not_id32() {
        let mut payload: Vec<u8> = vec![0u8; 4];
        payload.extend_from_slice(&box_bytes(b"hdlr", &[0u8; 8]));
        let data: Vec<u8> = box_bytes(b"meta", &payload);
        let b: Box = Box { typ: *b"meta", start: 0, content_start: 8, end: data.len() };
        assert!(!meta_is_id32(&data, &b));
    }

    #[test]
    fn id32_handler_is_detected() {
        let data: Vec<u8> = meta_with(b"ID32");
        let b: Box = Box { typ: *b"meta", start: 0, content_start: 8, end: data.len() };
        assert!(meta_is_id32(&data, &b));
    }

    // ---- patch_one / patch_durations ------------------------------------
    #[test]
    fn patch_one_writes_the_wide_v1_field() {
        let mut buf: Vec<u8> = vec![0u8; 64];
        buf[8] = 1; // version 1
        let b: Box = Box { typ: *b"tkhd", start: 0, content_start: 8, end: 48 };
        assert_eq!(patch_one(&mut buf, &b, 20, 28, 0x1_0000_0009), Some(()));
        assert_eq!(u64::from_be_bytes(buf[36..44].try_into().unwrap()), 0x1_0000_0009);
    }

    #[test]
    fn patch_one_refuses_an_unknown_version_and_a_short_field() {
        let mut buf: Vec<u8> = vec![0u8; 64];
        buf[8] = 7;
        let b: Box = Box { typ: *b"tkhd", start: 0, content_start: 8, end: 48 };
        assert_eq!(patch_one(&mut buf, &b, 20, 28, 1), None, "version 7 has no known layout");
        // v1 needs 36 payload bytes for the duration at offset 28
        let mut buf: Vec<u8> = vec![0u8; 60];
        buf[8] = 1;
        let b: Box = Box { typ: *b"tkhd", start: 0, content_start: 8, end: 40 };
        assert_eq!(patch_one(&mut buf, &b, 20, 28, 1), None);
    }

    // a moov holding a trak-less mvhd must not stop the patch
    #[test]
    fn patch_durations_tolerates_a_missing_moov() {
        let mut buf: Vec<u8> = box_bytes(b"free", &[0u8; 8]);
        assert_eq!(patch_durations(&mut buf, &[], 10), None);
    }

    // an mvhd or tkhd with a bad version aborts the whole patch
    #[test]
    fn patch_durations_reports_a_bad_header() {
        let mut mv: Vec<u8> = vec![0u8; 4];
        mv[0] = 9;
        mv.extend_from_slice(&[0u8; 40]);
        let moov: Vec<u8> = box_bytes(b"moov", &box_bytes(b"mvhd", &mv));
        let mut buf: Vec<u8> = moov;
        assert_eq!(patch_durations(&mut buf, &[], 10), None);

        let mut tk: Vec<u8> = vec![0u8; 4];
        tk[0] = 9;
        tk.extend_from_slice(&[0u8; 40]);
        let trak: Vec<u8> = box_bytes(b"trak", &box_bytes(b"tkhd", &tk));
        let moov: Vec<u8> = box_bytes(b"moov", &trak);
        let mut buf: Vec<u8> = moov;
        assert_eq!(patch_durations(&mut buf, &[10], 10), None);
    }


    // ---- polish() with v1 headers and a non-elst edts child --------------
    fn mvhd_v1(ts: u32, dur: u64) -> Vec<u8> {
        let mut p: Vec<u8> = vec![1u8];
        p.extend_from_slice(&[0u8; 3]);
        p.extend_from_slice(&[0u8; 16]); // create + modify, wide
        p.extend_from_slice(&ts.to_be_bytes());
        p.extend_from_slice(&dur.to_be_bytes());
        p.extend_from_slice(&[0u8; 80]);
        box_bytes(b"mvhd", &p)
    }

    fn mdhd_v1(ts: u32, dur: u64) -> Vec<u8> {
        let mut p: Vec<u8> = vec![1u8];
        p.extend_from_slice(&[0u8; 3]);
        p.extend_from_slice(&[0u8; 16]);
        p.extend_from_slice(&ts.to_be_bytes());
        p.extend_from_slice(&dur.to_be_bytes());
        p.extend_from_slice(&[0u8; 4]);
        box_bytes(b"mdhd", &p)
    }

    fn tkhd_v1(dur: u64) -> Vec<u8> {
        let mut p: Vec<u8> = vec![1u8];
        p.extend_from_slice(&[0u8; 3]);
        p.extend_from_slice(&[0u8; 16]);      // create + modify
        p.extend_from_slice(&1u32.to_be_bytes()); // track_ID
        p.extend_from_slice(&[0u8; 4]);       // reserved
        p.extend_from_slice(&dur.to_be_bytes());
        p.extend_from_slice(&[0u8; 60]);
        box_bytes(b"tkhd", &p)
    }

    // a complete v1 file: the whole wide-field path of polish, which no fixture
    // reaches (every real file is v0)
    fn v1_file(with_elst_extra: bool) -> Vec<u8> {
        let mut ftyp_p: Vec<u8> = Vec::new();
        ftyp_p.extend_from_slice(b"mp41");
        ftyp_p.extend_from_slice(&0u32.to_be_bytes());
        ftyp_p.extend_from_slice(b"dash");
        let ftyp: Vec<u8> = box_bytes(b"ftyp", &ftyp_p);

        let stco: Vec<u8> = {
            let mut p: Vec<u8> = vec![0u8; 4];
            p.extend_from_slice(&1u32.to_be_bytes());
            p.extend_from_slice(&0u32.to_be_bytes()); // patched below
            box_bytes(b"stco", &p)
        };
        let mdia: Vec<u8> = box_bytes(b"mdia", &{
            let mut m: Vec<u8> = Vec::new();
            m.extend_from_slice(&mdhd_v1(44100, 7_812_096));
            m.extend_from_slice(&box_bytes(b"minf", &box_bytes(b"stbl", &stco)));
            m
        });
        // an over-long v1 elst, plus a non-elst sibling inside the same edts
        let mut edts_inner: Vec<u8> = Vec::new();
        edts_inner.extend_from_slice(&box_bytes(b"free", &[0xAA; 4]));
        edts_inner.extend_from_slice(&box_bytes(b"elst", &elst_v1(7_812_096, 1600, 1)));
        if with_elst_extra { edts_inner.extend_from_slice(&box_bytes(b"note", &[1u8; 4])); }
        let trak: Vec<u8> = box_bytes(b"trak", &{
            let mut t: Vec<u8> = Vec::new();
            t.extend_from_slice(&tkhd_v1(7_812_096));
            t.extend_from_slice(&mdia);
            t.extend_from_slice(&box_bytes(b"edts", &edts_inner));
            t
        });
        let moov: Vec<u8> = box_bytes(b"moov", &{
            let mut m: Vec<u8> = Vec::new();
            m.extend_from_slice(&mvhd_v1(1000, 177_145));
            m.extend_from_slice(&trak);
            m
        });

        let mdat_at: usize = ftyp.len() + moov.len();
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(&ftyp);
        out.extend_from_slice(&moov);
        if let Some(p) = out.windows(4).position(|w| w == b"stco") {
            out[p + 12..p + 16].copy_from_slice(&((mdat_at + 12) as u32).to_be_bytes());
        }
        out.extend_from_slice(&box_bytes(b"mdat", &[0u8; 16]));
        out
    }

    #[test]
    fn v1_header_is_clipped_in_the_wide_layout() {
        let src: Vec<u8> = v1_file(false);
        let (out, report): (Vec<u8>, Report) = polish(&src).expect("a dirty v1 header must rewrite");
        assert!(report.elst, "the over-long v1 edit list must be clipped");
        // media 7812096 ticks @44100 = 177145 movie ticks; start 1600 → 36; clip = 177109
        let at: usize = out.windows(4).position(|w| w == b"elst").unwrap();
        let seg: u64 = u64::from_be_bytes(out[at + 12..at + 20].try_into().unwrap());
        assert_eq!(seg, 177_109, "a v1 elst must be clipped in its 64-bit field");
        // and mvhd's own wide duration must be patched too
        let mv: usize = out.windows(4).position(|w| w == b"mvhd").unwrap();
        let dur: u64 = u64::from_be_bytes(out[mv + 28..mv + 36].try_into().unwrap());
        assert_eq!(dur, 177_109, "a v1 mvhd must report the clipped length");
    }

    // zero media timescale or duration: elst numbers cannot be expressed
    #[test]
    fn v1_zero_media_clock_is_refused() {
        for (ts, dur) in [(0u32, 7_812_096u64), (44100, 0)] {
            let mut src: Vec<u8> = v1_file(false);
            let at: usize = src.windows(4).position(|w| w == b"mdhd").unwrap();
            src[at + 24..at + 28].copy_from_slice(&ts.to_be_bytes());
            src[at + 28..at + 36].copy_from_slice(&dur.to_be_bytes());
            assert!(polish(&src).is_none(), "mdhd {ts}/{dur} must refuse the rewrite");
        }
    }

    // a non-elst child inside edts must be copied through, not dropped
    #[test]
    fn edts_siblings_survive_the_rewrite() {
        let src: Vec<u8> = v1_file(true);
        let (out, _): (Vec<u8>, Report) = polish(&src).expect("rewrite");
        assert!(out.windows(4).any(|w| w == b"note"), "a non-elst child of edts must survive");
        assert!(out.windows(4).any(|w| w == b"free"), "and so must a free box");
    }
}
