// Table-parser unit tests: every bounds check must be exercised.
// Until now these parsers were only reached through the e2e decrypt path with
// well-formed boxes, so every defensive `return None` / `return Vec::new()`
// branch sat unexecuted — the exact code a hostile file hits first.

#[cfg(test)]
mod tests {
    use crate::boxes::Box;
    use crate::process::tables::{parse_senc, parse_tfhd, parse_trun_sizes, patch_sidx, patch_trun, sidx_words};

    fn full(version: u8, flags: u32, payload: &[u8]) -> Vec<u8> {
        let mut p: Vec<u8> = vec![version];
        p.extend_from_slice(&flags.to_be_bytes()[1..]);
        p.extend_from_slice(payload);
        p
    }

    // ---- parse_tfhd ------------------------------------------------------
    #[test]
    fn tfhd_rejects_a_box_shorter_than_its_header() {
        assert_eq!(parse_tfhd(&[0u8; 4], 0, 4), None);
        assert_eq!(parse_tfhd(&[0u8; 8], 0, 7), None);
    }

    #[test]
    fn tfhd_without_default_size_flag_is_none() {
        // flags 0: no default_sample_size
        let b: Vec<u8> = full(0, 0, &1u32.to_be_bytes());
        assert_eq!(parse_tfhd(&b, 0, b.len()), None);
    }

    #[test]
    fn tfhd_skips_all_optional_fields_before_the_size() {
        // flags: base_offset(0x1) + desc_index(0x2) + duration(0x8) + size(0x10)
        let flags: u32 = 0x1 | 0x2 | 0x8 | 0x10;
        let mut payload: Vec<u8> = Vec::new();
        payload.extend_from_slice(&1u32.to_be_bytes());    // track_ID
        payload.extend_from_slice(&0u64.to_be_bytes());    // base_data_offset
        payload.extend_from_slice(&2u32.to_be_bytes());    // sample_description_index
        payload.extend_from_slice(&1024u32.to_be_bytes()); // default_sample_duration
        payload.extend_from_slice(&777u32.to_be_bytes());  // default_sample_size
        let b: Vec<u8> = full(0, flags, &payload);
        assert_eq!(parse_tfhd(&b, 0, b.len()), Some(777));
    }

    #[test]
    fn tfhd_size_field_past_the_box_end_is_none() {
        // flags 0x10 promises a size but the box ends before it
        let b: Vec<u8> = full(0, 0x10, &1u32.to_be_bytes());
        assert_eq!(parse_tfhd(&b, 0, b.len() - 4), None);
    }

    // ---- parse_senc ------------------------------------------------------
    #[test]
    fn senc_rejects_a_short_header() {
        assert_eq!(parse_senc(&[0u8; 4], 0, 4), None);
    }

    #[test]
    fn senc_rejects_a_hostile_count() {
        // count declares more entries than the box could hold
        let b: Vec<u8> = full(0, 0, &0xFFFF_u32.to_be_bytes());
        assert_eq!(parse_senc(&b, 0, b.len()), None);
    }

    #[test]
    fn senc_reads_plain_full_sample_ivs() {
        // flags 0: count(4) + one 8-byte IV
        let mut payload: Vec<u8> = Vec::new();
        payload.extend_from_slice(&1u32.to_be_bytes());
        payload.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        let b: Vec<u8> = full(0, 0, &payload);
        let (ivs, subsampled) = parse_senc(&b, 0, b.len()).expect("parsed");
        assert_eq!(ivs.len(), 1);
        assert_eq!(&ivs[0][..8], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert!(!subsampled, "flags 0 carries no subsample entries");
    }

    #[test]
    fn senc_subsample_entries_set_the_flag() {
        // flags 0x2: count(4) + IV(8) + subsample_count(2) + entry(6)
        let mut payload: Vec<u8> = Vec::new();
        payload.extend_from_slice(&1u32.to_be_bytes());
        payload.extend_from_slice(&[1u8; 8]);
        payload.extend_from_slice(&1u16.to_be_bytes()); // one subsample
        payload.extend_from_slice(&[0u8; 6]);
        let b: Vec<u8> = full(0, 0x2, &payload);
        let (ivs, subsampled) = parse_senc(&b, 0, b.len()).expect("parsed");
        assert_eq!(ivs.len(), 1);
        assert!(subsampled, "a non-empty subsample table must be reported");
    }

    #[test]
    fn senc_subsample_count_zero_keeps_the_flag_clear() {
        let mut payload: Vec<u8> = Vec::new();
        payload.extend_from_slice(&1u32.to_be_bytes());
        payload.extend_from_slice(&[1u8; 8]);
        payload.extend_from_slice(&0u16.to_be_bytes()); // no subsamples
        let b: Vec<u8> = full(0, 0x2, &payload);
        let (ivs, subsampled) = parse_senc(&b, 0, b.len()).expect("parsed");
        assert_eq!(ivs.len(), 1);
        assert!(!subsampled, "an empty subsample table is not 'subsampled'");
    }

    #[test]
    fn senc_truncated_entry_is_none() {
        // count says 1 but only 4 bytes of IV exist
        let mut payload: Vec<u8> = Vec::new();
        payload.extend_from_slice(&1u32.to_be_bytes());
        payload.extend_from_slice(&[0u8; 8]);
        let b: Vec<u8> = full(0, 0, &payload);
        assert_eq!(parse_senc(&b, 0, b.len() - 6), None);
    }

    #[test]
    fn senc_truncated_subsample_header_is_none() {
        let mut payload: Vec<u8> = Vec::new();
        payload.extend_from_slice(&1u32.to_be_bytes());
        payload.extend_from_slice(&[1u8; 8]);
        let b: Vec<u8> = full(0, 0x2, &payload); // promises subsamples, none present
        assert_eq!(parse_senc(&b, 0, b.len()), None);
    }

    // ---- parse_trun_sizes ------------------------------------------------
    #[test]
    fn trun_sizes_short_box_is_empty() {
        assert!(parse_trun_sizes(&[0u8; 4], 0, 4, None).is_empty());
    }

    #[test]
    fn trun_sizes_reads_the_entry_table() {
        // flags 0x200: count(4) + one u32 per sample
        let mut payload: Vec<u8> = Vec::new();
        payload.extend_from_slice(&2u32.to_be_bytes());
        payload.extend_from_slice(&11u32.to_be_bytes());
        payload.extend_from_slice(&22u32.to_be_bytes());
        let b: Vec<u8> = full(0, 0x200, &payload);
        assert_eq!(parse_trun_sizes(&b, 0, b.len(), None), vec![11, 22]);
    }

    // no size flag: the trex/tfhd default fills every entry
    #[test]
    fn trun_sizes_falls_back_to_the_default() {
        // the no-entry path clamps count by data.len()/4, so the buffer must be
        // wide enough for three u32 slots
        let mut b: Vec<u8> = full(0, 0, &3u32.to_be_bytes());
        b.extend_from_slice(&[0u8; 8]);
        assert_eq!(parse_trun_sizes(&b, 0, b.len(), Some(9)), vec![9, 9, 9]);
    }

    #[test]
    fn trun_sizes_without_a_default_fills_zeros() {
        let b: Vec<u8> = full(0, 0, &2u32.to_be_bytes());
        assert_eq!(parse_trun_sizes(&b, 0, b.len(), None), vec![0, 0]);
    }

    // duration(0x100) and size(0x200): the size sits after the duration word
    #[test]
    fn trun_sizes_skips_the_duration_word() {
        let mut payload: Vec<u8> = Vec::new();
        payload.extend_from_slice(&1u32.to_be_bytes());
        payload.extend_from_slice(&1024u32.to_be_bytes()); // duration
        payload.extend_from_slice(&512u32.to_be_bytes());  // size
        let b: Vec<u8> = full(0, 0x300, &payload);
        assert_eq!(parse_trun_sizes(&b, 0, b.len(), None), vec![512]);
    }

    // every optional per-sample field present: size is the second word
    #[test]
    fn trun_sizes_skips_every_optional_field() {
        let flags: u32 = 0x100 | 0x200 | 0x400 | 0x800;
        let mut payload: Vec<u8> = Vec::new();
        payload.extend_from_slice(&1u32.to_be_bytes());
        payload.extend_from_slice(&1u32.to_be_bytes());   // duration
        payload.extend_from_slice(&99u32.to_be_bytes());  // size
        payload.extend_from_slice(&0u32.to_be_bytes());   // flags
        payload.extend_from_slice(&0u32.to_be_bytes());   // composition offset
        let b: Vec<u8> = full(0, flags, &payload);
        assert_eq!(parse_trun_sizes(&b, 0, b.len(), None), vec![99]);
    }

    // a hostile count is bounded by the bytes the box can actually hold
    #[test]
    fn trun_sizes_clamps_a_hostile_count() {
        let mut payload: Vec<u8> = Vec::new();
        payload.extend_from_slice(&u32::MAX.to_be_bytes()); // absurd count
        payload.extend_from_slice(&1u32.to_be_bytes());
        payload.extend_from_slice(&2u32.to_be_bytes());
        let b: Vec<u8> = full(0, 0x200, &payload);
        let sizes: Vec<u32> = parse_trun_sizes(&b, 0, b.len(), None);
        assert_eq!(sizes, vec![1, 2], "the clamp must stop at the real entries");
    }

    // ---- patch_trun ------------------------------------------------------
    #[test]
    fn patch_trun_leaves_a_short_box_alone() {
        let data: Vec<u8> = vec![0u8; 8];
        assert_eq!(patch_trun(&data, 0, 8, 4), data);
    }

    #[test]
    fn patch_trun_shifts_a_present_data_offset() {
        let mut payload: Vec<u8> = Vec::new();
        payload.extend_from_slice(&1u32.to_be_bytes());  // count
        payload.extend_from_slice(&100i32.to_be_bytes()); // data_offset
        let b: Vec<u8> = full(0, 0x1, &payload);
        let out: Vec<u8> = patch_trun(&b, 0, b.len(), 40);
        // the offset moved by -40 (relative to the box: ver/flags is 4, count 4)
        assert_eq!(i32::from_be_bytes(out[8..12].try_into().unwrap()), 60);
    }

    #[test]
    fn patch_trun_without_the_offset_flag_is_unchanged() {
        let mut payload: Vec<u8> = Vec::new();
        payload.extend_from_slice(&1u32.to_be_bytes());
        let b: Vec<u8> = full(0, 0, &payload);
        assert_eq!(patch_trun(&b, 0, b.len(), 40), b);
    }

    // ---- sidx_words / patch_sidx ----------------------------------------
    fn sidx_box(version: u8, count: u16) -> Vec<u8> {
        // `count` entries of twelve bytes each follow the header
        let mut payload: Vec<u8> = vec![0u8; 4];          // ver/flags
        payload[0] = version;                             // the parser branches on this byte
        payload.extend_from_slice(&1u32.to_be_bytes());   // reference_ID
        payload.extend_from_slice(&1000u32.to_be_bytes()); // timescale
        if version == 0 {
            payload.extend_from_slice(&0u32.to_be_bytes());  // earliest_presentation_time
            payload.extend_from_slice(&0u32.to_be_bytes());  // first_offset
        } else {
            payload.extend_from_slice(&0u64.to_be_bytes());
            payload.extend_from_slice(&0u64.to_be_bytes());
        }
        payload.extend_from_slice(&0u16.to_be_bytes());   // reserved
        payload.extend_from_slice(&count.to_be_bytes());
        for _ in 0..count {
            payload.extend_from_slice(&100u32.to_be_bytes()); // referenced_size
            payload.extend_from_slice(&1000u32.to_be_bytes()); // subsegment_duration
            payload.extend_from_slice(&0x9000_0000u32.to_be_bytes()); // SAP
        }
        payload
    }

    fn boxed(typ: &[u8; 4], payload: &[u8]) -> (Vec<u8>, Box) {
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(&((payload.len() + 8) as u32).to_be_bytes());
        out.extend_from_slice(typ);
        out.extend_from_slice(payload);
        let b: Box = Box { typ: *typ, start: 0, content_start: 8, end: out.len() };
        (out, b)
    }

    #[test]
    fn sidx_words_v0_counts_twelve_byte_entries() {
        let (data, b): (Vec<u8>, Box) = boxed(b"sidx", &sidx_box(0, 2));
        let words: Vec<usize> = sidx_words(&data, &b, 0);
        assert_eq!(words.len(), 2);
        assert_eq!(words[1] - words[0], 12);
        assert_eq!(words[0], 8 + 4 + 4 + 4 + 8 + 4);
    }

    // v1 has a 16-byte time pair instead of two u32s — the entry base moves
    #[test]
    fn sidx_words_v1_offsets_are_larger() {
        let (data, b): (Vec<u8>, Box) = boxed(b"sidx", &sidx_box(1, 1));
        let words: Vec<usize> = sidx_words(&data, &b, 0);
        assert_eq!(words.len(), 1);
        assert_eq!(words[0], 8 + 4 + 4 + 4 + 16 + 4);
    }

    #[test]
    fn sidx_words_short_box_is_empty() {
        let (data, b): (Vec<u8>, Box) = boxed(b"sidx", &[0u8; 2]);
        assert!(sidx_words(&data, &b, 0).is_empty());
    }

    // a count that does not fit the box yields nothing rather than bad offsets
    #[test]
    fn sidx_words_hostile_count_is_empty() {
        let (mut data, b): (Vec<u8>, Box) = boxed(b"sidx", &sidx_box(0, 0));
        // rewrite the count to something the box cannot hold
        let at: usize = 8 + 4 + 4 + 4 + 8 + 2;
        data[at..at + 2].copy_from_slice(&0xFFFFu16.to_be_bytes());
        let b: Box = Box { end: data.len(), ..b };
        assert!(sidx_words(&data, &b, 0).is_empty());
    }

    #[test]
    fn patch_sidx_shrinks_only_positive_deltas() {
        // two words: 0x80000000 | 120, and 0x80000000 | 300
        let mut out: Vec<u8> = vec![0u8; 32];
        out[8..12].copy_from_slice(&(0x8000_0000u32 | 120).to_be_bytes());
        out[20..24].copy_from_slice(&(0x8000_0000u32 | 300).to_be_bytes());
        let patches: Vec<(usize, Vec<usize>)> = vec![(0, vec![8, 20])];
        // first delta shrinks by 20, second is zero (leave it alone)
        patch_sidx(&mut out, &[20, 0], &patches);
        assert_eq!(u32::from_be_bytes(out[8..12].try_into().unwrap()), 0x8000_0000 | 100);
        assert_eq!(u32::from_be_bytes(out[20..24].try_into().unwrap()), 0x8000_0000 | 300);
    }

    #[test]
    fn patch_sidx_ignores_out_of_range_targets() {
        let mut out: Vec<u8> = vec![0u8; 16];
        // word offset past the buffer, and a fragment index past the deltas
        patch_sidx(&mut out, &[5], &[(0, vec![1000usize])]);
        patch_sidx(&mut out, &[5], &[(7, vec![8usize])]);
        assert_eq!(out, vec![0u8; 16]);
    }

    // a negative delta (the output grew) must never widen a word
    #[test]
    fn patch_sidx_ignores_negative_deltas() {
        let mut out: Vec<u8> = vec![0u8; 16];
        out[8..12].copy_from_slice(&(0x8000_0000u32 | 500).to_be_bytes());
        patch_sidx(&mut out, &[-30], &[(0, vec![8usize])]);
        assert_eq!(u32::from_be_bytes(out[8..12].try_into().unwrap()), 0x8000_0000 | 500);
    }

    // ---- truncations that stop mid-entry ---------------------------------
    #[test]
    fn senc_entry_header_past_the_end_is_none() {
        // count 1, IV present, but the subsample COUNT word is cut off
        let mut payload: Vec<u8> = Vec::new();
        payload.extend_from_slice(&1u32.to_be_bytes());
        payload.extend_from_slice(&[1u8; 8]);
        let b: Vec<u8> = full(0, 0x2, &payload);
        // end sits one byte into the subsample count field
        assert_eq!(parse_senc(&b, 0, b.len() - 1), None);
    }

    #[test]
    fn tfhd_size_word_past_the_box_is_none() {
        // flags 0x10 promises the size but only two of its four bytes exist
        let b: Vec<u8> = full(0, 0x10, &{
            let mut p: Vec<u8> = Vec::new();
            p.extend_from_slice(&1u32.to_be_bytes()); // track_ID
            p.extend_from_slice(&[0u8; 2]);           // half a size word
            p
        });
        assert_eq!(parse_tfhd(&b, 0, b.len()), None);
    }

    // a trun with first_sample_flags (0x4) must skip that word before the sizes
    #[test]
    fn trun_sizes_skip_first_sample_flags() {
        let flags: u32 = 0x4 | 0x200;
        let mut payload: Vec<u8> = Vec::new();
        payload.extend_from_slice(&1u32.to_be_bytes());
        payload.extend_from_slice(&0xDEAD_BEEFu32.to_be_bytes()); // first_sample_flags
        payload.extend_from_slice(&42u32.to_be_bytes());          // the real size
        let b: Vec<u8> = full(0, flags, &payload);
        assert_eq!(parse_trun_sizes(&b, 0, b.len(), None), vec![42],
                   "the flags word must not be read as a size");
    }

    // a trun declaring sizes but with NO optional-field stride falls back to the
    // default fill (the `flags & 0x200 == 0 || stride == 0` arm)
    #[test]
    fn trun_sizes_with_no_stride_falls_back() {
        // flags 0 and a count of 2: no per-entry table at all
        let b: Vec<u8> = full(0, 0, &{
            let mut p: Vec<u8> = Vec::new();
            p.extend_from_slice(&2u32.to_be_bytes());
            p.extend_from_slice(&[0u8; 8]);
            p
        });
        assert_eq!(parse_trun_sizes(&b, 0, b.len(), Some(7)), vec![7, 7]);
    }

    // a box that ends mid-entry is clamped to the entries it can actually hold
    #[test]
    fn trun_sizes_entry_past_the_box_is_dropped() {
        let mut payload: Vec<u8> = Vec::new();
        payload.extend_from_slice(&3u32.to_be_bytes());
        payload.extend_from_slice(&11u32.to_be_bytes());
        payload.extend_from_slice(&22u32.to_be_bytes());
        payload.extend_from_slice(&33u32.to_be_bytes());
        let b: Vec<u8> = full(0, 0x200, &payload);
        // end one byte early: the third word is unreadable, so the count clamps to 2
        assert_eq!(parse_trun_sizes(&b, 0, b.len() - 1, None), vec![11, 22],
                   "only the fully readable entries may appear");
        // and the in-range read path returns the real values when nothing is cut
        assert_eq!(parse_trun_sizes(&b, 0, b.len(), None), vec![11, 22, 33]);
    }

    // a sidx whose count word is cut off yields no words (the header grew from
    // v0 to v1 and the guard covers both)
    #[test]
    fn sidx_written_short_of_its_header_is_empty() {
        let (data, b) = boxed(b"sidx", &[0u8; 4]);
        assert!(sidx_words(&data, &b, 0).is_empty());
    }
}
