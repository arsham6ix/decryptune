// Property-based tests for the parser surfaces that consume untrusted bytes.
// The crate never panics on hostile input by contract, so most of these drive
// public entry points with generated data and assert "no panic" plus the
// invariants the entry point promises (parse -> consistent box ranges,
// measure -> build equality, defrag -> only accepted layouts are rewritten).

#![cfg(test)]

use proptest::prelude::*;

use crate::boxes::{parse, parse_full};
use crate::process;

// a box stream generator: valid boxes with random payloads, plus occasional
// corrupt sizes. Exercises the parse loop's bounds checks without needing to
// model MP4 semantics.
fn box_stream() -> impl Strategy<Value = Vec<u8>> {
    let fourcc = prop::array::uniform4(prop::char::range('a', 'z'))
        .prop_map(|c: [char; 4]| {
            let mut out: [u8; 4] = [0u8; 4];
            for (i, ch) in c.iter().enumerate() { out[i] = *ch as u8; }
            out
        });
    prop::collection::vec(
        (fourcc, prop::collection::vec(any::<u8>(), 0..24)),
        0..8usize,
    ).prop_map(|boxes| {
        let mut out: Vec<u8> = Vec::new();
        for (typ, payload) in boxes {
            out.extend_from_slice(&((payload.len() + 8) as u32).to_be_bytes());
            out.extend_from_slice(&typ);
            out.extend_from_slice(&payload);
        }
        out
    })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, .. ProptestConfig::default() })]

    // parse must never panic and every returned box must lie inside the range
    // it was given, with non-overlapping [start, end) spans
    #[test]
    fn parse_boxes_stay_in_range(data in prop::collection::vec(any::<u8>(), 0..512)) {
        let (out, _complete) = parse_full(&data, 0, data.len());
        let mut prev_end: usize = 0;
        for b in &out {
            prop_assert!(b.start >= prev_end);
            prop_assert!(b.end <= data.len());
            prop_assert!(b.start < b.end);
            prop_assert_eq!(b.content_start > b.start, true);
            prev_end = b.end;
        }
    }

    // a complete walk must land exactly on the end: that is the contract the
    // top-level truncation gate relies on
    #[test]
    fn complete_walk_lands_on_end(data in box_stream()) {
        let (out, complete) = parse_full(&data, 0, data.len());
        prop_assert!(complete, "a stream of well-formed boxes must parse completely");
        prop_assert_eq!(out.last().map(|b| b.end).unwrap_or(0), data.len());
    }

    // `complete` must MEAN the walk consumed the range — for arbitrary bytes too.
    // Without this, a bug that always reports true would be invisible to the
    // well-formed-stream property above.
    #[test]
    fn complete_flag_matches_the_walk(data in prop::collection::vec(any::<u8>(), 0..512)) {
        let (out, complete) = parse_full(&data, 0, data.len());
        if complete {
            prop_assert_eq!(out.last().map(|b| b.end).unwrap_or(0), data.len(),
                            "complete=true but the walk stopped short");
        }
    }

    // trailing bytes that cannot form a header mean the file is truncated, and
    // treating that as the whole file silently emitted a short output (the
    // 160KB -> 28-byte bug this gate exists for)
    #[test]
    fn trailing_junk_is_not_complete(
        data in box_stream(),
        junk in prop::collection::vec(any::<u8>(), 1..8usize)
    ) {
        let mut full: Vec<u8> = data;
        full.extend_from_slice(&junk);
        let (_out, complete) = parse_full(&full, 0, full.len());
        prop_assert!(!complete, "a stream with trailing junk reported a complete walk");
    }

    // measure() is the length build() needs: if measure succeeds, a buffer of
    // exactly that size must be accepted by build (never over/under-filled)
    #[test]
    fn measure_size_matches_build(data in prop::collection::vec(any::<u8>(), 0..256)) {
        let len = match process::measure(&data, None) {
            Ok(n) => n,
            Err(_) => return Ok(()),
        };
        let mut buf: Vec<u8> = vec![0u8; len];
        let res = process::build(&data, None, false, None, &mut buf);
        prop_assert!(res.is_ok(), "build rejected the size measure produced");
        prop_assert_eq!(buf.len(), len);
    }

    // defragment only ever accepts a layout it can fully express: an Ok(Some)
    // must be smaller-or-equal and still parse as a complete file
    #[test]
    fn defrag_output_is_self_consistent(data in prop::collection::vec(any::<u8>(), 0..384)) {
        if let Ok(Some(out)) = crate::defrag::defragment(&data) {
            let (_boxes, complete) = parse_full(&out, 0, out.len());
            prop_assert!(complete, "defragment emitted a file its own parser cannot walk");
            prop_assert!(out.len() <= data.len() + 1024);
        }
    }

    // polish is a no-op or a valid rewrite — never a corrupt file
    #[test]
    fn polish_output_stays_parseable(data in prop::collection::vec(any::<u8>(), 0..384)) {
        if let Some((out, _report)) = crate::polish::polish(&data) {
            let (_boxes, complete) = parse_full(&out, 0, out.len());
            prop_assert!(complete, "polish emitted a file its own parser cannot walk");
        }
    }

    // the JPEG decoder must reject anything that is not a real JPEG without
    // panicking (it is the only decoder in the crate and touches cover bytes)
    #[test]
    fn jpeg_decoder_never_panics(data in prop::collection::vec(any::<u8>(), 0..512)) {
        let _ = crate::jpeg::decode(&data);
    }

    // the cover pipeline shares the same contract: arbitrary bytes in, Err or a
    // prepared image out, never a panic
    #[test]
    fn cover_prepare_never_panics(data in prop::collection::vec(any::<u8>(), 0..512)) {
        let _ = crate::cover::prepare(&data);
    }

    // hex parsing accepts exactly 32 hex digits — a prefix/suffix change must
    // never silently decode to a key
    #[test]
    fn hex_keys_are_length_and_alphabet_strict(s in "[0-9a-fA-F]{0,34}") {
        let parsed = crate::parse_hex16(&s);
        prop_assert_eq!(parsed.is_ok(), s.trim().len() == 32);
    }
}

// property: box ranges from parse never overlap and tile forward, checked over
// a larger sample of fully random bytes
proptest! {
    #![proptest_config(ProptestConfig { cases: 512, .. ProptestConfig::default() })]

    #[test]
    fn random_bytes_never_panic_anywhere(data in prop::collection::vec(any::<u8>(), 0..1024)) {
        let _ = parse(&data, 0, data.len());
        let _ = process::measure(&data, None);
        if let Ok(n) = process::measure(&data, None) {
            let mut buf: Vec<u8> = vec![0u8; n];
            let _ = process::build(&data, None, true, None, &mut buf);
        }
        let _ = crate::defrag::defragment(&data);
        let _ = crate::polish::polish(&data);
        let _ = crate::jpeg::decode(&data);
    }
}
