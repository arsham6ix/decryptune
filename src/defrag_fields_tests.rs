// Field-reader unit tests for defrag: be32 / timescale / patch_duration /
// fix_elst, including the v1 (64-bit) field layouts no fixture produces.

#[cfg(test)]
mod tests {
    use crate::boxes::Box;
    use crate::defrag::{be32, fix_elst, patch_duration, timescale};
    use crate::Err;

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
