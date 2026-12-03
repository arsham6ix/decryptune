// walk_offsets / adjust_offsets tests: every stco and co64 guard plus the
// container descent polish uses to move chunk offsets with the file. The v1
// and elst arithmetic live in polish_fields_tests.rs.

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

    fn mvhd_v1(ts: u32, dur: u64) -> Vec<u8> {
        let mut p: Vec<u8> = vec![1u8];
        p.extend_from_slice(&[0u8; 3]);
        p.extend_from_slice(&[0u8; 16]);
        p.extend_from_slice(&ts.to_be_bytes());
        p.extend_from_slice(&dur.to_be_bytes());
        p.extend_from_slice(&[0u8; 80]);
        box_bytes(b"mvhd", &p)
    }

    fn tkhd_v1(dur: u64) -> Vec<u8> {
        let mut p: Vec<u8> = vec![1u8];
        p.extend_from_slice(&[0u8; 3]);
        p.extend_from_slice(&[0u8; 16]);
        p.extend_from_slice(&1u32.to_be_bytes());
        p.extend_from_slice(&[0u8; 4]);
        p.extend_from_slice(&dur.to_be_bytes());
        p.extend_from_slice(&[0u8; 60]);
        box_bytes(b"tkhd", &p)
    }


    // ---- walk_offsets ----------------------------------------------------
    fn stco_entries(offsets: &[u32]) -> Vec<u8> {
        let mut p: Vec<u8> = vec![0u8; 4];
        p.extend_from_slice(&(offsets.len() as u32).to_be_bytes());
        for o in offsets { p.extend_from_slice(&o.to_be_bytes()); }
        box_bytes(b"stco", &p)
    }

    fn co64_entries(offsets: &[u64]) -> Vec<u8> {
        let mut p: Vec<u8> = vec![0u8; 4];
        p.extend_from_slice(&(offsets.len() as u32).to_be_bytes());
        for o in offsets { p.extend_from_slice(&o.to_be_bytes()); }
        box_bytes(b"co64", &p)
    }

    #[test]
    fn walk_offsets_rejects_a_bad_range() {
        let mut buf: Vec<u8> = vec![0u8; 16];
        assert_eq!(walk_offsets(&mut buf, 0, 16, 4, 0, 1000), None, "depth cap");
        assert_eq!(walk_offsets(&mut buf, 8, 4, 4, 0, 0), None, "lo past hi");
        assert_eq!(walk_offsets(&mut buf, 0, 100, 4, 0, 0), None, "hi past the buffer");
    }

    #[test]
    fn walk_offsets_shifts_a_co64_table() {
        let mut buf: Vec<u8> = co64_entries(&[1000, 2000]);
        let n: usize = buf.len();
        assert_eq!(walk_offsets(&mut buf, 0, n, -100, 1000, 0), Some(()));
        assert_eq!(u64::from_be_bytes(buf[16..24].try_into().unwrap()), 900);
        assert_eq!(u64::from_be_bytes(buf[24..32].try_into().unwrap()), 1900);
    }

    #[test]
    fn walk_offsets_co64_guards() {
        // an offset before mdat cannot be sample data
        let mut buf: Vec<u8> = co64_entries(&[10]);
        let n: usize = buf.len();
        assert_eq!(walk_offsets(&mut buf, 0, n, 4, 1000, 0), None);

        // shifting below zero is refused
        let mut buf: Vec<u8> = co64_entries(&[1000]);
        let n: usize = buf.len();
        assert_eq!(walk_offsets(&mut buf, 0, n, -2000, 0, 0), None);

        // a count word promising more entries than the box holds
        let mut buf: Vec<u8> = co64_entries(&[1000]);
        let count_at: usize = 12;
        buf[count_at..count_at + 4].copy_from_slice(&9u32.to_be_bytes());
        let n: usize = buf.len();
        assert_eq!(walk_offsets(&mut buf, 0, n, 0, 0, 0), None);
    }

    #[test]
    fn walk_offsets_stco_guards() {
        // an offset before mdat
        let mut buf: Vec<u8> = stco_entries(&[10]);
        let n: usize = buf.len();
        assert_eq!(walk_offsets(&mut buf, 0, n, 4, 1000, 0), None);

        // a shift that would go negative
        let mut buf: Vec<u8> = stco_entries(&[1000]);
        let n: usize = buf.len();
        assert_eq!(walk_offsets(&mut buf, 0, n, -2000, 0, 0), None);

        // a shift that would overflow the u32 ceiling
        let mut buf: Vec<u8> = stco_entries(&[u32::MAX - 1]);
        let n: usize = buf.len();
        assert_eq!(walk_offsets(&mut buf, 0, n, 10, 0, 0), None);

        // a count word promising more entries than the box holds
        let mut buf: Vec<u8> = stco_entries(&[1000]);
        buf[12..16].copy_from_slice(&9u32.to_be_bytes());
        let n: usize = buf.len();
        assert_eq!(walk_offsets(&mut buf, 0, n, 0, 0, 0), None);
    }

    // stco inside a nested container is still reached, and `meta` starts its
    // children four bytes in (fullbox)
    #[test]
    fn walk_offsets_descends_through_containers_and_meta() {
        let stbl: Vec<u8> = box_bytes(b"stbl", &stco_entries(&[1000]));
        let minf: Vec<u8> = box_bytes(b"minf", &stbl);
        let mut meta_p: Vec<u8> = vec![0u8; 4];
        meta_p.extend_from_slice(&minf);
        let mut buf: Vec<u8> = box_bytes(b"meta", &meta_p);
        let n: usize = buf.len();
        assert_eq!(walk_offsets(&mut buf, 0, n, -100, 1000, 0), Some(()));
        let at: usize = buf.windows(4).position(|w| w == b"stco").unwrap();
        assert_eq!(read_u32(&buf, at + 12), Some(900));
    }

    #[test]
    fn walk_offsets_ignores_unknown_boxes() {
        let mut buf: Vec<u8> = box_bytes(b"free", &[0u8; 8]);
        let n: usize = buf.len();
        assert_eq!(walk_offsets(&mut buf, 0, n, 10, 0, 0), Some(()));
    }

    // ---- adjust_offsets --------------------------------------------------
    #[test]
    fn adjust_offsets_walks_a_real_moov_body() {
        let children: Vec<u8> = box_bytes(b"trak", &box_bytes(b"mdia", &box_bytes(
            b"minf", &box_bytes(b"stbl", &stco_entries(&[5000])))));
        let mut body: Vec<u8> = box_bytes(b"moov", &children);
        assert_eq!(adjust_offsets(&mut body, -200, 4000), Some(()));
        let at: usize = body.windows(4).position(|w| w == b"stco").unwrap();
        assert_eq!(read_u32(&body, at + 12), Some(4800));
    }

    // a moov holding a trak with its own tkhd but a shorter per_trak list must
    // fall back to the movie duration instead of dropping the track
    #[test]
    fn patch_durations_falls_back_to_the_movie_length() {
        let tkhd: Vec<u8> = tkhd_v1(1);
        let moov: Vec<u8> = box_bytes(b"moov", &{
            let mut m: Vec<u8> = Vec::new();
            m.extend_from_slice(&mvhd_v1(1000, 1));
            m.extend_from_slice(&box_bytes(b"trak", &tkhd));
            m
        });
        let mut buf: Vec<u8> = moov;
        assert_eq!(patch_durations(&mut buf, &[], 4242), Some(()));
        let at: usize = buf.windows(4).position(|w| w == b"tkhd").unwrap();
        assert_eq!(u64::from_be_bytes(buf[at + 32..at + 40].try_into().unwrap()), 4242,
                   "a track without its own entry takes the movie length");
    }
}
