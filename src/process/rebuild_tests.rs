// Header-sanitizer unit tests. The e2e path only ever feeds these readers a
// well-formed enca/stsd, so every "wrong shape" branch (no mvex, a truncated
// sample entry, a stsd of the wrong width, box-spam) went unexecuted.

#[cfg(test)]
mod tests {
    use crate::boxes::parse;
    use crate::process::rebuild::{
        find_kid, has_chunk_offsets, rebuild_container, trex_defaults,
    };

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

    // ---- trex_defaults ---------------------------------------------------
    #[test]
    fn trex_defaults_without_moov_is_none() {
        let data: Vec<u8> = box_bytes(b"ftyp", b"M4A ");
        let top = parse(&data, 0, data.len());
        assert_eq!(trex_defaults(&data, &top), None);
    }

    #[test]
    fn trex_defaults_without_mvex_is_none() {
        let data: Vec<u8> = box_bytes(b"moov", &box_bytes(b"mvhd", &[0u8; 100]));
        let top = parse(&data, 0, data.len());
        assert_eq!(trex_defaults(&data, &top), None);
    }

    #[test]
    fn trex_defaults_reads_duration_and_size() {
        let trex: Vec<u8> = full(b"trex", 0, 0, &{
            let mut p: Vec<u8> = Vec::new();
            p.extend_from_slice(&1u32.to_be_bytes());    // track_ID
            p.extend_from_slice(&0u32.to_be_bytes());    // desc_index
            p.extend_from_slice(&1024u32.to_be_bytes()); // duration
            p.extend_from_slice(&256u32.to_be_bytes());  // size
            p
        });
        let data: Vec<u8> = box_bytes(b"moov", &box_bytes(b"mvex", &trex));
        let top = parse(&data, 0, data.len());
        assert_eq!(trex_defaults(&data, &top), Some((1024, 256)));
    }

    // a trex too short to hold duration+size must be skipped, not read past
    #[test]
    fn trex_defaults_skips_a_truncated_trex() {
        let trex: Vec<u8> = full(b"trex", 0, 0, &[0u8; 8]); // needs 16 payload bytes
        let data: Vec<u8> = box_bytes(b"moov", &box_bytes(b"mvex", &trex));
        let top = parse(&data, 0, data.len());
        assert_eq!(trex_defaults(&data, &top), None);
    }

    // ---- has_chunk_offsets -----------------------------------------------
    #[test]
    fn empty_stco_has_no_offsets() {
        // a fragmented file's stco carries count 0
        let stco: Vec<u8> = full(b"stco", 0, 0, &0u32.to_be_bytes());
        assert!(!has_chunk_offsets(&stco, 0));
    }

    #[test]
    fn stco_with_entries_has_offsets() {
        let stco: Vec<u8> = full(b"stco", 0, 0, &{
            let mut p: Vec<u8> = Vec::new();
            p.extend_from_slice(&1u32.to_be_bytes());
            p.extend_from_slice(&4096u32.to_be_bytes());
            p
        });
        assert!(has_chunk_offsets(&stco, 0));
    }

    #[test]
    fn co64_with_entries_has_offsets() {
        let co64: Vec<u8> = full(b"co64", 0, 0, &{
            let mut p: Vec<u8> = Vec::new();
            p.extend_from_slice(&1u32.to_be_bytes());
            p.extend_from_slice(&4096u64.to_be_bytes());
            p
        });
        assert!(has_chunk_offsets(&co64, 0));
    }

    // a stco whose count field is cut off cannot claim offsets
    #[test]
    fn truncated_stco_has_no_offsets() {
        let stco: Vec<u8> = full(b"stco", 0, 0, &[]);
        assert!(!has_chunk_offsets(&stco, 0));
    }

    // offsets live inside a nested stbl — the recursive arm must find them
    #[test]
    fn nested_chunk_offsets_are_found() {
        let stco: Vec<u8> = full(b"stco", 0, 0, &{
            let mut p: Vec<u8> = Vec::new();
            p.extend_from_slice(&1u32.to_be_bytes());
            p.extend_from_slice(&16u32.to_be_bytes());
            p
        });
        let stbl: Vec<u8> = box_bytes(b"stbl", &stco);
        assert!(has_chunk_offsets(&stbl, 0));
    }

    #[test]
    fn depth_cap_stops_the_search() {
        let stco: Vec<u8> = full(b"stco", 0, 0, &{
            let mut p: Vec<u8> = Vec::new();
            p.extend_from_slice(&1u32.to_be_bytes());
            p.extend_from_slice(&16u32.to_be_bytes());
            p
        });
        let stbl: Vec<u8> = box_bytes(b"stbl", &stco);
        // a depth already past the cap must return false without recursing
        assert!(!has_chunk_offsets(&stbl, 1000));
    }

    // ---- rebuild_container -----------------------------------------------
    #[test]
    fn rebuild_container_drops_pssh() {
        let pssh: Vec<u8> = full(b"pssh", 0, 0, &[0u8; 32]);
        let mvhd: Vec<u8> = full(b"mvhd", 0, 0, &[0u8; 100]);
        let mut moov: Vec<u8> = Vec::new();
        moov.extend_from_slice(&pssh);
        moov.extend_from_slice(&mvhd);
        let out: Vec<u8> = rebuild_container(&moov, 0, moov.len(), 0);
        assert!(out.windows(4).all(|w| w != b"pssh"), "every pssh must be dropped");
        assert!(out.windows(4).any(|w| w == b"mvhd"), "everything else is kept");
    }

    // beyond the depth cap containers are copied verbatim, not recursed into
    #[test]
    fn rebuild_container_stops_at_the_depth_cap() {
        let pssh: Vec<u8> = full(b"pssh", 0, 0, &[0u8; 32]);
        let trak: Vec<u8> = box_bytes(b"trak", &pssh);
        let out: Vec<u8> = rebuild_container(&trak, 0, trak.len(), 1000);
        assert!(out.windows(4).any(|w| w == b"pssh"),
                "past the depth cap the raw bytes must pass through");
    }

    // ---- find_kid / parse_tenc -------------------------------------------
    fn tenc(version: u8) -> Vec<u8> {
        // parse_tenc reads the version at content+0 and the KID at
        // content+8 (v0) or content+9 (v1) — so v1 needs exactly one extra
        // byte between the version/flags word and the KID
        let mut p: Vec<u8> = Vec::new();
        let gap: usize = if version == 1 { 5 } else { 4 };
        p.extend_from_slice(&vec![0u8; gap]);
        p.extend_from_slice(&[0xAB; 16]);
        full(b"tenc", version, 0, &p)
    }

    fn enca_with(tenc_box: &[u8]) -> Vec<u8> {
        let sinf: Vec<u8> = box_bytes(b"sinf", &box_bytes(b"schi", tenc_box));
        let mut payload: Vec<u8> = vec![0u8; 28]; // audio sample entry prefix
        payload.extend_from_slice(&sinf);
        box_bytes(b"enca", &payload)
    }

    #[test]
    fn find_kid_reads_a_v0_tenc() {
        let enca: Vec<u8> = enca_with(&tenc(0));
        let stsd: Vec<u8> = full(b"stsd", 0, 0, &{
            let mut p: Vec<u8> = Vec::new();
            p.extend_from_slice(&1u32.to_be_bytes());
            p.extend_from_slice(&enca);
            p
        });
        let stbl: Vec<u8> = box_bytes(b"stbl", &stsd);
        let minf: Vec<u8> = box_bytes(b"minf", &stbl);
        let mdia: Vec<u8> = box_bytes(b"mdia", &minf);
        let trak: Vec<u8> = box_bytes(b"trak", &mdia);
        let data: Vec<u8> = box_bytes(b"moov", &trak);
        assert_eq!(find_kid(&data), Some([0xAB; 16]));
    }

    // v1 shifts the KID by the three pattern bytes — a v0 offset would read
    // the wrong sixteen bytes
    #[test]
    fn find_kid_reads_a_v1_tenc() {
        let enca: Vec<u8> = enca_with(&tenc(1));
        let stsd: Vec<u8> = full(b"stsd", 0, 0, &{
            let mut p: Vec<u8> = Vec::new();
            p.extend_from_slice(&1u32.to_be_bytes());
            p.extend_from_slice(&enca);
            p
        });
        let stbl: Vec<u8> = box_bytes(b"stbl", &stsd);
        let minf: Vec<u8> = box_bytes(b"minf", &stbl);
        let mdia: Vec<u8> = box_bytes(b"mdia", &minf);
        let trak: Vec<u8> = box_bytes(b"trak", &mdia);
        let data: Vec<u8> = box_bytes(b"moov", &trak);
        assert_eq!(find_kid(&data), Some([0xAB; 16]));
    }

    #[test]
    fn find_kid_without_moov_is_none() {
        let data: Vec<u8> = box_bytes(b"ftyp", b"M4A ");
        assert_eq!(find_kid(&data), None);
    }

    // a tenc that cannot hold 16 KID bytes must yield None, not a slice panic
    #[test]
    fn truncated_tenc_is_none() {
        let short: Vec<u8> = full(b"tenc", 0, 0, &[0u8; 10]);
        let sinf: Vec<u8> = box_bytes(b"sinf", &box_bytes(b"schi", &short));
        let mut payload: Vec<u8> = vec![0u8; 28];
        payload.extend_from_slice(&sinf);
        let enca: Vec<u8> = box_bytes(b"enca", &payload);
        let stsd: Vec<u8> = full(b"stsd", 0, 0, &{
            let mut p: Vec<u8> = Vec::new();
            p.extend_from_slice(&1u32.to_be_bytes());
            p.extend_from_slice(&enca);
            p
        });
        let stbl: Vec<u8> = box_bytes(b"stbl", &stsd);
        let minf: Vec<u8> = box_bytes(b"minf", &stbl);
        let mdia: Vec<u8> = box_bytes(b"mdia", &minf);
        let trak: Vec<u8> = box_bytes(b"trak", &mdia);
        let data: Vec<u8> = box_bytes(b"moov", &trak);
        assert_eq!(find_kid(&data), None);
    }

    // a bare moov with nothing nested is not a KID source
    #[test]
    fn empty_moov_has_no_kid() {
        let data: Vec<u8> = box_bytes(b"moov", &box_bytes(b"mvhd", &[0u8; 100]));
        assert_eq!(find_kid(&data), None);
    }
}
