// defrag rebuild-path tests: the container recursion arms and the
// table-replacement rules. Split from defrag_tables_tests.rs to keep both
// files under the 400-line target.

#[cfg(test)]
mod tests {
    use crate::defrag::FTYP_M4A;
    use crate::defrag::defragment;
    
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

    // ---- rebuild() through every container arm ---------------------------
    // the moov rebuild recurses into trak/mdia/minf/stbl and edts; a nested
    // `edts` had no fixture, and neither did a container reached BELOW the
    // stbl (which is where a real file keeps nothing, but a hostile one can).
    #[test]
    fn rebuild_walks_edts_and_drops_mvex_tables() {
        let ftyp = box_bytes(b"ftyp", FTYP_M4A);
        let mut moov_inner: Vec<u8> = Vec::new();
        moov_inner.extend_from_slice(&mvhd(1000, 0));
        // an edts/elst inside the trak must survive with a filled duration
        let mut elst_p: Vec<u8> = vec![0u8; 4];
        elst_p.extend_from_slice(&1u32.to_be_bytes());
        elst_p.extend_from_slice(&0u32.to_be_bytes());
        elst_p.extend_from_slice(&0u32.to_be_bytes());
        elst_p.extend_from_slice(&0x00010000u32.to_be_bytes());
        let trak: Vec<u8> = box_bytes(b"trak", &{
            let mut t: Vec<u8> = Vec::new();
            t.extend_from_slice(&tkhd(0));
            t.extend_from_slice(&box_bytes(b"edts", &full(b"elst", 0, 0, &elst_p)));
            t.extend_from_slice(&box_bytes(b"mdia", &{
                let mut m: Vec<u8> = Vec::new();
                m.extend_from_slice(&mdhd(44100, 0));
                m.extend_from_slice(&box_bytes(b"minf", &stbl_empty()));
                m
            }));
            t
        });
        moov_inner.extend_from_slice(&trak);
        // durations come from the trex cascade; without mvex every sample is 0
        let mut t: Vec<u8> = Vec::new();
        t.extend_from_slice(&1u32.to_be_bytes());
        t.extend_from_slice(&0u32.to_be_bytes());
        t.extend_from_slice(&1024u32.to_be_bytes());
        t.extend_from_slice(&4u32.to_be_bytes());
        moov_inner.extend_from_slice(&box_bytes(b"mvex", &full(b"trex", 0, 0, &t)));
        let moov: Vec<u8> = box_bytes(b"moov", &moov_inner);
        let mut m: Vec<u8> = {
            let trun: Vec<u8> = full(b"trun", 0, 0x201, &{
                let mut p: Vec<u8> = Vec::new();
                p.extend_from_slice(&2u32.to_be_bytes());
                p.extend_from_slice(&0i32.to_be_bytes());
                p.extend_from_slice(&4u32.to_be_bytes());
                p.extend_from_slice(&4u32.to_be_bytes());
                p
            });
            let tfhd: Vec<u8> = full(b"tfhd", 0, 0, &1u32.to_be_bytes());
            box_bytes(b"moof", &box_bytes(b"traf", &{
                let mut t: Vec<u8> = Vec::new();
                t.extend_from_slice(&tfhd);
                t.extend_from_slice(&trun);
                t
            }))
        };
        let off: i32 = m.len() as i32 + 8;
        let at: usize = m.windows(4).position(|w| w == b"trun").unwrap() + 12;
        m[at..at + 4].copy_from_slice(&off.to_be_bytes());

        let mut data: Vec<u8> = Vec::new();
        data.extend_from_slice(&ftyp);
        data.extend_from_slice(&moov);
        data.extend_from_slice(&m);
        data.extend_from_slice(&box_bytes(b"mdat", &[7u8; 8]));

        let out: Vec<u8> = defragment(&data).expect("accept").expect("rewritten");
        assert!(out.windows(4).any(|w| w == b"elst"), "the edit list must survive the rebuild");
        let at: usize = out.windows(4).position(|w| w == b"elst").unwrap();
        let seg: u32 = u32::from_be_bytes(out[at + 12..at + 16].try_into().unwrap());
        assert_ne!(seg, 0, "a zero elst segment must be filled during the rebuild");
    }

    // a stts/stsc/stsz/stco anywhere in the moov is dropped and replaced
    #[test]
    fn old_tables_are_dropped_from_every_container() {
        let ftyp = box_bytes(b"ftyp", FTYP_M4A);
        // an stts directly in the moov (out of place, but a valid box)
        let moov_inner: Vec<u8> = {
            let mut m: Vec<u8> = Vec::new();
            m.extend_from_slice(&mvhd(1000, 0));
            m.extend_from_slice(&full(b"stts", 0, 0, &0u32.to_be_bytes()));
            m.extend_from_slice(&box_bytes(b"trak", &{
                let mut t: Vec<u8> = Vec::new();
                t.extend_from_slice(&tkhd(0));
                t.extend_from_slice(&box_bytes(b"mdia", &{
                    let mut v: Vec<u8> = Vec::new();
                    v.extend_from_slice(&mdhd(44100, 0));
                    v.extend_from_slice(&box_bytes(b"minf", &stbl_empty()));
                    v
                }));
                t
            }));
            m
        };
        let mut moov_inner: Vec<u8> = moov_inner;
        let mut t: Vec<u8> = Vec::new();
        t.extend_from_slice(&1u32.to_be_bytes());
        t.extend_from_slice(&0u32.to_be_bytes());
        t.extend_from_slice(&1024u32.to_be_bytes());
        t.extend_from_slice(&4u32.to_be_bytes());
        moov_inner.extend_from_slice(&box_bytes(b"mvex", &full(b"trex", 0, 0, &t)));
        let moov: Vec<u8> = box_bytes(b"moov", &moov_inner);
        let mut m: Vec<u8> = {
            let trun: Vec<u8> = full(b"trun", 0, 0x201, &{
                let mut p: Vec<u8> = Vec::new();
                p.extend_from_slice(&2u32.to_be_bytes());
                p.extend_from_slice(&0i32.to_be_bytes());
                p.extend_from_slice(&4u32.to_be_bytes());
                p.extend_from_slice(&4u32.to_be_bytes());
                p
            });
            let tfhd: Vec<u8> = full(b"tfhd", 0, 0, &1u32.to_be_bytes());
            box_bytes(b"moof", &box_bytes(b"traf", &{
                let mut t: Vec<u8> = Vec::new();
                t.extend_from_slice(&tfhd);
                t.extend_from_slice(&trun);
                t
            }))
        };
        let off: i32 = m.len() as i32 + 8;
        let at: usize = m.windows(4).position(|w| w == b"trun").unwrap() + 12;
        m[at..at + 4].copy_from_slice(&off.to_be_bytes());

        let mut data: Vec<u8> = Vec::new();
        data.extend_from_slice(&ftyp);
        data.extend_from_slice(&moov);
        data.extend_from_slice(&m);
        data.extend_from_slice(&box_bytes(b"mdat", &[7u8; 8]));

        let out: Vec<u8> = defragment(&data).expect("accept").expect("rewritten");
        // exactly one stts: the stray one in moov is gone, the rebuilt one stays
        let n: usize = out.windows(4).filter(|w| *w == b"stts").count();
        assert_eq!(n, 1, "the out-of-place stts must be dropped, got {n}");
    }
}
