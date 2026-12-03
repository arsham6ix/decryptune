// Parallel-decrypt tests: chunk splitting, worker folding and the merged
// histogram. Split from chunk_tests.rs to keep both files under 400 lines.

#[cfg(test)]
mod tests {
    use crate::process::chunk::{decrypt_job, job_chunks, live_prefix, run_chunk, run_jobs_with};
    use crate::process::crypt::Job;

    fn job(range: std::ops::Range<usize>, ivs: Option<Vec<[u8; 16]>>, sizes: Vec<u32>, judged: bool) -> Job {
        Job {
            encrypted: ivs.is_some(),
            range,
            ivs,
            sizes,
            default: None,
            judged,
        }
    }

    // ---- the parallel path -----------------------------------------------
    // run_jobs only splits across threads above MIN_PAR_BYTES (8MB). Passing a
    // zero threshold drives the same code on a few hundred bytes, so the
    // chunk splitting, worker folding and partial-histogram merge all execute.
    fn striped_plaintext(len: usize) -> (Vec<u8>, Vec<u8>, Vec<[u8; 16]>, Vec<u32>) {
        // 64 samples of `sz` bytes, all encrypted with a distinct IV each
        let key: [u8; 16] = [0x5Au8; 16];
        let sz: usize = 16;
        let n: usize = len / sz;
        let ivs: Vec<[u8; 16]> = (0..n).map(|i| [i as u8; 16]).collect();
        let sizes: Vec<u32> = vec![sz as u32; n];
        let plain: Vec<u8> = (0..len).map(|i| (i * 37) as u8).collect();
        let mut cipher: Vec<u8> = plain.clone();
        let j = job(0..len, Some(ivs.clone()), sizes.clone(), true);
        decrypt_job(&mut cipher, &j, Some(&key));
        (plain, cipher, ivs, sizes)
    }

    // the parallel decrypt must restore exactly what the serial pass restores
    #[test]
    fn the_parallel_path_matches_the_serial_one() {
        let (plain, cipher, ivs, sizes) = striped_plaintext(64 * 16);
        let key: [u8; 16] = [0x5Au8; 16];

        let mut serial: Vec<u8> = cipher.clone();
        let j_serial = job(0..serial.len(), Some(ivs.clone()), sizes.clone(), true);
        let a = decrypt_job(&mut serial[..], &j_serial, Some(&key));

        let mut par: Vec<u8> = cipher.clone();
        let j_par = job(0..par.len(), Some(ivs.clone()), sizes.clone(), true);
        let stats = run_jobs_with(&mut par, vec![j_par], Some(&key), 0);

        assert_eq!(par, plain, "the split decrypt must reproduce the plaintext exactly");
        assert_eq!(par, serial, "parallel and serial must agree byte for byte");
        assert_eq!(stats.len(), 1);
        assert_eq!(stats[0].bytes, serial.len());
        assert_eq!(stats[0].chi2, a.chi2, "the merged histogram must give the same statistic");
    }

    // two fragments, each split: every job's verdict must land on its own row
    #[test]
    fn the_parallel_path_labels_each_fragment() {
        let len: usize = 64 * 16;
        let (plain, cipher, _, sizes) = striped_plaintext(len);
        let key: [u8; 16] = [0x5Au8; 16];
        let ivs: Vec<[u8; 16]> = (0..sizes.len()).map(|i| [i as u8; 16]).collect();

        let mut buf: Vec<u8> = Vec::new();
        buf.extend_from_slice(&cipher);
        buf.extend_from_slice(&cipher); // two identical fragments
        let jobs: Vec<Job> = vec![
            job(0..len, Some(ivs.clone()), sizes.clone(), true),
            job(len..2 * len, Some(ivs.clone()), sizes.clone(), true),
        ];
        let stats = run_jobs_with(&mut buf, jobs, Some(&key), 0);
        assert_eq!(stats.len(), 2);
        assert_eq!(stats[0].bytes, len);
        assert_eq!(stats[1].bytes, len);
        assert_eq!(stats[0].chi2, stats[1].chi2, "identical fragments must judge identically");
        assert_eq!(&buf[..len], &plain[..]);
        assert_eq!(&buf[len..], &plain[..]);
    }

    // an unencrypted job inside a parallel batch is still never decrypted
    #[test]
    fn the_parallel_path_skips_unencrypted_jobs() {
        let len: usize = 64 * 16;
        let payload: Vec<u8> = vec![0x33u8; len];
        let mut buf: Vec<u8> = payload.clone();
        let j = job(0..len, None, Vec::new(), false);
        let stats = run_jobs_with(&mut buf, vec![j], Some(&[0u8; 16]), 0);
        assert_eq!(buf, payload, "an unencrypted fragment must pass through untouched");
        assert_eq!(stats[0].corrupt, Some(false));
    }

    // a judged fragment of real audio-sized data comes back clean in parallel.
    // 1KB is below the chi² calibration (4KB floor), so this uses 64KB.
    #[test]
    fn a_clean_fragment_judges_clean_in_parallel() {
        let sz: usize = 1024;
        let n: usize = 64; // 64KB
        let len: usize = sz * n;
        let key: [u8; 16] = [0x5Au8; 16];
        let ivs: Vec<[u8; 16]> = (0..n).map(|i| [i as u8; 16]).collect();
        let sizes: Vec<u32> = vec![sz as u32; n];
        // a skewed, repetitive "audio" byte distribution — far from uniform
        let plain: Vec<u8> = (0..len).map(|i| ((i * i / 7) % 40) as u8).collect();
        let mut buf: Vec<u8> = plain.clone();
        let j = job(0..len, Some(ivs.clone()), sizes.clone(), true);
        decrypt_job(&mut buf, &j, Some(&key));
        let stats = run_jobs_with(&mut buf, vec![j], Some(&key), 0);
        assert_eq!(buf, plain, "the split decrypt must restore the plaintext");
        assert_eq!(stats[0].corrupt, Some(false), "structured plaintext must not read as corrupt");
        assert!(stats[0].chi2 > 500.0, "chi2 should be well above the floor, got {}", stats[0].chi2);
    }

    // a job with no IVs at all cannot decrypt, but must still be reported
    #[test]
    fn a_parallel_job_without_ivs_is_not_decrypted() {
        let len: usize = 64 * 16;
        let payload: Vec<u8> = vec![0x11u8; len];
        let mut buf: Vec<u8> = payload.clone();
        let j = Job { encrypted: true, range: 0..len, ivs: None, sizes: Vec::new(), default: None, judged: false };
        let stats = run_jobs_with(&mut buf, vec![j], Some(&[0u8; 16]), 0);
        assert_eq!(buf, payload, "no IVs means nothing to decrypt with");
        assert!(stats[0].encrypted, "the job claims encryption, so the stat must too");
        assert_eq!(stats[0].corrupt, None, "nothing was judged");
    }

    // ---- zero size entries fall back to the job default -------------------
    // a real trun can leave size unset per entry and rely on tfhd/trex. Every
    // `if sz == 0 { default }` arm needs one such table.
    #[test]
    fn a_zero_entry_uses_the_default_everywhere() {
        let j = Job {
            range: 0..32,
            ivs: Some(vec![[1u8; 16]; 4]),
            sizes: vec![8, 0, 8, 0], // the two zeros take the default
            default: Some(8),
            encrypted: true,
            judged: true,
        };
        assert_eq!(live_prefix(&j), 32, "the default keeps the prefix alive");
        let chunks = job_chunks(0, &j, 4);
        assert_eq!(chunks.len(), 4);
        // every chunk that holds live data resumes inside the live prefix
        for c in &chunks {
            if c.start < 32 { assert!(c.sample.is_some()); }
        }
    }

    // a zero entry with NO default ends the live prefix at that sample
    #[test]
    fn a_zero_entry_without_a_default_ends_the_prefix() {
        let j = Job {
            range: 0..32,
            ivs: Some(vec![[1u8; 16]; 4]),
            sizes: vec![8, 0, 8, 8],
            default: None,
            encrypted: true,
            judged: true,
        };
        assert_eq!(live_prefix(&j), 8, "the zero sample ends the stream");
    }

    // run_chunk must apply the same fallback when decrypting
    #[test]
    fn run_chunk_applies_the_default_to_a_zero_entry() {
        let key: [u8; 16] = [0x7Bu8; 16];
        let j = Job {
            range: 0..16,
            ivs: Some(vec![[9u8; 16]; 2]),
            sizes: vec![8, 0],
            default: Some(8),
            encrypted: true,
            judged: false,
        };
        let chunks = job_chunks(0, &j, 1);
        let mut buf: Vec<u8> = vec![0u8; 16];
        run_chunk(&mut buf, &chunks[0], Some(&key));
        assert!(buf.iter().any(|&b| b != 0), "the default-sized sample must decrypt");
    }

    // decrypt_job's own default fallback (already covered) plus the parallel
    // path with a default-sized table
    #[test]
    fn the_parallel_path_honours_the_default_size() {
        let key: [u8; 16] = [0x2Cu8; 16];
        let j = Job {
            range: 0..64,
            ivs: Some(vec![[3u8; 16]; 8]),
            sizes: vec![0u32; 8], // all default
            default: Some(8),
            encrypted: true,
            judged: false,
        };
        let mut buf: Vec<u8> = vec![0u8; 64];
        let stats = run_jobs_with(&mut buf, vec![j], Some(&key), 0);
        assert!(buf.iter().any(|&b| b != 0), "the default must drive every sample");
        assert_eq!(stats[0].bytes, 64);
    }

    // a chunk whose table entry overruns the buffer stops the scan there
    #[test]
    fn a_chunk_entry_past_the_buffer_stops_the_scan() {
        let key: [u8; 16] = [0x4Du8; 16];
        let j = Job {
            range: 0..12,
            ivs: Some(vec![[5u8; 16]; 2]),
            sizes: vec![8, 8],
            default: None,
            encrypted: true,
            judged: false,
        };
        let mut buf: Vec<u8> = vec![0u8; 12];
        let chunks = job_chunks(0, &j, 1);
        run_chunk(&mut buf, &chunks[0], Some(&key));
        assert_eq!(&buf[8..], &[0u8; 4], "the second sample must not be written past the buffer");
    }

    // a sample larger than the whole chunk stops the split loops
    #[test]
    fn an_oversized_first_sample_stops_every_loop() {
        let j = Job {
            range: 0..10,
            ivs: Some(vec![[6u8; 16]; 2]),
            sizes: vec![100, 8],
            default: None,
            encrypted: true,
            judged: true,
        };
        assert_eq!(live_prefix(&j), 0, "an overrunning sample ends the prefix immediately");
        let chunks = job_chunks(0, &j, 4);
        for c in &chunks {
            assert_eq!(c.live_len, 0, "nothing in this fragment is live");
            assert_eq!(c.sample, None);
        }
    }

    // a span that starts past the fragment's end never gets emitted
    #[test]
    fn spans_past_the_range_are_not_emitted() {
        let j = job(0..10, Some(vec![[7u8; 16]; 2]), vec![5, 5], true);
        let chunks = job_chunks(0, &j, 64); // far more spans than bytes
        let mut pos: usize = 0;
        for c in &chunks {
            assert_eq!(c.start, pos);
            pos += c.len;
            assert!(c.len > 0);
        }
        assert_eq!(pos, 10, "the spans must still cover exactly the range");
        assert!(chunks.len() < 64, "spans past the end must be dropped, got {}", chunks.len());
    }
}
