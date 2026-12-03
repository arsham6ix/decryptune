// Parallel-decrypt planner tests. The e2e suite always runs small files, so the
// multi-worker arms (chunk splitting, partial-histogram merging) and the
// no-key / unencrypted shortcuts never executed.

#[cfg(test)]
mod tests {
    use std::ops::Range;

    use crate::process::chunk::{decrypt_job, job_chunks, live_prefix, run_chunk, run_jobs};
    use crate::process::crypt::Job;

    fn job(range: Range<usize>, ivs: Option<Vec<[u8; 16]>>, sizes: Vec<u32>, judged: bool) -> Job {
        Job {
            encrypted: ivs.is_some(),
            range,
            ivs,
            sizes,
            default: None,
            judged,
        }
    }

    // ---- run_jobs shortcuts ----------------------------------------------
    #[test]
    fn no_jobs_is_no_stats() {
        let mut buf: [u8; 8] = [0u8; 8];
        assert!(run_jobs(&mut buf, Vec::new(), None).is_empty());
    }

    // without a key nothing decrypts, but the stats are still reported
    #[test]
    fn without_a_key_the_serial_path_runs() {
        let mut buf: Vec<u8> = vec![0xAAu8; 64];
        let j = job(0..64, Some(vec![[0u8; 16]]), vec![64], true);
        let stats = run_jobs(&mut buf, vec![j], None);
        assert_eq!(stats.len(), 1);
        assert_eq!(stats[0].bytes, 64);
        assert!(buf.iter().all(|&b| b == 0xAA), "no key means no decryption");
    }

    // an unencrypted job is never judged corrupt, whatever its bytes look like
    #[test]
    fn unencrypted_jobs_are_never_corrupt() {
        let mut buf: Vec<u8> = vec![0x55u8; 128];
        let j = job(0..128, None, Vec::new(), false);
        let stats = run_jobs(&mut buf, vec![j], None);
        assert!(!stats[0].encrypted);
        assert_eq!(stats[0].corrupt, Some(false));
    }

    // ---- live_prefix / job_chunks ----------------------------------------
    #[test]
    fn live_prefix_stops_at_an_overrunning_sample() {
        // two 10-byte samples in a 30-byte range: the second overruns at 20..30? no —
        // 20 + 10 = 30 fits; add a third that does not
        let j = job(0..25, Some(vec![[1u8; 16], [2u8; 16], [3u8; 16]]), vec![10, 10, 10], true);
        assert_eq!(live_prefix(&j), 20, "the third sample would run past the fragment");
    }

    #[test]
    fn live_prefix_stops_at_a_zero_sample() {
        let j = job(0..30, Some(vec![[1u8; 16]]), vec![10, 0, 10], true);
        assert_eq!(live_prefix(&j), 10);
    }

    // an unencrypted job is one plain chunk covering the whole span
    #[test]
    fn unencrypted_job_is_one_chunk() {
        let j = job(0..100, None, Vec::new(), false);
        let chunks = job_chunks(0, &j, 4);
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].start, 0);
        assert_eq!(chunks[0].len, 100);
        assert!(!chunks[0].judged);
    }

    // want == 1 keeps the serial rules: one chunk, resume at sample 0
    #[test]
    fn single_chunk_keeps_the_whole_fragment() {
        let j = job(0..40, Some(vec![[1u8; 16], [2u8; 16]]), vec![20, 20], true);
        let chunks = job_chunks(0, &j, 1);
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].len, 40);
        assert_eq!(chunks[0].sample, Some((0, 0)));
        assert_eq!(chunks[0].live_len, 40);
    }

    // want > 1 splits into `want` spans, the last one flagged for the worker
    #[test]
    fn many_chunks_are_disjoint_and_cover_the_range() {
        let j = job(0..100, Some(vec![[1u8; 16]; 10]), vec![10; 10], true);
        let chunks = job_chunks(3, &j, 4);
        assert_eq!(chunks.len(), 4);
        let mut pos: usize = 0;
        for c in &chunks {
            assert_eq!(c.start, pos, "chunks must tile the range");
            assert_eq!(c.job, 3);
            pos += c.len;
        }
        assert_eq!(pos, 100, "the chunks must cover the whole fragment");
        assert!(chunks.last().unwrap().last, "only the final chunk closes the job");
        assert!(chunks[..3].iter().all(|c| !c.last));
    }

    // a span past the live prefix carries no resume point — only ciphertext tail
    #[test]
    fn chunks_past_the_live_prefix_have_no_sample() {
        // 4 samples of 10 in a 100-byte range, but the job only holds 2 IVs
        let j = job(0..100, Some(vec![[1u8; 16], [2u8; 16]]), vec![10, 10, 10, 10], true);
        let live = live_prefix(&j);
        assert_eq!(live, 20, "only the IV-covered samples are live");
        let chunks = job_chunks(0, &j, 4);
        for c in &chunks {
            if c.start >= live {
                assert_eq!(c.sample, None, "a chunk past the live prefix must not resume");
                assert_eq!(c.live_len, 0);
            }
        }
    }

    // a span starting mid-sample resumes with the right skip offset
    #[test]
    fn a_mid_sample_span_resumes_with_its_skip() {
        let j = job(0..40, Some(vec![[1u8; 16]; 4]), vec![10; 4], true);
        // two chunks of 20 bytes: chunk 1 starts at 20, which is sample 2 offset 0
        let chunks = job_chunks(0, &j, 2);
        assert_eq!(chunks[1].start, 20);
        assert_eq!(chunks[1].sample, Some((2, 0)));
    }

    // ---- run_chunk / decrypt_job -----------------------------------------
    #[test]
    fn run_chunk_without_a_key_leaves_the_bytes_alone() {
        let j = job(0..20, Some(vec![[3u8; 16]; 2]), vec![10, 10], true);
        let chunks = job_chunks(0, &j, 1);
        let mut buf: Vec<u8> = vec![0x77u8; 20];
        let h = run_chunk(&mut buf, &chunks[0], None);
        assert!(buf.iter().all(|&b| b == 0x77), "no key, no write");
        assert!(h.is_some(), "a judged chunk still reports its histogram");
    }

    #[test]
    fn run_chunk_reports_nothing_when_not_judged() {
        let j = job(0..20, Some(vec![[3u8; 16]; 2]), vec![10, 10], false);
        let chunks = job_chunks(0, &j, 1);
        let mut buf: Vec<u8> = vec![0u8; 20];
        assert!(run_chunk(&mut buf, &chunks[0], None).is_none());
    }

    // decrypting twice with the same key/IV must restore the plaintext
    #[test]
    fn decrypt_job_is_an_involution() {
        let key: [u8; 16] = [0x11u8; 16];
        let ivs: Vec<[u8; 16]> = vec![[0x22u8; 16], [0x33u8; 16]];
        let j = job(0..20, Some(ivs), vec![10, 10], false);
        let plain: Vec<u8> = (0..20u8).collect();
        let mut buf: Vec<u8> = plain.clone();
        decrypt_job(&mut buf, &j, Some(&key));
        assert_ne!(buf, plain, "the bytes must actually change");
        decrypt_job(&mut buf, &j, Some(&key));
        assert_eq!(buf, plain, "CTR is its own inverse");
    }

    // a zero-size table entry falls back to the job default
    #[test]
    fn decrypt_job_uses_the_default_for_a_zero_size() {
        let key: [u8; 16] = [0x44u8; 16];
        let j = Job {
            range: 0..8,
            ivs: Some(vec![[0x55u8; 16]]),
            sizes: vec![0],
            default: Some(8),
            encrypted: true,
            judged: false,
        };
        let mut buf: Vec<u8> = vec![0u8; 8];
        decrypt_job(&mut buf, &j, Some(&key));
        assert!(buf.iter().any(|&b| b != 0), "the default size must drive the decrypt");
    }

    // an overrunning sample stops the loop instead of misaligning later ones
    #[test]
    fn decrypt_job_stops_at_an_overrun() {
        let key: [u8; 16] = [0x66u8; 16];
        // two 10-byte samples but the buffer is only 12 bytes
        let j = job(0..12, Some(vec![[0u8; 16], [1u8; 16]]), vec![10, 10], false);
        let mut buf: Vec<u8> = vec![0u8; 12];
        decrypt_job(&mut buf, &j, Some(&key));
        // the first sample decrypted, the second was skipped entirely
        assert!(buf[..10].iter().any(|&b| b != 0));
        assert_eq!(&buf[10..], &[0u8; 2], "the overrunning sample must be left alone");
    }
}
