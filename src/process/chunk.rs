// Phase 2: decrypt + judge every staged fragment. Small workloads stay on the
// calling thread; large ones split across worker threads over disjoint payload
// spans — across fragments when there are many, within a fragment when a single
// one is huge (histograms merge additively, so chi2 is identical to serial).

use ctr::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};

use crate::boxes::{Box, Writer};

use super::crypt::{chi2, chi2_hist, hist, FragmentStat, Job, Plan, CHI2_CORRUPT_BELOW, MIN_JUDGE_BYTES, MIN_PAR_BYTES};
use super::Aes128Ctr;

pub(super) fn stage_mdat(out: &mut Writer<'_>, data: &[u8], m: &Box, plan: Plan, key: Option<&[u8; 16]>, strict: bool, ambiguous: bool) -> Option<Job> {
    let content_len: usize = m.end - m.content_start;
    // a largesize (64-bit) mdat keeps its 64-bit header — a u32 rewrite would wrap
    if content_len + 8 > u32::MAX as usize || u32::from_be_bytes(data[m.start..m.start + 4].try_into().unwrap()) == 1 {
        out.put(&1u32.to_be_bytes());
        out.put(b"mdat");
        out.put(&((content_len as u64) + 16).to_be_bytes());
    } else {
        out.header(b"mdat", content_len);
    }
    let base: usize = out.len();
    out.put(&data[m.content_start..m.end]);
    // measure mode records no jobs — phase 2 never runs there
    let Writer::Buf { .. } = out else { return None };
    Some(Job {
        range    : base..out.len(),
        ivs      : plan.ivs,
        sizes    : plan.sizes,
        default  : plan.default,
        encrypted: plan.ok && !ambiguous,
        judged   : plan.ok && !ambiguous && key.is_some() && strict && content_len >= MIN_JUDGE_BYTES
    })
}

// phase 2: decrypt + judge every fragment. Small workloads stay on the calling
// thread; large ones split across worker threads over disjoint payload spans —
// across fragments when there are many, within a fragment when one is huge
// (histograms merge additively, so chi2 is identical to the serial pass)
pub(crate) fn run_jobs(buf: &mut [u8], jobs: Vec<Job>, key: Option<&[u8; 16]>) -> Vec<FragmentStat> {
    run_jobs_with(buf, jobs, key, MIN_PAR_BYTES)
}

// `min_par` is a parameter so a test can drive the parallel path without an
// 8MB fixture; production always passes MIN_PAR_BYTES
pub(super) fn run_jobs_with(buf: &mut [u8], jobs: Vec<Job>, key: Option<&[u8; 16]>, min_par: usize) -> Vec<FragmentStat> {
    if jobs.is_empty() { return Vec::new(); }
    let total: usize = jobs.iter().map(|j| j.range.len()).sum();
    let cores: usize = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
    if !key.is_some() || total < min_par || cores == 1 {
        return jobs.iter().map(|job| decrypt_job(&mut buf[job.range.clone()], job, key)).collect();
    }

    let chunks: Vec<Chunk<'_>> = jobs.iter().enumerate()
        .flat_map(|(i, job)| job_chunks(i, job, (cores * job.range.len()).div_ceil(total)))
        .collect();
    // the buffer base crosses threads as a usize — disjoint capture would
    // otherwise hoist the raw pointer out of any wrapper and break Send.
    // Each worker folds its same-job chunk runs into one Verdict, so nothing
    // per-chunk crosses back except split-job partials
    let base: usize = buf.as_ptr() as usize;
    let folded: Vec<Vec<(usize, Verdict)>> = std::thread::scope(|s| {
        let per: usize = chunks.len().div_ceil(cores).max(1);
        let handles: Vec<_> = chunks.chunks(per)
            .map(|group| s.spawn(move || -> Vec<(usize, Verdict)> {
                let mut out: Vec<(usize, Verdict)> = Vec::new();
                let mut i: usize = 0;
                while i < group.len() {
                    let j: usize = group[i].job;
                    let mut acc: [u64; 256] = [0u64; 256];
                    while i < group.len() && group[i].job == j {
                        let c: &Chunk<'_> = &group[i];
                        if let Some(h) = run_chunk(unsafe {
                            std::slice::from_raw_parts_mut((base + c.start) as *mut u8, c.len)
                        }, c, key) {
                            for (a, &o) in acc.iter_mut().zip(h.iter()) { *a += o; }
                        }
                        i += 1;
                    }
                    // ALWAYS a partial: a group holding the job's final chunk
                    // still saw only its own span, and histogramming that
                    // fraction once judged a whole fragment on two thirds of
                    // its bytes. The main thread merges every group's
                    // histogram and computes chi² exactly once per job.
                    out.push((j, Verdict::Partial(acc.into())));
                }
                out
            }))
            .collect();
        handles.into_iter().map(|h| h.join().expect("decrypt worker panicked")).collect()
    });

    let mut partials: Vec<Option<[u64; 256]>> = Vec::new();
    let mut stats: Vec<FragmentStat> = jobs.iter().map(|job| FragmentStat {
        index: 0, encrypted: job.encrypted, bytes: job.range.len(), chi2: f64::NAN,
        corrupt: if !job.encrypted { Some(false) } else if !job.judged { None } else { Some(false) }
    }).collect();
    for group in &folded {
        for (j, v) in group {
            let Verdict::Partial(h) = v;
            if jobs[*j].judged {
                while partials.len() <= *j { partials.push(None); }
                match &mut partials[*j] {
                    Some(acc) => for (a, &o) in acc.iter_mut().zip(h.iter()) { *a += o; },
                    slot @ None => *slot = Some(**h),
                }
            }
        }
    }
    for (j, job) in jobs.iter().enumerate() {
        if job.judged {
            // one chi² per fragment, computed from the merged totals — the same
            // statistic the serial pass produces
            let chi2: f64 = partials.get(j).and_then(|h| h.as_ref())
                .map_or(0.0, |h| chi2_hist(h, job.range.len()));
            stats[j].chi2 = chi2;
            stats[j].corrupt = Some(chi2 < CHI2_CORRUPT_BELOW);
        }
    }
    for (i, f) in stats.iter_mut().enumerate() { f.index = i; }
    stats
}

// one byte span of a fragment: disjoint from every other chunk's span, so the
// AES writes and the chi2 histogram never cross threads. `sample` is the resume
// point — the sample containing the span's first byte and the offset inside it
// (CTR keystream blocks are addressable, so a span may start mid-sample) — or
// None when the span holds only ciphertext tail. `live_len` caps decryption at
// the serial loop's break point; the rest of the span is untouched payload.
// `last` marks the fragment's final chunk so a worker can fold per-job results.
pub(super) struct Chunk<'a> {
    job    : usize,
    start  : usize, // absolute byte offset inside the output buffer
    len    : usize,
    judged : bool,
    last   : bool,
    sample : Option<(usize, usize)>,
    live_len: usize,
    ivs    : &'a [[u8; 16]],
    sizes  : &'a [u32],
    default: Option<u32>
}

// a worker's folded result for one job: the histogram of every chunk of that
// job inside this worker's group. Always merged upstream — no group can see a
// whole fragment unless the fragment was never split.
enum Verdict {
    Partial(std::boxed::Box<[u64; 256]>),
}

// split one fragment into `want` byte spans. The serial loop's break rule (the
// first zero-size or overflowing sample ends the fragment's stream) is baked
// into the live prefix; spans past it carry no resume point and only histogram
fn job_chunks<'a>(idx: usize, job: &'a Job, want: usize) -> Vec<Chunk<'a>> {
    let plain = |start: usize, len: usize, sample: Option<(usize, usize)>, live_len: usize| Chunk {
        job: idx, start, len, judged: job.judged, last: false, sample, live_len,
        ivs: job.ivs.as_deref().unwrap_or(&[]), sizes: &job.sizes, default: job.default
    };
    if !job.encrypted {
        return vec![plain(job.range.start, job.range.len(), None, 0)];
    }
    let want = want.max(1);
    if want == 1 { // common case: the whole fragment on one worker, serial rules
        let live = live_prefix(job);
        return vec![plain(job.range.start, job.range.len(), Some((0, 0)), live)];
    }
    let live_end: usize = live_prefix(job);
    let ivs: &[[u8; 16]] = job.ivs.as_deref().unwrap_or(&[]);
    // byte offset of each live sample's start (live_prefix guarantees the same
    // break rule, so offsets are strictly increasing below live_end)
    let mut offsets: Vec<usize> = Vec::new();
    let mut pos: usize = 0;
    for &sz in job.sizes.iter().take(ivs.len()) {
        let sz: usize = if sz == 0 { job.default.unwrap_or(0) } else { sz } as usize;
        if sz == 0 || pos + sz > job.range.len() { break; }
        offsets.push(pos);
        pos += sz;
    }
    let span: usize = job.range.len().div_ceil(want);
    let mut chunks: Vec<Chunk<'a>> = Vec::new();
    for k in 0..want {
        let s: usize = k * span;
        if s >= job.range.len() { break; }
        let len: usize = span.min(job.range.len() - s);
        let sample: Option<(usize, usize)> = if s >= live_end {
            None
        } else {
            let si: usize = offsets.partition_point(|&o| o <= s).max(1) - 1;
            Some((si, s - offsets[si]))
        };
        chunks.push(plain(job.range.start + s, len, sample, live_end.saturating_sub(s).min(len)));
    }
    if let Some(c) = chunks.last_mut() { c.last = true; }
    chunks
}

// byte length of the serial decrypt loop's live prefix for one fragment
pub(super) fn live_prefix(job: &Job) -> usize {
    let ivs: &[[u8; 16]] = job.ivs.as_deref().unwrap_or(&[]);
    let mut pos: usize = 0;
    for (iv, &sz) in ivs.iter().zip(job.sizes.iter()) {
        let _ = iv;
        let sz: usize = if sz == 0 { job.default.unwrap_or(0) } else { sz } as usize;
        if sz == 0 || pos + sz > job.range.len() { break; }
        pos += sz;
    }
    pos
}

// decrypt one chunk's span (resuming mid-sample via the CTR counter) and
// histogram it when judged
pub(super) fn run_chunk(buf: &mut [u8], chunk: &Chunk<'_>, key: Option<&[u8; 16]>) -> Option<[u64; 256]> {
    if let (Some(k), Some((mut s, mut skip))) = (key, chunk.sample) {
        let mut pos: usize = 0;
        while pos < chunk.live_len && s < chunk.sizes.len() {
            let sz: usize = if chunk.sizes[s] == 0 { chunk.default.unwrap_or(0) } else { chunk.sizes[s] } as usize;
            if sz == 0 { break; } // serial break rule — a live prefix never contains one
            let take: usize = (sz - skip).min(chunk.live_len - pos).min(buf.len() - pos);
            let mut cipher: Aes128Ctr = Aes128Ctr::new(k.into(), (&chunk.ivs[s]).into());
            if skip > 0 { cipher.seek(skip as u64); }
            cipher.apply_keystream(&mut buf[pos..pos + take]);
            pos += take;
            skip = 0;
            s += 1;
        }
    }
    if chunk.judged { Some(hist(buf)) } else { None }
}

pub(super) fn decrypt_job(buf: &mut [u8], job: &Job, key: Option<&[u8; 16]>) -> FragmentStat {
    if job.encrypted {
        if let (Some(ivs), Some(key)) = (&job.ivs, key) {
            let mut pos: usize = 0;
            for (iv, &sz) in ivs.iter().zip(job.sizes.iter()) {
                // a zero entry in a per-entry table means "use the tfhd default"
                let sz: usize = if sz == 0 { job.default.unwrap_or(0) } else { sz } as usize;
                if sz == 0 || pos + sz > buf.len() { break; } // continuing would misalign every later sample
                Aes128Ctr::new(key.into(), iv.into()).apply_keystream(&mut buf[pos..pos + sz]);
                pos += sz;
            }
        }
    }
    let chi2: f64 = if job.judged { chi2(buf) } else { 0.0 };
    let corrupt = if !job.encrypted { Some(false) } else if !job.judged { None } else { Some(chi2 < CHI2_CORRUPT_BELOW) };
    FragmentStat { index: 0, encrypted: job.encrypted, bytes: buf.len(), chi2, corrupt }
}

#[cfg(test)]
#[path = "chunk_tests.rs"]
mod chunk_tests;

#[cfg(test)]
#[path = "chunk_par_tests.rs"]
mod chunk_par_tests;
