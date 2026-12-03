// Encryption planning and the chi² judge: the per-fragment work description
// (`Job`/`Plan`), the histogram-based noise detector, and their constants.

use std::ops::Range;

pub(crate) const CONTAINERS: &[&[u8; 4]] = &[b"moov", b"trak", b"mdia", b"minf", b"stbl"];
pub(crate) const MAX_TREE_DEPTH: usize = 16;
// chi2 thresholds calibrated on real AAC tracks (structured ~3800..14000 at
// 16KB, ~950+ at 4KB; noise is df-bound at ~210..340 for any size above ~1KB,
// so 500 splits clean from corrupt with margin on both sides down to 4KB)
pub(super) const CHI2_LANES: usize = 16;
// chi2 thresholds
pub(crate) const MIN_JUDGE_BYTES: usize = 4 * 1024;
pub(crate) const CHI2_CORRUPT_BELOW: f64 = 500.0;
// hostile default-fill truns claim up to 2^32 samples for a few bytes of box;
// each claimed sample costs a u32 of sizes storage, so a handful of such truns
// in one traf would multiply the file size into an allocation abort. No real
// fragment carries anywhere near this many samples.
pub(crate) const MAX_SAMPLES: usize = 1 << 22; // 4M samples per fragment
// fragment work is spread over threads only when it is large enough to pay
// for the spawns (a small single-fragment track stays on one thread)
pub(crate) const MIN_PAR_BYTES: usize = 8 * 1024 * 1024;

#[allow(dead_code)] // fields beyond `corrupt` are diagnostics for future reporting
pub(crate) struct FragmentStat {
    pub index     : usize,
    pub encrypted : bool,
    pub bytes     : usize,
    pub chi2      : f64,
    pub corrupt   : Option<bool> // Some(true)=corrupt, Some(false)=clean, None=not judged
}

// one fragment's phase-2 work: decrypt + judge its own payload range, disjoint
// from every other job, so the ranges parallelize safely
pub(crate) struct Job {
    pub range    : Range<usize>, // payload span inside the final output buffer
    pub ivs      : Option<Vec<[u8; 16]>>,
    pub sizes    : Vec<u32>,
    pub default  : Option<u32>,
    pub encrypted: bool,
    pub judged   : bool
}

pub(crate) struct Plan {
    pub ivs         : Option<Vec<[u8; 16]>>,
    pub sizes       : Vec<u32>,
    pub default     : Option<u32>,
    pub ok          : bool,
    pub rebuilt_len : usize
}

pub(super) fn hist(buf: &[u8]) -> [u64; 256] {
    let mut lanes: [[u64; 256]; CHI2_LANES] = [[0u64; 256]; CHI2_LANES];
    let (body, tail): (&[u8], &[u8]) = buf.split_at(buf.len() & !(CHI2_LANES - 1));
    for c in body.chunks_exact(CHI2_LANES) {
        for (l, &b) in c.iter().enumerate() { lanes[l][b as usize] += 1; }
    }
    for &b in tail { lanes[0][b as usize] += 1; }
    let mut total: [u64; 256] = [0u64; 256];
    for lane in &lanes {
        for (t, &o) in total.iter_mut().zip(lane.iter()) { *t += o; }
    }
    total
}

pub(super) fn chi2_hist(h: &[u64; 256], n: usize) -> f64 {
    if n == 0 { return 0.0; }
    let e: f64 = n as f64 / 256.0;
    h.iter().map(|&o| { let d: f64 = o as f64 - e; d * d / e }).sum()
}

pub(super) fn chi2(buf: &[u8]) -> f64 {
    let n: usize = buf.len();
    if n == 0 { return 0.0; }
    chi2_hist(&hist(buf), n)
}

