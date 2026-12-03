use std::ops::Range;

use aes::Aes128;

use crate::boxes::{header_len, parse, parse_full, write_header, Box, Writer, MAX_BOXES};
use crate::meta::{append_moov_with_meta, CoreMeta};
use crate::Err;

type Aes128Ctr = ctr::Ctr128BE<Aes128>;


/// Exact output length — the same fused walk as `build`, counting bytes
/// instead of writing (no payload copy, no decrypt). Cheap: O(parse).
pub fn measure(data: &[u8], meta: Option<&CoreMeta>) -> Result<usize, Err> {
    let mut w: Writer<'_> = Writer::Count(0);
    walk(data, None, false, meta, &mut w)?;
    Ok(w.len())
}

/// Run the fused pass into an exactly-sized buffer (`measure` provides the
/// size). Returns one stat per decrypted fragment, in fragment order.
pub fn build(data: &[u8], key: Option<&[u8; 16]>, strict: bool, meta: Option<&CoreMeta>, buf: &mut [u8]) -> Result<Vec<FragmentStat>, Err> {
    let mut w: Writer<'_> = Writer::Buf { buf, pos: 0 };
    let jobs: Vec<Job> = walk(data, key, strict, meta, &mut w)?;
    let Writer::Buf { buf, .. } = w else { unreachable!("build always writes a Buf") };
    Ok(run_jobs(buf, jobs, key))
}

// fused single-walk: decrypt-plan + sanitize + metadata in one pass over the
// boxes. Measure mode runs the identical control flow — Writer::Count turns
// every payload copy into a size add, so the length is exact by construction
fn walk(data: &[u8], key: Option<&[u8; 16]>, strict: bool, meta: Option<&CoreMeta>, out: &mut Writer<'_>) -> Result<Vec<Job>, Err> {
    // a partial top-level parse used to be treated as the whole file, so a
    // truncated input came back as a shorter "successful" output (160KB -> 28B)
    let (boxes, complete): (Vec<Box>, bool) = parse_full(data, 0, data.len());
    if boxes.is_empty() || !complete || boxes.len() >= MAX_BOXES { return Err(Err::InvalidMp4); }
    // a top-level moov is what makes the result playable; without one the
    // rewrite would emit fragments that no player can attach to a track
    if !boxes.iter().any(|b| b.is(b"moov")) { return Err(Err::InvalidMp4); }
    let trex_size: Option<u32> = trex_defaults(data, &boxes)
        .and_then(|(_, sz)| if sz == 0 { None } else { Some(sz) });

    let mut deltas: Vec<i64> = Vec::new();
    let mut patches: Vec<(usize, Vec<usize>)> = Vec::new(); // (frag base, sidx word offsets)
    let mut jobs: Vec<Job> = Vec::new();
    let mut pending: Option<Range<usize>> = None; // queued passthrough run
    let mut unpaired_moof: bool = false;

    let mut i = 0;
    while i < boxes.len() {
        let b: &Box = &boxes[i];
        match &b.typ {
            b"moof" => {
                flush(out, data, &mut pending);
                let plan: Plan = visit_moof(out, data, b, trex_size);
                deltas.push((b.end - b.start) as i64 - plan.rebuilt_len as i64);
                if i + 1 < boxes.len() && boxes[i + 1].is(b"mdat") {
                    if let Some(job) = stage_mdat(out, data, &boxes[i + 1], plan, key, strict, unpaired_moof) {
                        jobs.push(job);
                    }
                    unpaired_moof = false;
                    i += 2;
                } else {
                    // this fragment's payload is not adjacent — if a later mdat
                    // follows another moof, that mdat may hold samples of several
                    // fragments and no plan can be trusted on it
                    unpaired_moof = true;
                    i += 1;
                }
                continue;
            }
            b"moov" => {
                flush(out, data, &mut pending);
                let children: Vec<u8> = rebuild_container(data, b.content_start, b.end, 0);
                if let Some(m) = meta {
                    // chunk offsets point into mdat — growing moov breaks them only
                    // when an mdat sits after moov or an earlier moof rebuild shifted
                    // the data; in the moov-at-end layout the write is safe even
                    // with a non-empty stco
                    let mdat_after: bool = boxes[i + 1..].iter().any(|x| x.is(b"mdat"));
                    let shifted: bool = deltas.iter().any(|d| *d != 0);
                    if has_chunk_offsets(&children, 0) && (mdat_after || shifted) {
                        return Err(Err::MetaNeedsFragmented);
                    }
                    append_moov_with_meta(out, &children, m)?;
                } else {
                    out.header(b"moov", children.len());
                    out.put(&children);
                }
            }
            b"sidx" => {
                flush(out, data, &mut pending);
                let base: usize = out.len();
                out.put(&data[b.start..b.end]);
                patches.push((deltas.len(), sidx_words(data, b, base)));
            }
            _ => {
                // queue passthrough boxes into contiguous runs — one memcpy per run
                pending = match pending.take() {
                    Some(r) if r.end == b.start => Some(r.start..b.end),
                    Some(r) => { out.put(&data[r.start..r.end]); Some(b.start..b.end) }
                    None    => Some(b.start..b.end)
                };
            }
        }
        i += 1;
    }
    flush(out, data, &mut pending);

    // patch sidx referenced sizes in place, now that fragment deltas are known
    if let Writer::Buf { buf, pos } = &mut *out {
        patch_sidx(&mut buf[..*pos], &deltas, &patches);
    }
    Ok(jobs)
}

// emit a queued passthrough run as one memcpy instead of per-box copies
fn flush(out: &mut Writer<'_>, data: &[u8], pending: &mut Option<Range<usize>>) {
    if let Some(r) = pending.take() { out.put(&data[r.start..r.end]); }
}

fn visit_moof(out: &mut Writer<'_>, data: &[u8], b: &Box, trex_size: Option<u32>) -> Plan {
    let mut content: Vec<u8> = Vec::new();
    let mut ivs: Option<Vec<[u8; 16]>> = None;
    let mut sizes: Vec<u32> = Vec::new();
    let mut default_size: Option<u32> = None;
    let mut oversized: bool = false;
    let mut subsampled: bool = false;

    for child in parse(data, b.content_start, b.end) {
        if !child.is(b"traf") {
            content.extend_from_slice(&data[child.start..child.end]);
            continue;
        }
        let traf: Vec<Box> = parse(data, child.content_start, child.end);

        // gather: tfhd default first so trun fallback works in any order
        // (a saturated child count means box spam — nothing to decrypt);
        // the mvex/trex file default fills whatever tfhd leaves unset
        if traf.len() >= MAX_BOXES { oversized = true; }
        default_size = traf.iter().find(|t| t.is(b"tfhd"))
            .and_then(|t| parse_tfhd(data, t.content_start, t.end))
            .filter(|v| *v != 0)
            .or(trex_size);
        for t in &traf {
            match &t.typ {
                b"senc" if ivs.is_none() => {
                    if let Some((list, subs)) = parse_senc(data, t.content_start, t.end) {
                        ivs = Some(list);
                        subsampled = subs;
                    }
                }
                b"trun" if !oversized    => {
                    sizes.extend(parse_trun_sizes(data, t.content_start, t.end, default_size));
                    if sizes.len() > MAX_SAMPLES { // many capped truns must not sum back into a bomb
                        sizes.clear();
                        oversized = true;
                    }
                }
                b"trun"                  => {}
                _                        => {}
            }
        }

        // rebuild: drop encryption boxes, shrink trun data offsets
        let removed: i64 = traf.iter()
            .filter(|t| matches!(&t.typ, b"senc" | b"saiz" | b"saio"))
            .map(|t| (t.end - t.start) as i64)
            .sum();
        let mut traf_out: Vec<u8> = Vec::new();
        for t in &traf {
            match &t.typ {
                b"senc" | b"saiz" | b"saio" => {}
                b"trun"                     => {
                    write_traf_trun(&mut traf_out, data, t, removed);
                }
                _ => traf_out.extend_from_slice(&data[t.start..t.end])
            }
        }
        write_header(&mut content, b"traf", traf_out.len());
        content.extend_from_slice(&traf_out);
    }

    // senc/trun count mismatch → partially plain fragment (part of the track is
    // stored in the clear); skip decryption for it. An oversized trun claim is
    // treated the same way, and so is real subsample encryption — per-entry
    // clear/protected ranges are not applied, so full-sample decryption would
    // corrupt the clear bytes; the fragment passes through untouched instead.
    let ok: bool = !oversized && !subsampled
        && matches!(&ivs, Some(list) if !sizes.is_empty() && list.len() == sizes.len());
    out.header(b"moof", content.len());
    out.put(&content);
    // the rebuilt moof's header may itself be largesize — the delta must count
    // exactly what the writer emitted
    Plan { ivs, sizes, default: default_size, ok, rebuilt_len: content.len() + header_len(content.len()) }
}

fn write_traf_trun(traf_out: &mut Vec<u8>, data: &[u8], t: &Box, removed: i64) {
    write_header(traf_out, b"trun", t.end - t.content_start);
    traf_out.extend_from_slice(&patch_trun(data, t.content_start, t.end, removed));
}

// chi2 costs a full pass over the payload — paid per fragment in phase 2.
// The counting phase is factored out so parallel chunks can merge histograms
// additively and the statistic is computed once per fragment.

mod chunk;
mod crypt;
mod rebuild;
mod tables;

pub(crate) use chunk::{run_jobs};
pub(crate) use crypt::{FragmentStat, Job, Plan, MAX_SAMPLES, MAX_TREE_DEPTH};
#[cfg(test)] pub(crate) use crypt::{chi2, chi2_hist}; // the chi² shortcuts are tested directly
pub(crate) use rebuild::{find_kid, has_chunk_offsets, rebuild_container, trex_defaults};


#[cfg(test)]
#[path = "walk_tests.rs"]
mod walk_tests;

use chunk::stage_mdat;
use tables::{parse_senc, parse_tfhd, parse_trun_sizes, patch_sidx, patch_trun, sidx_words};
