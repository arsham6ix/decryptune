// Progressive-MP4 header polish. The CDN ships a DASH-packaged header:
// ftyp claims `mp41` with `dash`/`cmfc` (a segmented structure this file does
// not have), a moov-level `meta`/`ID32` box carries the packager fingerprint,
// and its edit list runs past the end of the media. Audio bytes are never
// touched — this pass only rewrites container metadata, and ANY structural
// surprise makes it a no-op so a hostile file can never be corrupted by it.

use crate::boxes::{header_len, parse, write_header, Box};
use crate::process::MAX_TREE_DEPTH;

const BRAND_M4A: &[u8; 4] = b"M4A ";
// Apple-style audio brands. `dash`/`cmfc` claim fragmentation that a
// progressive file does not have, and `mp41` as major brand makes scanners
// classify the file as generic MP4 rather than M4A.
const COMPATIBLE: [&[u8; 4]; 3] = [b"M4A ", b"mp42", b"isom"];

fn ftyp_is_clean(payload: &[u8]) -> bool {
    if payload.len() < 8 { return false; }
    if &payload[0..4] != BRAND_M4A { return false; }
    let brands: usize = (payload.len() - 8) / 4;
    if brands != COMPATIBLE.len() { return false; }
    COMPATIBLE.iter().enumerate()
        .all(|(i, b)| payload[8 + i * 4..12 + i * 4] == **b)
}

fn build_ftyp() -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(8 + 8 + COMPATIBLE.len() * 4);
    write_header(&mut out, b"ftyp", 8 + COMPATIBLE.len() * 4);
    out.extend_from_slice(BRAND_M4A);
    out.extend_from_slice(&0u32.to_be_bytes()); // minor_version
    for b in COMPATIBLE { out.extend_from_slice(b); }
    out
}

// ID32 is the packager fingerprint: a moov-level meta whose hdlr carries
// handler_type ID32. Only that specific box is dropped — any other meta (XMP,
// iTunes…) stays, so the pass never discards metadata it does not recognize.
fn meta_is_id32(data: &[u8], meta: &Box) -> bool {
    parse(data, meta.content_start + 4, meta.end).iter().any(|c| {
        c.is(b"hdlr") && c.content_start + 12 <= c.end
            && &data[c.content_start + 8..c.content_start + 12] == b"ID32"
    })
}

fn read_u32(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at + 4).map(|s| u32::from_be_bytes(s.try_into().unwrap()))
}

fn write_u32(b: &mut [u8], at: usize, v: u32) -> bool {
    if at + 4 > b.len() { return false; }
    b[at..at + 4].copy_from_slice(&v.to_be_bytes());
    true
}

fn write_u64(b: &mut [u8], at: usize, v: u64) -> bool {
    if at + 8 > b.len() { return false; }
    b[at..at + 8].copy_from_slice(&v.to_be_bytes());
    true
}

// (duration field offset, wide) for mvhd/tkhd/mdhd by version
fn duration_offset(payload: &[u8], v0: usize, v1: usize) -> Option<(usize, bool)> {
    match *payload.first()? {
        1 => Some((v1, true)),
        0 => Some((v0, false)),
        _ => None
    }
}

fn timescale_and_duration(payload: &[u8], ts_off: usize, dur_off: usize, wide: bool) -> Option<(u32, u64)> {
    let ts: u32 = read_u32(payload, ts_off)?;
    let dur: u64 = if wide {
        payload.get(dur_off..dur_off + 8).map(|s| u64::from_be_bytes(s.try_into().unwrap()))?
    } else {
        u64::from(read_u32(payload, dur_off)?)
    };
    Some((ts, dur))
}

/// What the pass decided to change. Returned for logging and tests.
pub(crate) struct Report {
    pub ftyp: bool,
    pub dropped_meta: bool,
    pub elst: bool
}

impl Report {
    pub(crate) fn touched(&self) -> bool {
        self.ftyp || self.dropped_meta || self.elst
    }
}

/// Rewrite the container header of an already-progressive MP4. `None` means
/// either the file is already clean or something about it was not understood —
/// in both cases the caller keeps the original bytes.
pub(crate) fn polish(data: &[u8]) -> Option<(Vec<u8>, Report)> {
    let top: Vec<Box> = parse(data, 0, data.len());
    if top.is_empty() || top.len() >= crate::boxes::MAX_BOXES { return None }

    let ftyp: &Box = top.iter().find(|b| b.is(b"ftyp"))?;
    let moov: &Box = top.iter().find(|b| b.is(b"moov"))?;
    let mdat: &Box = top.iter().find(|b| b.is(b"mdat"))?;

    // exactly one of each, and the faststart layout this pass assumes
    if top.iter().filter(|b| b.is(b"ftyp")).count() != 1
        || top.iter().filter(|b| b.is(b"moov")).count() != 1
        || top.iter().filter(|b| b.is(b"mdat")).count() != 1
        || moov.end > mdat.start
    {
        return None;
    }

    let mut report: Report = Report { ftyp: false, dropped_meta: false, elst: false };

    // ---- ftyp ----
    let old_ftyp: &[u8] = &data[ftyp.start..ftyp.end];
    let new_ftyp: Vec<u8> = if ftyp_is_clean(&data[ftyp.content_start..ftyp.end]) {
        old_ftyp.to_vec()
    } else {
        report.ftyp = true;
        build_ftyp()
    };

    // ---- moov children ----
    let children: Vec<Box> = parse(data, moov.content_start, moov.end);
    if children.len() >= crate::boxes::MAX_BOXES { return None }

    // movie timescale lets us express the corrected duration for mvhd/tkhd
    let mvhd: &Box = children.iter().find(|b| b.is(b"mvhd"))?;
    let mvhd_payload: &[u8] = &data[mvhd.content_start..mvhd.end];
    let mvhd_v1: bool = mvhd_payload.first() == Some(&1);
    let (movie_ts, _): (u32, u64) = timescale_and_duration(
        mvhd_payload, if mvhd_v1 { 20 } else { 12 }, if mvhd_v1 { 24 } else { 16 }, mvhd_v1)?;
    if movie_ts == 0 { return None }

    // ---- rebuild moov children ----
    let mut new_children: Vec<u8> = Vec::with_capacity(moov.end - moov.start);
    let mut trak_movies: Vec<u64> = Vec::new(); // each trak's own length, movie clock
    let mut total_movie: u64 = 0;              // the longest one — the movie length
    for b in &children {
        // packager fingerprint: only the ID32 handler's meta is dropped
        if b.is(b"meta") && meta_is_id32(data, b) {
            report.dropped_meta = true;
            continue;
        }
        if b.is(b"trak") {
            // this trak's own media clock — elst numbers live in it, not in the
            // first trak's (a multi-track file must not mix the clocks up)
            let trak_children: Vec<Box> = parse(data, b.content_start, b.end);
            let mdia: &Box = trak_children.iter().find(|t| t.is(b"mdia"))?;
            let mdhd: Box = parse(data, mdia.content_start, mdia.end).into_iter().find(|t| t.is(b"mdhd"))?;
            let mdhd_payload: &[u8] = &data[mdhd.content_start..mdhd.end];
            let mdhd_v1: bool = mdhd_payload.first() == Some(&1);
            let (media_ts, media_dur): (u32, u64) = timescale_and_duration(
                mdhd_payload, if mdhd_v1 { 20 } else { 12 }, if mdhd_v1 { 24 } else { 16 }, mdhd_v1)?;
            if media_ts == 0 || media_dur == 0 { return None }

            let in_movie: u64 = ((media_dur as u128 * u128::from(movie_ts)) / u128::from(media_ts)) as u64;
            let mut trak_movie: u64 = in_movie;
            let mut new_trak: Vec<u8> = Vec::with_capacity(b.end - b.start);
            for tb in &trak_children {
                if tb.is(b"edts") {
                    let mut new_edts: Vec<u8> = Vec::with_capacity(tb.end - tb.start);
                    for eb in parse(data, tb.content_start, tb.end) {
                        if !eb.is(b"elst") {
                            new_edts.extend_from_slice(&data[eb.start..eb.end]);
                            continue;
                        }
                        let mut body: Vec<u8> = data[eb.content_start..eb.end].to_vec();
                        match fix_elst_body(&mut body, media_ts, media_dur, movie_ts) {
                            Some(true) => { report.elst = true; trak_movie = elst_movie_duration(&body, media_ts, movie_ts).unwrap_or(in_movie); }
                            Some(false) => {}
                            None => return None
                        }
                        write_header(&mut new_edts, b"elst", body.len());
                        new_edts.extend_from_slice(&body);
                    }
                    write_header(&mut new_trak, b"edts", new_edts.len());
                    new_trak.extend_from_slice(&new_edts);
                    continue;
                }
                new_trak.extend_from_slice(&data[tb.start..tb.end]);
            }
            write_header(&mut new_children, b"trak", new_trak.len());
            new_children.extend_from_slice(&new_trak);
            trak_movies.push(trak_movie);
            total_movie = total_movie.max(trak_movie);
            continue;
        }
        new_children.extend_from_slice(&data[b.start..b.end]);
    }

    if !report.touched() { return None }

    // ---- assemble ----
    let mut moov_box: Vec<u8> = Vec::with_capacity(8 + new_children.len());
    write_header(&mut moov_box, b"moov", new_children.len());
    moov_box.extend_from_slice(&new_children);

    let old_span: usize = ftyp.end - ftyp.start;
    let shift: i64 = (new_ftyp.len() + moov_box.len()) as i64 - (old_span + (moov.end - moov.start)) as i64;

    let mut out: Vec<u8> = Vec::with_capacity((data.len() as i64 + shift) as usize);
    let mut pos: usize = 0;
    for b in &top {
        if b.start < pos { return None }         // overlapping boxes: not a layout we understand
        out.extend_from_slice(&data[pos..b.start]);
        match &b.typ {
            b"ftyp" => out.extend_from_slice(&new_ftyp),
            b"moov" => {
                let mut body: Vec<u8> = moov_box.clone();
                if shift != 0 {
                    // sample offsets point into mdat, which moved by `shift`
                    adjust_offsets(&mut body, shift, mdat.start)?;
                }
                out.extend_from_slice(&body);
            }
            _ => out.extend_from_slice(&data[b.start..b.end])
        }
        pos = b.end;
    }
    out.extend_from_slice(&data[pos..]);
    if out.len() as i64 != data.len() as i64 + shift { return None }

    // durations last: the rebuilt moov is final now, so mvhd/tkhd are patched
    // in place (values only — every header keeps its size). tkhd lives inside
    // trak, so this walks the assembled tree instead of the child list.
    if report.elst && total_movie > 0 {
        patch_durations(&mut out, &trak_movies, total_movie)?;
    }
    Some((out, report))
}

// elst body: ver/flags(4) entry_count(4) then per entry:
//   v0: segment_duration(4) media_time(i32) rate(4)   v1: duration(8) time(8) rate(4)
// Returns Some(true) when a value actually changed.
//
// The two numbers live in DIFFERENT timescales: segment_duration is in the
// MOVIE timescale, media_time in the MEDIA timescale. Convert both to the movie
// clock before comparing, or a 44.1kHz file with a 1kHz mvhd silently mis-clips.
fn fix_elst_body(body: &mut [u8], media_ts: u32, media_dur: u64, movie_ts: u32) -> Option<bool> {
    if media_ts == 0 || movie_ts == 0 { return None }
    let to_movie = |v: u64| -> u64 { ((v as u128 * u128::from(movie_ts)) / u128::from(media_ts)) as u64 };

    let version: u8 = *body.first()?;
    let count: u32 = read_u32(body, 4)?;
    if count != 1 { return Some(false) }

    let (seg_at, time_at, wide): (usize, usize, bool) = if version == 1 { (8, 16, true) } else { (8, 12, false) };
    let seg: u64 = if wide {
        body.get(seg_at..seg_at + 8).map(|s| u64::from_be_bytes(s.try_into().unwrap()))?
    } else {
        u64::from(read_u32(body, seg_at)?)
    };
    let media_time: i64 = if wide {
        body.get(time_at..time_at + 8).map(|s| i64::from_be_bytes(s.try_into().unwrap()))?
    } else {
        i64::from(read_u32(body, time_at)? as i32)
    };

    // a negative media_time is an EMPTY edit (a pure delay) and legitimately
    // runs with no media behind it; only a real edit must fit
    if media_time < 0 || seg == 0 { return Some(false) }
    let start_movie: u64 = to_movie(media_time as u64);
    let media_movie: u64 = to_movie(media_dur);
    // 64-bit addition wraps: a u64::MAX segment_duration plus any start would
    // pass this comparison and leave the edit list running past the media.
    // Compare as `seg <= limit` instead — no overflow is possible.
    if media_movie >= start_movie && seg <= media_movie - start_movie { return Some(false) }

    // clip to what the media actually holds, expressed in the movie clock
    let fixed: u64 = media_movie.saturating_sub(start_movie);
    if fixed == 0 { return Some(false) }
    let ok: bool = if wide {
        write_u64(body, seg_at, fixed)
    } else {
        write_u32(body, seg_at, fixed.min(u64::from(u32::MAX)) as u32)
    };
    ok.then_some(true)
}

// segment_duration of a (single-entry) elst body — already in the movie clock
fn elst_movie_duration(body: &[u8], media_ts: u32, movie_ts: u32) -> Option<u64> {
    let _ = (media_ts, movie_ts);
    let version: u8 = *body.first()?;
    if read_u32(body, 4)? != 1 { return None }
    if version == 1 {
        body.get(8..16).map(|s| u64::from_be_bytes(s.try_into().unwrap()))
    } else {
        read_u32(body, 8).map(u64::from)
    }
}

// mvhd must report the longest track (the movie length) and every tkhd its OWN
// track length. Writing one shared value into all of them shortened every
// shorter track to the longest one — measured on a two-track file: a 1000-tick
// audio tkhd became 500, matching the short subtitle track.
fn patch_durations(out: &mut [u8], per_trak: &[u64], movie: u64) -> Option<()> {
    let top: Vec<Box> = parse(out, 0, out.len());
    let moov: Box = *top.iter().find(|b| b.is(b"moov"))?;
    let mut trak_idx: usize = 0;
    for b in parse(out, moov.content_start, moov.end) {
        if b.is(b"mvhd") {
            patch_one(out, &b, 16, 24, movie)?;
        } else if b.is(b"trak") {
            let own: u64 = per_trak.get(trak_idx).copied().unwrap_or(movie);
            trak_idx += 1;
            for t in parse(out, b.content_start, b.end) {
                if t.is(b"tkhd") {
                    patch_one(out, &t, 20, 28, own)?;
                }
            }
        }
    }
    Some(())
}

fn patch_one(out: &mut [u8], b: &Box, off_v0: usize, off_v1: usize, value: u64) -> Option<()> {
    let payload: &[u8] = &out[b.content_start..b.end];
    let (off, wide): (usize, bool) = duration_offset(payload, off_v0, off_v1)?;
    let width: usize = if wide { 8 } else { 4 };
    // the duration must FIT inside this box: a truncated mvhd/tkhd would
    // otherwise be written into the following sibling's header (a 12-byte
    // tkhd payload was enough to corrupt the next box on real input)
    if off + width > payload.len() { return None }
    let abs: usize = b.content_start + off;
    let ok: bool = if wide {
        write_u64(out, abs, value)
    } else {
        write_u32(out, abs, value.min(u64::from(u32::MAX)) as u32)
    };
    ok.then_some(())
}

// stco/co64 hold absolute file offsets. `body` is the rebuilt moov box
// (header + children), so offsets are found by walking it and patched in place.
fn adjust_offsets(body: &mut [u8], shift: i64, mdat_start: usize) -> Option<()> {
    walk_offsets(body, header_len(body.len() - 8), body.len(), shift, mdat_start, 0)
}

fn walk_offsets(buf: &mut [u8], lo: usize, hi: usize, shift: i64, mdat_start: usize, depth: usize) -> Option<()> {
    if depth > MAX_TREE_DEPTH || lo > hi || hi > buf.len() { return None }
    // collect first: parsing borrows `buf` while the body needs it mutable
    let boxes: Vec<Box> = parse(buf, lo, hi);
    for b in boxes {
        match &b.typ {
            b"stco" => {
                let count: usize = read_u32(buf, b.content_start + 4)? as usize;
                if b.content_start + 8 + count * 4 > b.end { return None }
                for i in 0..count {
                    let at: usize = b.content_start + 8 + i * 4;
                    let old: u32 = read_u32(buf, at)?;
                    // a chunk offset before the mdat BOX cannot be sample data.
                    // The bound is the box start, not the payload: a legal offset
                    // may land on the mdat header itself (measured — comparing
                    // against content_start rejected valid files outright).
                    if (old as usize) < mdat_start { return None }
                    let new: i64 = old as i64 + shift;
                    if new < 0 || new > u32::MAX as i64 { return None }
                    if !write_u32(buf, at, new as u32) { return None }
                }
            }
            b"co64" => {
                let count: usize = read_u32(buf, b.content_start + 4)? as usize;
                if b.content_start + 8 + count * 8 > b.end { return None }
                for i in 0..count {
                    let at: usize = b.content_start + 8 + i * 8;
                    let old: u64 = u64::from_be_bytes(buf.get(at..at + 8)?.try_into().ok()?);
                    if old < mdat_start as u64 { return None }
                    let new: i64 = old as i64 + shift;
                    if new < 0 { return None }
                    if !write_u64(buf, at, new as u64) { return None }
                }
            }
            b"trak" | b"mdia" | b"minf" | b"stbl" | b"edts" | b"udta" | b"dinf" => {
                walk_offsets(buf, b.content_start, b.end, shift, mdat_start, depth + 1)?;
            }
            // meta is a fullbox — children start 4 bytes in
            b"meta" => {
                walk_offsets(buf, b.content_start + 4, b.end, shift, mdat_start, depth + 1)?;
            }
            _ => {}
        }
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn box_bytes(typ: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        write_header(&mut out, typ, payload.len());
        out.extend_from_slice(payload);
        out
    }

    fn mvhd(ts: u32, dur: u32) -> Vec<u8> {
        // v0: ver/flags(4) create(4) modify(4) timescale(4) duration(4) …
        let mut p: Vec<u8> = vec![0u8; 4];
        p.extend_from_slice(&[0; 8]);
        p.extend_from_slice(&ts.to_be_bytes());
        p.extend_from_slice(&dur.to_be_bytes());
        p.extend_from_slice(&[0u8; 80]);
        box_bytes(b"mvhd", &p)
    }

    fn mdhd(ts: u32, dur: u32) -> Vec<u8> {
        let mut p: Vec<u8> = vec![0u8; 4];
        p.extend_from_slice(&[0; 8]);
        p.extend_from_slice(&ts.to_be_bytes());
        p.extend_from_slice(&dur.to_be_bytes());
        p.extend_from_slice(&[0u8; 4]);
        box_bytes(b"mdhd", &p)
    }

    fn elst(seg: u32, media_time: i32) -> Vec<u8> {
        let mut p: Vec<u8> = vec![0u8; 4];
        p.extend_from_slice(&1u32.to_be_bytes());
        p.extend_from_slice(&seg.to_be_bytes());
        p.extend_from_slice(&media_time.to_be_bytes());
        p.extend_from_slice(&0x00010000u32.to_be_bytes());
        box_bytes(b"elst", &p)
    }

    fn stco(offsets: &[u32]) -> Vec<u8> {
        let mut p: Vec<u8> = vec![0u8; 4];
        p.extend_from_slice(&(offsets.len() as u32).to_be_bytes());
        for o in offsets { p.extend_from_slice(&o.to_be_bytes()); }
        box_bytes(b"stco", &p)
    }

    fn fixture(major: &[u8; 4], brands: &[&[u8; 4]], with_id32: bool, with_elst: bool) -> Vec<u8> {
        let mut ftyp_p: Vec<u8> = Vec::new();
        ftyp_p.extend_from_slice(major);
        ftyp_p.extend_from_slice(&0u32.to_be_bytes());
        for b in brands { ftyp_p.extend_from_slice(&**b); }
        let ftyp: Vec<u8> = box_bytes(b"ftyp", &ftyp_p);

        let mut tkhd_p: Vec<u8> = vec![0u8; 4];
        tkhd_p.extend_from_slice(&[0; 8]);
        tkhd_p.extend_from_slice(&[0; 8]);
        tkhd_p.extend_from_slice(&7812096u32.to_be_bytes());
        tkhd_p.extend_from_slice(&[0u8; 60]);
        let tkhd: Vec<u8> = box_bytes(b"tkhd", &tkhd_p);

        let mut mdia_p: Vec<u8> = Vec::new();
        mdia_p.extend_from_slice(&mdhd(44100, 7812096));
        let mut stbl_p: Vec<u8> = Vec::new();
        stbl_p.extend_from_slice(&stco(&[0, 0]));
        mdia_p.extend_from_slice(&box_bytes(b"stbl", &stbl_p));
        let mdia: Vec<u8> = box_bytes(b"mdia", &mdia_p);

        let mut trak_children: Vec<u8> = Vec::new();
        trak_children.extend_from_slice(&tkhd);
        trak_children.extend_from_slice(&mdia);
        if with_elst {
            let edts: Vec<u8> = {
                let e = elst(7812096, 1600);
                box_bytes(b"edts", &e)
            };
            trak_children.extend_from_slice(&edts);
        }
        let trak: Vec<u8> = box_bytes(b"trak", &trak_children);

        let mut moov_children: Vec<u8> = Vec::new();
        moov_children.extend_from_slice(&mvhd(1000, 177145));
        if with_id32 {
            let hdlr: Vec<u8> = {
                let mut p: Vec<u8> = vec![0u8; 4];
                p.extend_from_slice(&[0u8; 4]);
                p.extend_from_slice(b"ID32");
                p.extend_from_slice(&[0u8; 8]);
                box_bytes(b"hdlr", &p)
            };
            let id32: Vec<u8> = box_bytes(b"ID32", b"shaka");
            let mut meta_p: Vec<u8> = vec![0u8; 4];
            meta_p.extend_from_slice(&hdlr);
            meta_p.extend_from_slice(&id32);
            moov_children.extend_from_slice(&box_bytes(b"meta", &meta_p));
        }
        moov_children.extend_from_slice(&trak);
        let moov: Vec<u8> = box_bytes(b"moov", &moov_children);

        // stco must point at the real mdat payload position
        let mdat_payload_at: usize = ftyp.len() + moov.len() + 8;
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(&ftyp);
        out.extend_from_slice(&moov);
        let sample_at: u32 = (mdat_payload_at + 4) as u32;
        // patch the two stco entries we wrote as 0
        if let Some(pos) = find_stco(&out) {
            out[pos + 16..pos + 20].copy_from_slice(&sample_at.to_be_bytes());
            out[pos + 20..pos + 24].copy_from_slice(&(sample_at + 8).to_be_bytes());
        }
        out.extend_from_slice(&box_bytes(b"mdat", &[0u8; 16]));
        out
    }

    fn find_stco(buf: &[u8]) -> Option<usize> {
        buf.windows(4).position(|w| w == b"stco").map(|p| p - 4)
    }

    #[test]
    fn dirty_header_gets_polished() {
        let src: Vec<u8> = fixture(b"mp41", &[b"iso8", b"isom", b"mp41", b"dash", b"cmfc"], true, true);
        let (out, report) = polish(&src).expect("a dirty header must be rewritten");

        assert!(report.ftyp, "brands must be rewritten");
        assert!(report.dropped_meta, "the ID32 fingerprint must go");
        assert!(report.elst, "the over-long edit list must be clipped");

        let f: Box = parse(&out, 0, out.len()).into_iter().find(|b| b.is(b"ftyp")).unwrap();
        assert_eq!(&out[f.content_start..f.content_start + 4], b"M4A ");
        assert!(!out.windows(4).any(|w| w == b"dash"), "the DASH claim must be gone");
        assert!(!out.windows(4).any(|w| w == b"cmfc"), "the CMAF claim must be gone");
        assert!(!out.windows(5).any(|w| w == b"ID32\0"), "the packager box must be gone");

        // the elst must now fit inside the media. Both numbers are in the
        // MOVIE timescale (mvhd=1000 here) while media_time came from the MEDIA
        // clock (44100) — this assertion is the timescale conversion, so it
        // must be computed the same way the writer does it
        let top: Vec<Box> = parse(&out, 0, out.len());
        let moov: &Box = top.iter().find(|b| b.is(b"moov")).unwrap();
        let mut seg: u32 = 0;
        for c in parse(&out, moov.content_start, moov.end) {
            if !c.is(b"trak") { continue }
            for t in parse(&out, c.content_start, c.end) {
                if !t.is(b"edts") { continue }
                for e in parse(&out, t.content_start, t.end).iter().filter(|b| b.is(b"elst")) {
                    seg = read_u32(&out, e.content_start + 8).unwrap();
                }
            }
        }

        let media_ts: u64 = 44100;
        let movie_ts: u64 = 1000;
        let media_dur: u64 = 7_812_096;      // media clock
        let media_time: u64 = 1_600;         // media clock
        let media_movie: u64 = media_dur * movie_ts / media_ts;
        let start_movie: u64 = media_time * movie_ts / media_ts;
        assert_eq!(seg as u64, media_movie - start_movie,
                   "segment_duration must be media - media_time, both in the MOVIE clock");

        // mvhd and tkhd must report the corrected total
        let mvhd_payload_at = moov.content_start + 8;
        assert_eq!(read_u32(&out, mvhd_payload_at + 16).unwrap() as u64, media_movie - start_movie,
                   "mvhd duration must equal the clipped edit list");
        let trak: Box = *parse(&out, moov.content_start, moov.end).iter().find(|b| b.is(b"trak")).unwrap();
        let tkhd: Box = *parse(&out, trak.content_start, trak.end).iter().find(|b| b.is(b"tkhd")).unwrap();
        assert_eq!(read_u32(&out, tkhd.content_start + 20).unwrap() as u64, media_movie - start_movie,
                   "tkhd duration must equal the clipped edit list");
    }

    #[test]
    fn clean_header_is_left_alone() {
        let src: Vec<u8> = fixture(b"M4A ", &[b"M4A ", b"mp42", b"isom"], false, false);
        assert!(polish(&src).is_none(), "an already-clean file must not be rewritten");
    }

    #[test]
    fn foreign_meta_is_kept() {
        // a moov-level meta whose handler is not ID32 is not ours to drop
        let mut moov_children: Vec<u8> = Vec::new();
        moov_children.extend_from_slice(&mvhd(1000, 177145));
        let hdlr: Vec<u8> = {
            let mut p: Vec<u8> = vec![0u8; 4];
            p.extend_from_slice(&[0u8; 4]);
            p.extend_from_slice(b"mdta");
            p.extend_from_slice(&[0u8; 8]);
            box_bytes(b"hdlr", &p)
        };
        let mut meta_p: Vec<u8> = vec![0u8; 4];
        meta_p.extend_from_slice(&hdlr);
        moov_children.extend_from_slice(&box_bytes(b"meta", &meta_p));
        let moov: Vec<u8> = box_bytes(b"moov", &moov_children);

        let src: Vec<u8> = {
            let mut o: Vec<u8> = Vec::new();
            let ftyp_p: Vec<u8> = {
                let mut p: Vec<u8> = Vec::new();
                p.extend_from_slice(b"mp41");
                p.extend_from_slice(&0u32.to_be_bytes());
                p.extend_from_slice(b"dash");
                p
            };
            o.extend_from_slice(&box_bytes(b"ftyp", &ftyp_p));
            o.extend_from_slice(&moov);
            o.extend_from_slice(&box_bytes(b"mdat", &[0u8; 16]));
            o
        };
        let (out, report) = polish(&src).expect("the dirty ftyp alone must trigger a rewrite");
        assert!(report.ftyp);
        assert!(!report.dropped_meta);
        assert!(out.windows(4).any(|w| w == b"mdta"), "a foreign meta must survive");
    }

    #[test]
    fn offsets_follow_the_shift() {
        // shrinking ftyp + dropping ID32 moves mdat; stale stco would misplace audio
        let src: Vec<u8> = fixture(b"mp41", &[b"iso8", b"isom", b"mp41", b"dash", b"cmfc"], true, true);
        let (out, _) = polish(&src).unwrap();

        let old_at: Vec<u32> = stco_entries(&src);
        let new_at: Vec<u32> = stco_entries(&out);
        assert_eq!(old_at.len(), new_at.len());

        let shift: i64 = out.len() as i64 - src.len() as i64;
        for (o, n) in old_at.iter().zip(new_at.iter()) {
            assert_eq!(*n as i64, *o as i64 + shift, "every chunk offset must move with the file");
        }
        // and they must still land inside mdat
        let top: Vec<Box> = parse(&out, 0, out.len());
        let mdat: Box = *top.iter().find(|b| b.is(b"mdat")).unwrap();
        for n in new_at {
            let at: usize = n as usize;
            assert!(at >= mdat.content_start && at < mdat.end, "offset escaped mdat");
        }
    }

    fn stco_entries(buf: &[u8]) -> Vec<u32> {
        let top: Vec<Box> = parse(buf, 0, buf.len());
        let moov: &Box = top.iter().find(|b| b.is(b"moov")).unwrap();
        fn find(buf: &[u8], lo: usize, hi: usize, depth: usize, out: &mut Vec<u32>) {
            if depth > 8 { return }
            for b in parse(buf, lo, hi) {
                if b.is(b"stco") {
                    let n = read_u32(buf, b.content_start + 4).unwrap() as usize;
                    for i in 0..n {
                        out.push(read_u32(buf, b.content_start + 8 + i * 4).unwrap());
                    }
                } else if b.is(b"trak") || b.is(b"mdia") || b.is(b"minf") || b.is(b"stbl") {
                    find(buf, b.content_start, b.end, depth + 1, out);
                }
            }
        }
        let mut out: Vec<u32> = Vec::new();
        find(buf, moov.content_start, moov.end, 0, &mut out);
        out
    }

    #[test]
    fn unknown_layout_is_untouched() {
        // moov after mdat: the faststart assumption fails, so nothing may change
        let mut src: Vec<u8> = fixture(b"mp41", &[b"iso8", b"isom", b"mp41", b"dash", b"cmfc"], true, true);
        // move mdat before moov by hand
        let top: Vec<Box> = parse(&src, 0, src.len());
        let ftyp: &Box = top.iter().find(|b| b.is(b"ftyp")).unwrap();
        let moov: &Box = top.iter().find(|b| b.is(b"moov")).unwrap();
        let mdat: &Box = top.iter().find(|b| b.is(b"mdat")).unwrap();
        let mut reordered: Vec<u8> = Vec::new();
        reordered.extend_from_slice(&src[ftyp.start..ftyp.end]);
        reordered.extend_from_slice(&src[mdat.start..mdat.end]);
        reordered.extend_from_slice(&src[moov.start..moov.end]);
        src = reordered;
        assert!(polish(&src).is_none(), "a layout we do not model must pass through");
    }

    // a u64::MAX segment_duration must still be clipped — `seg + start`
    // wrapped and the over-long edit list survived
    #[test]
    fn huge_segment_duration_still_clipped() {
        let mut body: Vec<u8> = {
            let mut p: Vec<u8> = vec![1u8];
            p.extend_from_slice(&[0u8; 3]);
            p.extend_from_slice(&1u32.to_be_bytes());
            p.extend_from_slice(&u64::MAX.to_be_bytes());
            p.extend_from_slice(&1000i64.to_be_bytes());
            p.extend_from_slice(&0x00010000u32.to_be_bytes());
            p
        };
        let changed: bool = fix_elst_body(&mut body, 44100, 8192, 1000).expect("body");
        assert!(changed, "a u64::MAX segment must be clipped, not left alone");
        let seg: u64 = u64::from_be_bytes(body[8..16].try_into().unwrap());
        // media_movie = 8192 * 1000/44100 = 185, start_movie = 1000 * 1000/44100 = 22
        assert_eq!(seg, 163, "clipped to media_movie - start_movie");
    }

    // a truncated tkhd (12-byte payload, v0 duration needs 20) must not have
    // its duration written at all — the write would land in the next box
    #[test]
    fn truncated_tkhd_is_not_patched() {
        assert!(patch_one(&mut [0u8; 32], &Box { typ: *b"tkhd", start: 0, content_start: 8, end: 20 },
                          20, 28, 185).is_none());
        // and a well-formed one still is
        let mut buf: Vec<u8> = vec![0u8; 64];
        buf[8] = 0; // version 0
        assert!(patch_one(&mut buf, &Box { typ: *b"tkhd", start: 0, content_start: 8, end: 48 },
                          20, 28, 185).is_some());
        assert_eq!(u32::from_be_bytes(buf[28..32].try_into().unwrap()), 185);
    }

    // every tkhd must keep ITS OWN length; mvhd gets the longest one. Writing
    // one shared (max) value shortened a 1000-tick audio track to a 500-tick
    // subtitle track's length on a two-track file.
    #[test]
    fn each_tkhd_keeps_its_own_duration() {
        let mut buf: Vec<u8> = {
            let mv = mvhd(1000, 500);
            let t1 = box_bytes(b"trak", &{
                let mut p: Vec<u8> = vec![0u8; 4];
                p.extend_from_slice(&[0; 8]);
                p.extend_from_slice(&[0; 8]);
                p.extend_from_slice(&1000u32.to_be_bytes());
                p.extend_from_slice(&[0u8; 60]);
                box_bytes(b"tkhd", &p)
            });
            let t2 = box_bytes(b"trak", &{
                let mut p: Vec<u8> = vec![0u8; 4];
                p.extend_from_slice(&[0; 8]);
                p.extend_from_slice(&[0; 8]);
                p.extend_from_slice(&500u32.to_be_bytes());
                p.extend_from_slice(&[0u8; 60]);
                box_bytes(b"tkhd", &p)
            });
            let mut moov_p: Vec<u8> = Vec::new();
            moov_p.extend_from_slice(&mv);
            moov_p.extend_from_slice(&t1);
            moov_p.extend_from_slice(&t2);
            box_bytes(b"moov", &moov_p)
        };
        patch_durations(&mut buf, &[185, 500], 500).expect("patch");

        let top: Vec<Box> = parse(&buf, 0, buf.len());
        let moov: Box = *top.iter().find(|b| b.is(b"moov")).unwrap();
        let mut tkhd_durs: Vec<u32> = Vec::new();
        let mut mvhd_dur: u32 = 0;
        for b in parse(&buf, moov.content_start, moov.end) {
            if b.is(b"mvhd") { mvhd_dur = read_u32(&buf, b.content_start + 16).unwrap(); }
            if b.is(b"trak") {
                for t in parse(&buf, b.content_start, b.end) {
                    if t.is(b"tkhd") { tkhd_durs.push(read_u32(&buf, t.content_start + 20).unwrap()); }
                }
            }
        }
        assert_eq!(tkhd_durs, vec![185, 500], "each tkhd keeps its own length");
        assert_eq!(mvhd_dur, 500, "mvhd reports the longest track");
    }

    #[test]
    fn hostile_input_never_panics() {
        for junk in [&b""[..], b"\x00\x00\x00\x08ftyp", b"\xff\xff\xff\xffmoov", b"not an mp4 at all"] {
            let _ = polish(junk);
        }
    }
}
