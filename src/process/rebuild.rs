// Header sanitizer (pssh/stsd/enca), the KID lookup and the trex default
// reader. None of this touches audio bytes — it only rewrites container boxes.

use crate::boxes::{parse, write_header, Box, MAX_BOXES};

use super::crypt::{CONTAINERS, MAX_TREE_DEPTH};

pub(crate) fn trex_defaults(data: &[u8], top: &[Box]) -> Option<(u32, u32)> {
    let moov: &Box = top.iter().find(|b| b.is(b"moov"))?;
    for child in parse(data, moov.content_start, moov.end) {
        if !child.is(b"mvex") { continue; }
        for t in parse(data, child.content_start, child.end) {
            if t.is(b"trex") && t.content_start + 20 <= t.end {
                // ver/flags(4) track_ID(4) desc_index(4) duration(4) size(4)
                let d: u32 = u32::from_be_bytes(data[t.content_start + 12..t.content_start + 16].try_into().unwrap());
                let s: u32 = u32::from_be_bytes(data[t.content_start + 16..t.content_start + 20].try_into().unwrap());
                return Some((d, s));
            }
        }
    }
    None
}

// absolute chunk offsets dangle once moov grows — fragmented files carry empty stco
pub(crate) fn has_chunk_offsets(children: &[u8], depth: usize) -> bool {
    if depth > MAX_TREE_DEPTH { return false; }
    for child in parse(children, 0, children.len()) {
        match &child.typ {
            b"stco" if child.end - child.content_start >= 8
                && u32::from_be_bytes(children[child.content_start + 4..child.content_start + 8].try_into().unwrap()) > 0 => return true,
            b"co64" if child.end - child.content_start >= 12
                && u64::from_be_bytes(children[child.content_start + 4..child.content_start + 12].try_into().unwrap()) > 0 => return true,
            typ if CONTAINERS.contains(&typ)
                && has_chunk_offsets(&children[child.content_start..child.end], depth + 1) => return true,
            _ => {}
        }
    }
    false
}

// file-level sample defaults from the first mvex/trex — the ISO 14496-12
// cascade is trex (file) → tfhd (fragment) → trun (per entry), and CMAF/DASH
// muxers rely on the trex layer. Scope: the first trex — the fragmented
// surface here is single-audio-track. 0 means "unspecified" per spec
pub(crate) fn rebuild_container(data: &[u8], start: usize, end: usize, depth: usize) -> Vec<u8> {
    let children: Vec<Box> = parse(data, start, end);
    if children.len() >= MAX_BOXES {
        // box spam: skip sanitizing this container entirely — the raw bytes
        // pass through and any stray pssh inside stays (a 2M-child moov is
        // hostile by definition; sanitizing it is not worth the memory)
        return data[start..end].to_vec();
    }
    let mut out: Vec<u8> = Vec::new();
    for child in &children {
        match &child.typ {
            b"pssh" => {}
            b"stsd" => {
                let content: Vec<u8> = rebuild_stsd(data, child.content_start, child.end);
                write_header(&mut out, b"stsd", content.len());
                out.extend_from_slice(&content);
            }
            typ if CONTAINERS.contains(&typ) && depth < MAX_TREE_DEPTH => {
                let content: Vec<u8> = rebuild_container(data, child.content_start, child.end, depth + 1);
                write_header(&mut out, typ, content.len());
                out.extend_from_slice(&content);
            }
            _ => out.extend_from_slice(&data[child.start..child.end])
        }
    }
    out
}

fn rebuild_stsd(data: &[u8], start: usize, end: usize) -> Vec<u8> {
    if end - start < 8 { return data[start..end].to_vec(); }
    let mut out: Vec<u8> = data[start..start + 8].to_vec();
    for entry in parse(data, start + 8, end) {
        if entry.is(b"enca") {
            // the plaintext fourcc lives in sinf/frma — never hardcode mp4a
            let (content, fourcc): (Vec<u8>, [u8; 4]) = rebuild_enca(data, entry.content_start, entry.end);
            write_header(&mut out, &fourcc, content.len());
            out.extend_from_slice(&content);
        } else if !entry.is(b"sinf") {
            // sinf belongs inside the sample entry; drop stray siblings too
            out.extend_from_slice(&data[entry.start..entry.end]);
        }
    }
    out
}

fn rebuild_enca(data: &[u8], start: usize, end: usize) -> (Vec<u8>, [u8; 4]) {
    let mut fourcc: [u8; 4] = *b"mp4a";
    if end - start < 28 { return (data[start..end].to_vec(), fourcc); }
    let mut out: Vec<u8> = data[start..start + 28].to_vec();
    for child in parse(data, start + 28, end) {
        if child.is(b"sinf") {
            for sub in parse(data, child.content_start, child.end) {
                if sub.is(b"frma") && sub.end - sub.content_start >= 4 {
                    fourcc.copy_from_slice(&data[sub.content_start..sub.content_start + 4]);
                }
            }
        } else {
            out.extend_from_slice(&data[child.start..child.end]);
        }
    }
    (out, fourcc)
}

// default_KID from tenc (moov → stsd → enca → sinf → schi → tenc)
const KID_PATH: &[&[u8; 4]] = &[b"trak", b"mdia", b"minf", b"stbl", b"sinf", b"schi"];

pub(crate) fn find_kid(data: &[u8]) -> Option<[u8; 16]> {
    let moov: Box = parse(data, 0, data.len()).into_iter().find(|b| b.is(b"moov"))?;
    find_kid_in(data, moov.content_start, moov.end, 0)
}

fn find_kid_in(data: &[u8], start: usize, end: usize, depth: usize) -> Option<[u8; 16]> {
    if depth > MAX_TREE_DEPTH { return None; }
    for child in parse(data, start, end) {
        match &child.typ {
            b"tenc"                       => return parse_tenc(data, child.content_start, child.end),
            typ if KID_PATH.contains(&typ) => { if let Some(k) = find_kid_in(data, child.content_start, child.end, depth + 1) { return Some(k); } }
            b"stsd"                       => { if let Some(k) = find_kid_in(data, child.content_start + 8, child.end, depth + 1) { return Some(k); } }
            b"enca" | b"mp4a"             => { if let Some(k) = find_kid_in(data, child.content_start + 28, child.end, depth + 1) { return Some(k); } }
            _                             => {}
        }
    }
    None
}

// tenc v0: KID at content+8; v1: at content+9 (pattern bytes shift it)
fn parse_tenc(data: &[u8], start: usize, end: usize) -> Option<[u8; 16]> {
    if end < start + 24 { return None; } // start+24, not end-start — callers may pass start > end
    let kid_off: usize = if data[start] == 0 { 8 } else { 9 };
    if start + kid_off + 16 > end { return None; }
    let mut kid: [u8; 16] = [0u8; 16];
    kid.copy_from_slice(&data[start + kid_off..start + kid_off + 16]);
    Some(kid)
}

#[cfg(test)]
#[path = "rebuild_tests.rs"]
mod rebuild_tests;
