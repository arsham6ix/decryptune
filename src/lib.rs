mod boxes;
mod cover;
mod defrag;
mod error;
mod input;
mod jpeg;
mod meta;
mod polish;
mod process;

#[cfg(test)]
mod props;

#[cfg(test)]
mod guard_tests;

#[cfg(test)]
mod spam_tests;

mod api;
mod tune;

use pyo3::exceptions::PyException;
use pyo3::prelude::*;

use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};

pub(crate) use error::Err;
pub(crate) use input::InputData;
pub(crate) use tune::TuneMeta;

// strict [0-9a-fA-F] nibbles, decoded byte-wise: a multi-byte UTF-8 char can
// neither panic a char-boundary slice nor slip through from_str_radix, which
// would happily accept a sign-prefixed pair like "+f" as 0x0f
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None
    }
}

fn parse_hex16(hex: &str) -> Result<[u8; 16], Err> {
    let hex: &[u8] = hex.trim().as_bytes();
    if hex.len() != 32 { return Err(Err::InvalidKey); }
    let mut key: [u8; 16] = [0u8; 16];
    for (i, b) in key.iter_mut().enumerate() {
        let hi: u8 = hex_nibble(hex[i * 2]).ok_or(Err::InvalidKey)?;
        let lo: u8 = hex_nibble(hex[i * 2 + 1]).ok_or(Err::InvalidKey)?;
        *b = (hi << 4) | lo;
    }
    Ok(key)
}

// key/KID must agree with the file's tenc — a wrong key would decrypt to silent noise
fn guard_kid(data: &[u8], kid: Option<&str>) -> Result<(), Err> {
    if let Some(kid) = kid {
        let expected: [u8; 16] = parse_hex16(kid).map_err(|_| Err::InvalidKid)?;
        if let Some(file_kid) = process::find_kid(data) {
            if file_kid != expected { return Err(Err::KidMismatch); }
        }
    }
    Ok(())
}

// unique temp name — two concurrent writers to the same output must not collide
// (counter + pid: uniqueness across processes too, not just within one)
fn tmp_path(out_path: &str) -> String {
    static N: AtomicU64 = AtomicU64::new(0);
    format!("{}.{}.{}.tmp", out_path, std::process::id(), N.fetch_add(1, Ordering::Relaxed))
}

// write to <out>.<n>.tmp, flush it to disk, then rename — no partial outputs
// on crash, and the rename cannot expose unflushed data after a power loss.
// create_new (O_CREAT|O_EXCL) refuses a symlink pre-placed at the predictable
// tmp name and fails on collision instead of clobbering an existing file
fn write_atomic(out_path: &str, data: &[u8]) -> Result<(), Err> {
    let tmp: String = tmp_path(out_path);
    let mut file: std::fs::File = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp)
        .map_err(|_| Err::WriteFailed)?;
    if file.write_all(data).is_err()
        || file.sync_data().is_err()
        || std::fs::rename(&tmp, out_path).is_err() {
        let _ = std::fs::remove_file(&tmp);
        return Err(Err::WriteFailed);
    }
    Ok(())
}

// strict evidence check, shared by the sync and async tails; `guarded` is
// precomputed (strict && key given) because the key copy dies in its worker
fn check_strict(fragments: &[process::FragmentStat], guarded: bool) -> PyResult<()> {
    if guarded {
        let bad_frags: Vec<String> = fragments.iter()
            .filter(|f| f.corrupt == Some(true))
            .map(|f| format!("#{} chi2={:.0} ({}B)", f.index, f.chi2, f.bytes))
            .collect();
        if !bad_frags.is_empty() {
            return Err(PyException::new_err(format!(
                "[{}] decrypted audio is corrupt (wrong or fake key) — fragments: {}",
                Err::CorruptDetected as i32, bad_frags.join(", ")
            )));
        }
    }
    Ok(())
}

// best-effort key hygiene: volatile writes defeat dead-store elimination so
// the worker's AES key copy is cleared instead of lingering in freed memory
fn wipe_key(key: &mut Option<[u8; 16]>) {
    if let Some(k) = key.as_mut() {
        for b in k.iter_mut() { unsafe { std::ptr::write_volatile(b, 0u8); } }
    }
}

// the classic tail shared by all four output paths: rewrite fragments into real
// sample tables, then clean the CDN's DASH-flavoured header (ftyp brands, the
// ID32 packager fingerprint, an edit list past the end of the media). Polish is
// a no-op on any layout it does not fully model and never touches audio bytes.
fn classic_tail(buf: Vec<u8>) -> Result<Vec<u8>, Err> {
    let buf: Vec<u8> = match defrag::defragment(&buf)? { Some(v) => v, None => buf };
    Ok(match polish::polish(&buf) {
        Some((out, _report)) => out,
        None => buf
    })
}

// pass 1, shared by proc/aproc: load input, guard kid, measure the exact
// output length — all off the GIL; the loaded data and the metadata must
// survive to pass 2, so the metadata comes back out. Only `has_key` crosses
// here — the key itself never needs to reach the measure phase
fn load_and_measure(input: input::Input, has_key: bool, kid: Option<String>, meta: Option<meta::CoreMeta>)
    -> Result<(InputData, usize, Option<meta::CoreMeta>), Err> {
    let d: InputData = input.load()?;
    if has_key { guard_kid(d.bytes(), kid.as_deref())?; }
    let mut meta = meta;
    if let Some(m) = meta.as_mut() { meta::pre_resolve_cover(m)?; } // cover codec work once
    let len: usize = process::measure(d.bytes(), meta.as_ref())?;
    Ok((d, len, meta))
}
#[pymodule]
fn decryptune(m: &Bound<'_, PyModule>) -> PyResult<()> {
    // runtime lives for the whole module lifetime — leak is intentional.
    // a second module load (importlib re-exec) must not panic: the first
    // runtime stays shared, the extra one is simply dropped
    let rt: tokio::runtime::Runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("failed to build tokio runtime");
    let _ = pyo3_async_runtimes::tokio::init_with_runtime(Box::leak(Box::new(rt)));
    m.add_function(wrap_pyfunction!(proc, m)?)?;
    m.add_function(wrap_pyfunction!(aproc, m)?)?;
    m.add_class::<TuneMeta>()?;
    Ok(())
}

use api::{aproc, proc};
