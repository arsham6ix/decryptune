// The two public entry points: `proc` (sync) and `aproc` (native coroutine).
// Both share parse_args, the load/measure pass, and the three output tails.

use pyo3::exceptions::PyException;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use crate::input::{InputData, Output};
use crate::meta;
use crate::process;
use crate::tune::{parse_args, ParsedArgs, TuneMeta};
use crate::{check_strict, classic_tail, load_and_measure, wipe_key, write_atomic};


// Decrypt, fix, write metadata, optionally guard against fake keys — one pass.
// All parameters keyword-only; returns None (path out) or bytes (no out).
#[pyfunction]
#[allow(clippy::too_many_arguments)] // the keyword-only signature is the public API
#[pyo3(signature = (*, input, out=None, key=None, kid=None, meta=None, strict=false, classic=false))]
pub(crate) fn proc<'py>(
    py     : Python<'py>,
    input  : &Bound<'py, PyAny>,
    out    : Option<&Bound<'py, PyAny>>,
    key    : Option<&str>,
    kid    : Option<&str>,
    meta   : Option<&TuneMeta>,
    strict : bool,
    classic: bool
) -> PyResult<Option<Bound<'py, PyAny>>> {
    let (input, output, key, kid, core_meta, has_key, classic): ParsedArgs = parse_args(py, input, out, key, kid, meta, classic)?.into_parts();
    let (data, len, core_meta): (InputData, usize, Option<meta::CoreMeta>) =
        py.detach(move || load_and_measure(input, has_key, kid, core_meta)).map_err(PyErr::from)?;
    let guarded: bool = strict && key.is_some();

    match output {
        Output::Path(p) => {
            py.detach(move || -> PyResult<()> {
                let mut key: Option<[u8; 16]> = key;
                let mut buf: Vec<u8> = vec![0u8; len]; // exact-size output, no over-allocation
                let fragments: Vec<process::FragmentStat> =
                    process::build(data.bytes(), key.as_ref(), strict, core_meta.as_ref(), &mut buf)?;
                wipe_key(&mut key);
                check_strict(&fragments, guarded)?;
                if classic {
                    buf = classic_tail(buf)?;
                }
                write_atomic(&p, &buf)?;
                Ok(())
            })?;
            Ok(None)
        }
        Output::Return if classic => {
            // the classic rewrite changes the length, so the zero-copy path
            // does not apply — build into a Vec, rewrite, then hand out bytes
            let (final_buf, fragments): (Vec<u8>, Vec<process::FragmentStat>) = py.detach(
                move || -> PyResult<(Vec<u8>, Vec<process::FragmentStat>)> {
                    let mut key: Option<[u8; 16]> = key;
                    let mut buf: Vec<u8> = vec![0u8; len];
                    let fragments: Vec<process::FragmentStat> =
                        process::build(data.bytes(), key.as_ref(), strict, core_meta.as_ref(), &mut buf)?;
                    wipe_key(&mut key);
                    let classic_buf: Vec<u8> = classic_tail(buf)?;
                    Ok((classic_buf, fragments))
                },
            )?;
            check_strict(&fragments, guarded)?;
            let bytes: Bound<'py, PyBytes> = PyBytes::new(py, &final_buf);
            Ok(Some(bytes.into_any()))
        }
        Output::Return => {
            // build straight into the freshly allocated Python bytes — no
            // intermediate copy; the object is exclusively owned until the
            // handle is returned, so the detached build's &mut is exclusive
            let bytes: Bound<'py, PyBytes> = PyBytes::new_with(py, len, |_buf: &mut [u8]| Ok(()))?;
            // the buffer base crosses the detach as a usize — a captured raw
            // pointer would break Send (disjoint capture hoists it out)
            let base: usize = bytes.as_bytes().as_ptr() as usize;
            let fragments: Vec<process::FragmentStat> = py.detach(move || -> PyResult<Vec<process::FragmentStat>> {
                let mut key: Option<[u8; 16]> = key;
                let buf: &mut [u8] = unsafe { std::slice::from_raw_parts_mut(base as *mut u8, len) };
                let fragments: Vec<process::FragmentStat> =
                    process::build(data.bytes(), key.as_ref(), strict, core_meta.as_ref(), buf)?;
                wipe_key(&mut key);
                Ok(fragments)
            })?;
            check_strict(&fragments, guarded)?;
            Ok(Some(bytes.into_any()))
        }
    }
}

// a worker panic must surface with its real message, not a fake error
fn join_err(join: tokio::task::JoinError) -> PyErr {
    let msg: String = join.try_into_panic().ok()
        .and_then(|p| p.downcast_ref::<&str>().map(|s| s.to_string())
            .or_else(|| p.downcast_ref::<String>().cloned()))
        .unwrap_or_else(|| "internal worker panic".into());
    PyException::new_err(msg)
}

// async twin of proc: native coroutine, CPU work off-GIL, async file writes
#[pyfunction]
#[allow(clippy::too_many_arguments)] // the keyword-only signature is the public API
#[pyo3(signature = (*, input, out=None, key=None, kid=None, meta=None, strict=false, classic=false))]
pub(crate) fn aproc<'py>(
    py     : Python<'py>,
    input  : &Bound<'py, PyAny>,
    out    : Option<&Bound<'py, PyAny>>,
    key    : Option<&str>,
    kid    : Option<&str>,
    meta   : Option<&TuneMeta>,
    strict : bool,
    classic: bool
) -> PyResult<Bound<'py, PyAny>> {
    let (input, output, key, kid, core_meta, has_key, classic): ParsedArgs = parse_args(py, input, out, key, kid, meta, classic)?.into_parts();
    let guarded: bool = strict && key.is_some();

    pyo3_async_runtimes::tokio::future_into_py(py, async move {
        let (data, len, core_meta): (InputData, usize, Option<meta::CoreMeta>) = tokio::task::spawn_blocking(
            move || load_and_measure(input, has_key, kid, core_meta),
        ).await.map_err(join_err)??;
        match output {
            Output::Path(p) => {
                // write+rename run inside ONE blocking task with the build — a
                // cancelled future cannot split the pair and leave a tmp behind
                tokio::task::spawn_blocking(move || -> PyResult<()> {
                    let mut key: Option<[u8; 16]> = key;
                    let mut buf: Vec<u8> = vec![0u8; len];
                    let fragments: Vec<process::FragmentStat> =
                        process::build(data.bytes(), key.as_ref(), strict, core_meta.as_ref(), &mut buf)?;
                    wipe_key(&mut key);
                    check_strict(&fragments, guarded)?;
                    if classic {
                        buf = classic_tail(buf)?;
                    }
                    write_atomic(&p, &buf)?;
                    Ok(())
                }).await.map_err(join_err)??;
                Ok(None)
            }
            Output::Return if classic => {
                // the classic rewrite changes the length — build into a Vec,
                // rewrite, then hand out fresh bytes
                let (final_buf, fragments): (Vec<u8>, Vec<process::FragmentStat>) = tokio::task::spawn_blocking(
                    move || -> PyResult<(Vec<u8>, Vec<process::FragmentStat>)> {
                        let mut key: Option<[u8; 16]> = key;
                        let mut buf: Vec<u8> = vec![0u8; len];
                        let fragments: Vec<process::FragmentStat> =
                            process::build(data.bytes(), key.as_ref(), strict, core_meta.as_ref(), &mut buf)?;
                        wipe_key(&mut key);
                        let classic_buf: Vec<u8> = classic_tail(buf)?;
                        Ok((classic_buf, fragments))
                    },
                ).await.map_err(join_err)??;
                check_strict(&fragments, guarded)?;
                let result: Py<PyBytes> = Python::attach(|py| PyBytes::new(py, &final_buf).unbind());
                Ok(Some(result))
            }
            Output::Return => {
                // allocate the result under a brief GIL attach, then build off-GIL
                // straight into its buffer — no intermediate copy. The PyBytes
                // owner moves INTO the build task: a cancelled future drops its
                // own references but the buffer stays referenced for the whole
                // write (dropping it early would free the object under the writer)
                let (base, result): (usize, Py<PyBytes>) = Python::attach(|py| -> PyResult<(usize, Py<PyBytes>)> {
                    let b: Bound<'_, PyBytes> = PyBytes::new_with(py, len, |_buf: &mut [u8]| Ok(()))?;
                    Ok((b.as_bytes().as_ptr() as usize, b.unbind()))
                })?;
                let (fragments, result): (Vec<process::FragmentStat>, Py<PyBytes>) =
                    tokio::task::spawn_blocking(move || -> PyResult<(Vec<process::FragmentStat>, Py<PyBytes>)> {
                        let mut key: Option<[u8; 16]> = key;
                        let buf: &mut [u8] = unsafe { std::slice::from_raw_parts_mut(base as *mut u8, len) };
                        let fragments: Vec<process::FragmentStat> =
                            process::build(data.bytes(), key.as_ref(), strict, core_meta.as_ref(), buf)?;
                        wipe_key(&mut key);
                        Ok((fragments, result))
                    }).await.map_err(join_err)??;
                check_strict(&fragments, guarded)?;
                Ok(Some(result))
            }
        }
    })
}
