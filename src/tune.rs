// Python-facing tag object (TuneMeta) and its conversion to the Send CoreMeta
// that crosses into the worker: only raw byte copies and path strings happen
// under the GIL; cover disk read + encode run off it.

use pyo3::prelude::*;

use crate::error::Err;
use crate::input::{self, parse_input, parse_output, Output};
use crate::meta;
use crate::parse_hex16;


#[pyclass]
pub(crate) struct TuneMeta {
    #[pyo3(get, set)]
    title       : Option<String>,
    #[pyo3(get, set)]
    date        : Option<String>,
    #[pyo3(get, set)]
    artists     : Option<Vec<String>>,
    #[pyo3(get, set)]
    isrc        : Option<String>,
    #[pyo3(get, set)]
    track       : Option<u32>,
    #[pyo3(get, set)]
    track_total : Option<u32>,
    #[pyo3(get, set)]
    disc        : Option<u32>,
    #[pyo3(get, set)]
    disc_total  : Option<u32>,
    #[pyo3(get, set)]
    album       : Option<String>,
    #[pyo3(get, set)]
    genre       : Option<String>,
    #[pyo3(get, set)]
    lyrics      : Option<String>,
    #[pyo3(get, set)]
    composer    : Option<String>,
    #[pyo3(get, set)]
    cover       : Option<Py<PyAny>> // bytes or str path
}

#[pymethods]
impl TuneMeta {
    #[new]
    #[allow(clippy::too_many_arguments)] // 13 optional tag fields are the public API
    #[pyo3(signature = (title=None, date=None, artists=None, isrc=None,
                        track=None, track_total=None, disc=None, disc_total=None,
                        album=None, genre=None, lyrics=None, composer=None, cover=None))]
    fn new(
        title       : Option<String>,
        date        : Option<String>,
        artists     : Option<Vec<String>>,
        isrc        : Option<String>,
        track       : Option<u32>,
        track_total : Option<u32>,
        disc        : Option<u32>,
        disc_total  : Option<u32>,
        album       : Option<String>,
        genre       : Option<String>,
        lyrics      : Option<String>,
        composer    : Option<String>,
        cover       : Option<Py<PyAny>>
    ) -> Self {
        TuneMeta { title, date, artists, isrc, track, track_total, disc, disc_total,
                  album, genre, lyrics, composer, cover }
    }
}

pub(crate) fn parse_args(
    py     : Python<'_>,
    input  : &Bound<'_, PyAny>,
    out    : Option<&Bound<'_, PyAny>>,
    key    : Option<&str>,
    kid    : Option<&str>,
    meta   : Option<&TuneMeta>,
    classic: bool
) -> PyResult<Args> {
    Ok(Args {
        input    : parse_input(input)?,
        output   : parse_output(out)?,
        key      : key.map(parse_hex16).transpose()?,
        kid      : kid.map(|s| s.to_string()),
        core_meta: resolve_meta(py, meta)?,
        classic
    })
}

// parse_args product with the has_key flag precomputed — measure/load never
// needs the key itself, only whether one was supplied (for the KID guard)
pub(crate) struct Args {
    input    : input::Input,
    output   : Output,
    key      : Option<[u8; 16]>,
    kid      : Option<String>,
    core_meta: Option<meta::CoreMeta>,
    classic  : bool
}

pub(crate) type ParsedArgs = (input::Input, Output, Option<[u8; 16]>, Option<String>, Option<meta::CoreMeta>, bool, bool);

impl Args {
    pub(crate) fn into_parts(self) -> ParsedArgs {
        let has_key: bool = self.key.is_some();
        (self.input, self.output, self.key, self.kid, self.core_meta, has_key, self.classic)
    }
}

// Python TuneMeta → Send CoreMeta: only raw byte copies and path strings happen under
// the GIL — cover disk read + JPEG prepare (decode/resize/encode) run in the worker
// None/0/empty fields mean "keep whatever the file already carries".
fn resolve_meta(py: Python<'_>, meta: Option<&TuneMeta>) -> PyResult<Option<meta::CoreMeta>> {
    let Some(m) = meta else { return Ok(None) };
    let cover: Option<meta::RawCover> = match &m.cover {
        None      => None,
        Some(obj) => Some(match input::extract_bytes_or_path(obj.bind(py), Err::BadCover)? {
            input::Extracted::Bytes(b)       => meta::RawCover::Bytes(b),
            // covers are small (≤1MB) — a copy here keeps RawCover simple
            input::Extracted::Borrowed(_, s) => meta::RawCover::Bytes(s.to_vec()),
            input::Extracted::Path(p)        => meta::RawCover::Path(p)
        })
    };
    let non_zero: fn(Option<u32>) -> Option<u32> = |v| v.filter(|n| *n > 0);
    let non_empty: fn(&Option<String>) -> Option<String> = |v| v.clone().filter(|s| !s.is_empty());
    let artists: Option<Vec<String>> = m.artists.clone().map(|a| a.into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>()).filter(|a| !a.is_empty());

    Ok(Some(meta::CoreMeta {
        title       : non_empty(&m.title),
        date        : non_empty(&m.date),
        artists,
        isrc        : non_empty(&m.isrc),
        track       : non_zero(m.track),
        track_total : non_zero(m.track_total),
        disc        : non_zero(m.disc),
        disc_total  : non_zero(m.disc_total),
        album       : non_empty(&m.album),
        genre       : non_empty(&m.genre),
        lyrics      : non_empty(&m.lyrics),
        composer    : non_empty(&m.composer),
        cover,
        cover_ready : None
    }))
}
