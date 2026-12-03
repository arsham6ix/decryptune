"""decryptune — fast, native M4A/CENC decryptor + MP4 sanitizer + iTunes tagger.

The native extension ships INSIDE the wheel and is fixed at install time —
no paths, nothing to swap. From a source checkout (no bundled binary) the
package falls back to the staged extension beside the repo root.
"""

import importlib.machinery
import importlib.util
from pathlib import Path

try:
    from . import decryptune as _native
except ImportError as _imp_err:
    # source checkout: load the staged extension from the repo root (or beside
    # the package); the loader requires PyInit_decryptune, so the module keeps
    # that name. The candidate order is platform-aware — the repo may stage
    # builds for several platforms side by side. A broken extension load
    # (missing runtime DLL, arch mismatch) raises the SAME ImportError as a
    # missing module, so the staged candidates are scanned before giving up.
    import sys

    _names: tuple[str, ...] = ("decryptune.pyd",) if sys.platform == "win32" else \
        ("libdecryptune.dylib",) if sys.platform == "darwin" else ("libdecryptune.so",)
    _pkg = Path(__file__).resolve().parent
    _candidates = [base / n for base in (_pkg.parent.parent, _pkg.parent, _pkg) for n in _names]
    _lib = next((p for p in _candidates if p.exists()), None)
    if _lib is None:
        raise ImportError(
            f"no staged native extension found (tried: {', '.join(map(str, _candidates))}); "
            f"if the package is installed as a wheel, its bundled extension may have failed "
            f"to load (missing runtime DLL, wrong arch): {_imp_err}"
        ) from _imp_err
    _loader = importlib.machinery.ExtensionFileLoader("decryptune", str(_lib))
    _native = importlib.util.module_from_spec(importlib.util.spec_from_loader("decryptune", _loader))
    try:
        _loader.exec_module(_native)
    except ImportError as _load_err:
        raise ImportError(f"staged extension {_lib} failed to load: {_load_err}") from _load_err
    sys.modules[f"{__name__}.decryptune"] = _native  # register like a real submodule import

__version__ = "1.1.11"
__all__ = ["DecrypTune", "DecrypTuneError", "TuneMeta", "__version__"]


class DecrypTuneError(Exception):
    """Processing error raised by the native core.

    Attributes:
        code: stable numeric error code (defined in the Rust core)
        message: full human-readable message, authored by the native core
    """

    def __init__(self, code: int, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(f"[{code}] {message}")

    def __repr__(self) -> str:
        return f"DecrypTuneError(code={self.code}, message={self.message!r})"


# all error messages are authored by the native core (error.rs) — this wrapper
# relays [code] + message; anything outside the known code range (or without a
# [N] prefix) is not a native error and propagates unchanged
_NATIVE_CODES: frozenset[int] = frozenset(range(1, 17))  # 16 = TagTooLarge is the last (error.rs)


def _to_err(exc: Exception) -> DecrypTuneError | None:
    msg: str = str(exc)
    end: int = msg.find("]")
    if msg.startswith("[") and end != -1:
        try:
            code: int = int(msg[1:end])
        except ValueError:
            return None
        if code in _NATIVE_CODES:
            return DecrypTuneError(code, msg[end + 1:].strip())
    return None


class DecrypTune:
    """Interface to the decryptune native extension.

    The native module is fixed at import time — DecrypTune takes no path.
    """

    __slots__ = ("_lib",)

    def __init__(self) -> None:
        self._lib = _native

    def __repr__(self) -> str:
        return f"DecrypTune(lib={self._lib.__file__!r})"

    def proc(
        self,
        *,
        input: bytes | bytearray | memoryview | str,
        out: str | None = None,
        key: str | None = None,
        kid: str | None = None,
        meta: "TuneMeta | None" = None,
        strict: bool = False,
        classic: bool = False
    ) -> bytes | None:
        """Decrypt, fix, write metadata, and optionally guard — one pass.

        - input: file content as bytes/bytearray/memoryview (no disk read) or
                 a path (read from disk)
        - out:   destination path; None → returns the processed bytes instead
        - key:   32 hex chars, or None → fix-only pass (no decryption)
        - kid:   expected KID (32 hex chars); checked against the file's tenc.
                 Only meaningful together with key — ignored when key is None.
        - meta:  TuneMeta(...) tags written during the same fused pass. Fields
                 left as None (or 0 / empty) keep the file's existing values.
                 cover accepts image bytes/bytearray/memoryview or a path
                 (JPEG/PNG); oversized JPEGs are downscaled to ≤1000px.
        - strict: when True (and key given), a fragment that decrypts to
                 statistical noise (fake/rotated key) raises error 8.
        - classic: rewrite a fragmented (fMP4) result as a regular MP4 —
                 real sample tables (stts/stsc/stsz/stco), one mdat, no moof/
                 sidx/mvex; durations and edit lists are fixed. Audio data is
                 copied, never re-encoded. The CDN's DASH-flavoured header is
                 also cleaned: ftyp brands become M4A, the ID32 packager meta is
                 dropped, an over-long edit list is clipped. A file that needs no
                 rewrite passes through unchanged; a non-fragmented file still
                 gets its header polished. Raises error 15 when the layout
                 cannot be expressed as a classic MP4.

        Returns None when out is a path, bytes when out is None.
        All parameters are keyword-only.
        """
        try:
            return self._lib.proc(input=input, out=out, key=key, kid=kid, meta=meta, strict=strict, classic=classic)
        except Exception as e:
            if (err := _to_err(e)) is not None:
                raise err from None
            raise

    async def aproc(
        self,
        *,
        input: bytes | bytearray | memoryview | str,
        out: str | None = None,
        key: str | None = None,
        kid: str | None = None,
        meta: "TuneMeta | None" = None,
        strict: bool = False,
        classic: bool = False
    ) -> bytes | None:
        """Async proc — same contract, keyword-only parameters.

        Native coroutine on the extension's own tokio runtime: CPU work runs
        without the GIL, file writes are true async I/O (tokio::fs), and
        asyncio.gather over many calls scales across cores. Cover preparation
        (JPEG decode/resize) also runs on the worker — a big cover never
        blocks the event loop.
        """
        try:
            return await self._lib.aproc(input=input, out=out, key=key, kid=kid, meta=meta, strict=strict, classic=classic)
        except Exception as e:
            if (err := _to_err(e)) is not None:
                raise err from None
            raise


def TuneMeta(
    title: str | None = None,
    date: str | None = None,
    artists: list[str] | None = None,
    isrc: str | None = None,
    track: int | None = None,
    track_total: int | None = None,
    disc: int | None = None,
    disc_total: int | None = None,
    album: str | None = None,
    genre: str | None = None,
    lyrics: str | None = None,
    composer: str | None = None,
    cover: bytes | bytearray | memoryview | str | None = None
):
    """Metadata payload for proc/aproc — thin wrapper over the native TuneMeta class.

    0, empty strings and empty artist lists are treated like None.
    The ilst is rebuilt from scratch from these fields (no merge).
    """
    return _native.TuneMeta(title, date, artists, isrc, track, track_total, disc, disc_total,
                           album, genre, lyrics, composer, cover)
