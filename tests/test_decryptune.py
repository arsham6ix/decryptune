"""End-to-end tests for the decryptune native extension.

Builds a synthetic fragmented MP4 (sidx + encrypted/plain/tfhd-fallback
fragments + moov with enca/sinf/pssh), encrypts payloads with real AES-128-CTR,
and validates the output byte-for-byte.

Run:  python3 -m pytest tests/
      DECRYPTUNE_WHEEL=1 python3 -m pytest tests/    # against the installed wheel
"""

import asyncio
import os
import random
import struct
import sys
import time

import pytest
from Crypto.Cipher import AES

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

if os.environ.get("DECRYPTUNE_WHEEL"):
    # installed wheel: import from site-packages — strip cwd so a same-named
    # file in the repo cannot shadow the package
    sys.path[:] = [p for p in sys.path if os.path.realpath(p or os.getcwd()) != os.getcwd()]
    from decryptune import DecrypTune, DecrypTuneError, TuneMeta
else:
    # repo checkout: the wheel package with its staged-extension fallback
    sys.path.insert(0, os.path.join(_ROOT, "python"))
    from decryptune import DecrypTune, DecrypTuneError, TuneMeta

KEY_HEX = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
KEY = bytes.fromhex(KEY_HEX)
FAKE_KEY_HEX = KEY_HEX[:-1] + ("0" if KEY_HEX[-1] != "0" else "1")

PNG = b"\x89PNG\r\n\x1a\n" + bytes(32)
FULL_META_KWARGS = dict(title="Test Song", date="2026", artists=["A One", "B Two"],
                        isrc="IRABC1234567", track=3, track_total=12, disc=1, disc_total=2,
                        album="Album X", genre="Pop", lyrics="la la", composer="C One",
                        cover=PNG)


# ---- synthetic file builders ------------------------------------------------

def u32(v): return struct.pack(">I", v)
def i32(v): return struct.pack(">i", v)
def u16(v): return struct.pack(">H", v)
def box(typ, payload): return u32(len(payload) + 8) + typ + payload


def full_box(typ, version, flags, payload):
    return box(typ, bytes([version]) + u32(flags)[1:] + payload)


def make_senc(ivs):
    body = u32(len(ivs)) + b"".join(ivs)  # flags 0: full-sample IVs only
    return full_box(b"senc", 0, 0, body)


def make_trun(sizes, data_offset, with_sizes=True, durations=None, with_offset=True):
    flags = (0x1 if with_offset else 0) | (0x200 if with_sizes else 0) | (0x100 if durations else 0)
    body = u32(len(sizes))
    if with_offset:
        body += i32(data_offset)
    for i in range(len(sizes)):
        if durations:
            body += u32(durations[i])
        if with_sizes:
            body += u32(sizes[i])
    return full_box(b"trun", 0, flags, body)


def make_tfhd(default_size=None, default_duration=None):
    payload, flags = u32(1), 0
    if default_duration is not None:                      # 0x8 precedes 0x10 per spec
        flags |= 0x8
        payload += u32(default_duration)
    if default_size is not None:
        flags |= 0x10
        payload += u32(default_size)
    return full_box(b"tfhd", 0, flags, payload)


def make_saiz(count):
    return full_box(b"saiz", 0, 0, u32(0) + u32(0) + bytes([0]) + u32(count) + bytes(count))


def make_saio():
    return full_box(b"saio", 0, 0, u32(1) + u32(0))


def make_moof(seq, traf_children):
    mfhd = full_box(b"mfhd", 0, 0, u32(seq))
    traf = box(b"traf", b"".join(traf_children))
    return box(b"moof", mfhd + traf)


def set_offset(moof, off):
    """Point the first trun's data_offset at a byte position (relative to moof start)."""
    i = moof.find(b"trun")           # position of the type string
    return moof[:i + 12] + i32(off) + moof[i + 16:]


def make_trex(default_size=0):
    # ver/flags + track_ID + default_sample_description_index + duration + size
    return full_box(b"trex", 0, 0, u32(1) + u32(0) + u32(0) + u32(default_size))


def make_esds():
    asc = b"\x12\x10"
    dsc = bytes([0x05, len(asc)]) + asc
    dec = bytes([0x04, 13 + len(dsc), 0x40, 0x15, 0, 0, 0, 0, 0, 0, 0, 0]) + dsc
    sl = bytes([0x06, 0x01, 0x02])
    es = bytes([0x03, 3 + len(dec) + len(sl), 0, 0]) + dec + sl
    return full_box(b"esds", 0, 0, es)


def make_sinf():
    frma = box(b"frma", b"mp4a")
    schm = full_box(b"schm", 0, 0, b"cenc" + u32(0x10000))
    # layout mirrors a real tenc v0: ver/flags(4) + reserved(2) +
    # crypt_byte(1) + IV_len(1) + default_KID(16) = 24 content bytes
    tenc_body = bytes([0, 0, 1, 8]) + bytes(16)
    tenc = full_box(b"tenc", 0, 0, tenc_body)
    schi = box(b"schi", tenc)
    return box(b"sinf", frma + schm + schi)


def make_enca():
    audio_common = (
        bytes(6) + u16(1) +          # reserved + data_reference_index
        u16(0) + u16(0) + u32(0) +   # reserved x2
        u16(2) + u16(16) + u16(0) + u16(0) + u32(44100 << 16)  # channels..samplerate
    )
    # sinf lives inside the protected sample entry per spec
    return box(b"enca", audio_common + make_esds() + make_sinf())


def make_stsd():
    body = u32(1) + make_enca()  # entry_count; ver/flags via full_box
    return full_box(b"stsd", 0, 0, body)


def make_moov(extra=b""):
    mvhd = full_box(b"mvhd", 0, 0,
        u32(0) + u32(0) + u32(1000) + u32(12000) + u32(0x10000) +
        u16(0x0100) + u16(0) + bytes(8) + bytes(36) + bytes(24) + u32(2))
    tkhd = full_box(b"tkhd", 0, 7,
        u32(0) + u32(0) + u32(1) + u32(12000) + u32(0) + u32(0) +
        u16(0) + u16(0) + u16(0x0100) + u16(0) + bytes(36) + u32(0) + u32(0))
    mdhd = full_box(b"mdhd", 0, 0, u32(0) + u32(0) + u32(44100) + u32(529200) + u16(0x55C4) + u16(0))
    hdlr = full_box(b"hdlr", 0, 0, u32(0) + b"soun" + bytes(12) + b"\x00")
    smhd = full_box(b"smhd", 0, 0, u16(0) + u16(0))
    dref = full_box(b"dref", 0, 0, u32(1) + full_box(b"url ", 0, 1, b""))
    stbl = box(b"stbl", make_stsd() +
        full_box(b"stts", 0, 0, u32(1) + u32(1024) + u32(44100 // 1024 * 12)) +
        full_box(b"stsc", 0, 0, u32(0)) +
        full_box(b"stsz", 0, 0, u32(0) + u32(0)) +
        full_box(b"stco", 0, 0, u32(0)))
    dinf = box(b"dinf", dref)
    minf = box(b"minf", smhd + dinf + stbl)
    mdia = box(b"mdia", mdhd + hdlr + minf)
    trak = box(b"trak", tkhd + mdia)
    pssh = full_box(b"pssh", 0, 0, bytes(16) + u32(0) + u32(0))
    return box(b"moov", mvhd + trak + pssh + extra)


def make_sidx(ref_sizes):
    entries = b"".join(
        u32(sz) + u32(4000) + u32(0x90000000)  # SAP word with top bit set
        for sz in ref_sizes
    )
    body = (u32(1) + u32(1000) + u32(0) + u32(0) + u16(0) +
            u16(len(ref_sizes)) + entries)
    return full_box(b"sidx", 0, 0, body)


def ctr_crypt(key, iv8, data):
    iv16 = iv8 + bytes(8)
    c = AES.new(key, AES.MODE_CTR, nonce=b"", initial_value=int.from_bytes(iv16, "big"))
    return c.encrypt(data)


def build_sample_file():
    """ftyp + sidx + [enc frag] + [plain frag] + [tfhd-fallback frag] + moov."""
    ftyp = box(b"ftyp", b"M4A " + u32(0) + b"M4A " + b"mp42" + b"isom")

    n = 4
    sizes = [20000] * n  # payloads large enough for the chi2 judge threshold
    plain = [bytes([0x11 * i]) * 20000 for i in range(1, n + 1)]
    ivs = [bytes([j, 0xA, 3, 4, 5, 6, 7, 8]) for j in range(n)]
    enc = [ctr_crypt(KEY, ivs[i], plain[i]) for i in range(n)]

    # trun data_offset: first byte of sample data relative to moof start
    moof1 = make_moof(1, [make_tfhd(), make_trun(sizes, 0), make_senc(ivs),
                          make_saiz(n), make_saio()])
    moof2 = make_moof(2, [make_tfhd(), make_trun(sizes, 0)])
    moof3 = make_moof(3, [make_tfhd(sizes[0]), make_trun(sizes, 0, with_sizes=False),
                          make_senc(ivs)])

    moof1 = set_offset(moof1, len(moof1) + 8)
    moof2 = set_offset(moof2, len(moof2) + 8)
    moof3 = set_offset(moof3, len(moof3) + 8)

    mdat1 = box(b"mdat", b"".join(enc))
    mdat2 = box(b"mdat", b"".join(plain))          # never encrypted
    mdat3 = box(b"mdat", b"".join(enc))            # tfhd-fallback fragment

    sidx = make_sidx([len(moof1), len(moof2), len(moof3)])
    return (ftyp + sidx + moof1 + mdat1 + moof2 + mdat2 + moof3 + mdat3 + make_moov(),
            {1: plain, 2: plain, 3: plain})


# ---- box-tree helpers -------------------------------------------------------

def walk(data):
    out, pos = [], 0
    while pos + 8 <= len(data):
        (size,) = struct.unpack_from(">I", data, pos)
        typ = data[pos + 4:pos + 8]
        size = len(data) - pos if size == 0 else size
        out.append((typ, pos, size))
        pos += size
    return out


def find(data, typ):
    return [b for b in walk(data) if b[0] == typ]


def find_boxes(d, start, end, typ):
    res, pos = [], start
    while pos + 8 <= end:
        (size,) = struct.unpack_from(">I", d, pos)
        t = d[pos + 4:pos + 8]
        if size == 0: size = end - pos
        if size < 8 or pos + size > end: break
        if t == typ: res.append((pos, size))
        pos += size
    return res


def ilst_items(d):
    moov = find_boxes(d, 0, len(d), b"moov")[0]
    udta = find_boxes(d, moov[0] + 8, moov[0] + moov[1], b"udta")[0]
    meta = find_boxes(d, udta[0] + 8, udta[0] + udta[1], b"meta")[0]
    ilst = find_boxes(d, meta[0] + 12, meta[0] + meta[1], b"ilst")[0]
    items = {}
    pos, end = ilst[0] + 8, ilst[0] + ilst[1]
    while pos + 8 <= end:
        (size,) = struct.unpack_from(">I", d, pos)
        fourcc = d[pos + 4:pos + 8]
        items.setdefault(fourcc, []).append(d[pos + 8:pos + size])
        pos += size
    return items


def data_payload(item_content):
    # item content begins with its 'data' child box
    (size,) = struct.unpack_from(">I", item_content, 0)
    assert item_content[4:8] == b"data"
    return item_content[16:size]


def fb_child(d, typ):
    pos, end = 0, len(d)
    while pos + 8 <= end:
        (cs,) = struct.unpack_from(">I", d, pos)
        if d[pos + 4:pos + 8] == typ:
            return d[pos + 12:pos + cs]  # ver/flags(4) + payload
        pos += cs
    return None


def jpeg_dims(j):
    i = 2
    while i + 9 < len(j):
        if j[i] != 0xFF:
            i += 1; continue
        marker = j[i + 1]
        if marker in (0xC0, 0xC2):
            h, w = struct.unpack_from(">HH", j, i + 5)
            return w, h
        if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
            i += 2
        else:
            (seg,) = struct.unpack_from(">H", j, i + 2)
            i += 2 + seg
    return None


def assert_decrypted(out, expected_plain):
    """Full structural validation of a decrypted + sanitized sample."""
    top = [t for t, _, _ in walk(out)]
    assert top[:2] == [b"ftyp", b"sidx"]
    assert b"moof" in top and b"mdat" in top and b"moov" in top

    moofs = find(out, b"moof")
    mdats = find(out, b"mdat")
    assert len(moofs) == 3 and len(mdats) == 3

    for idx, (moof, mdat) in enumerate(zip(moofs, mdats), 1):
        _, s, size = moof
        content = out[s + 8:s + size]
        assert b"senc" not in content and b"saiz" not in content and b"saio" not in content
        assert b"trun" in content
        payload = out[mdat[1] + 8:mdat[1] + mdat[2]]
        assert payload == b"".join(expected_plain[idx])

    # trun data_offset of frag1 points at its mdat content
    moof1 = moofs[0]
    trun_pos = out.find(b"trun", moof1[1], moof1[1] + moof1[2])
    (doff,) = struct.unpack_from(">i", out, trun_pos + 12)
    assert doff == moof1[2] + 8

    # sidx referenced sizes patched, SAP top bit preserved
    sidx = find(out, b"sidx")[0]
    sc = out[sidx[1] + 8:sidx[1] + sidx[2]]
    for k, moof in enumerate(moofs):
        (word,) = struct.unpack_from(">I", sc, 24 + k * 12)
        assert word == moof[2]
    (sap,) = struct.unpack_from(">I", sc, 24 + 8)
    assert sap & 0x80000000 == 0x80000000

    moov = find(out, b"moov")[0]
    mc = out[moov[1]:moov[1] + moov[2]]
    assert b"pssh" not in mc
    assert b"enca" not in mc and b"sinf" not in mc and b"frma" not in mc
    assert b"mp4a" in mc and b"esds" in mc


def test_trex_default_size_decrypts(sp):
    """Sample sizes declared only in mvex/trex must still decrypt — the ISO
    default cascade is trex (file) → tfhd (fragment) → trun (per entry), and
    CMAF/DASH muxers rely on the trex layer. Before the fix such fragments
    produced zero-size samples and silently passed through unencrypted."""
    n, size = 4, 20000
    iv = bytes([9, 0xA, 3, 4, 5, 6, 7, 8])
    chunks = [bytes([(0x11 * (i + 1)) & 0xFF]) * size for i in range(n)]  # distinct per sample
    enc = b"".join(ctr_crypt(KEY, iv, c) for c in chunks)
    plain = b"".join(chunks)
    moof = make_moof(1, [make_tfhd(), make_trun([size] * n, 0, with_sizes=False), make_senc([iv] * n)])
    moof = set_offset(moof, len(moof) + 8)
    mvex = box(b"mvex", make_trex(default_size=size))
    data = (box(b"ftyp", b"M4A " + u32(0) + b"M4A " + b"mp42" + b"isom") +
            moof + box(b"mdat", enc) + make_moov(extra=mvex))
    out = sp.proc(input=data, key=KEY_HEX, strict=True)
    frag = find(out, b"moof")[0]
    content = out[frag[1] + 8:frag[1] + frag[2]]
    assert b"senc" not in content
    mdat = find(out, b"mdat")[0]
    assert out[mdat[1] + 8:mdat[1] + mdat[2]] == plain


def build_classic_source():
    """ftyp + [enc frag] + [plain frag] + moov with explicit durations/sizes —
    material for the classic rewrite (both fragments carry 4 × 20000B samples)."""
    ftyp = box(b"ftyp", b"M4A " + u32(0) + b"M4A " + b"mp42" + b"isom")
    n, size, dur = 4, 20000, 1024
    plain = [bytes([(0x21 * i) & 0xFF]) * size for i in range(1, n + 1)]
    ivs = [bytes([j, 0xB, 1, 2, 3, 4, 5, 6]) for j in range(n)]
    enc = [ctr_crypt(KEY, ivs[i], plain[i]) for i in range(n)]
    moof1 = make_moof(1, [make_tfhd(default_duration=dur), make_trun([size] * n, 0, durations=[dur] * n), make_senc(ivs)])
    moof2 = make_moof(2, [make_tfhd(default_duration=dur), make_trun([size] * n, 0, durations=[dur] * n)])
    moof1 = set_offset(moof1, len(moof1) + 8)
    moof2 = set_offset(moof2, len(moof2) + 8)
    data = ftyp + moof1 + box(b"mdat", b"".join(enc)) + moof2 + box(b"mdat", b"".join(plain)) + make_moov()
    return data, plain


def find_deep(d, start, end, typ):
    """Recursively search a moov subtree; return (pos, size) of the first match."""
    pos = start
    while pos + 8 <= end:
        (size,) = struct.unpack_from(">I", d, pos)
        t = d[pos + 4:pos + 8]
        if size == 0:
            size = end - pos
        if size < 8 or pos + size > end:
            return None
        if t == typ:
            return pos, size
        if t in (b"moov", b"trak", b"mdia", b"minf", b"stbl", b"edts"):
            hit = find_deep(d, pos + 8, pos + size, typ)
            if hit:
                return hit
        pos += size
    return None


def has_box(d, start, end, typ):
    return find_deep(d, start, end, typ) is not None


def test_classic_rewrite(sp):
    """classic=True folds the fragments into a regular MP4: real sample
    tables, one mdat, no moof/mvex — byte-identical audio, playable by
    taggers that only understand classic MP4."""
    data, plain = build_classic_source()
    out = sp.proc(input=data, key=KEY_HEX, strict=True, classic=True)
    top = [t for t, _, _ in walk(out)]
    assert b"moof" not in top and b"sidx" not in top
    assert top.count(b"mdat") == 1
    mdat = find(out, b"mdat")[0]
    assert out[mdat[1] + 8:mdat[1] + mdat[2]] == b"".join(plain) * 2

    moov = find(out, b"moov")[0]
    assert not has_box(out, moov[1], moov[1] + moov[2], b"mvex")
    assert not has_box(out, moov[1], moov[1] + moov[2], b"pssh")
    for tbl in (b"stts", b"stsc", b"stsz", b"stco"):
        assert has_box(out, moov[1], moov[1] + moov[2], tbl), tbl
    # mvhd v0 duration = 8 samples × 1024 @44100 in the 1000 movie timescale
    (mvhd_dur,) = struct.unpack_from(">I", out, moov[1] + 8 + 8 + 16)  # moov hdr(8) + mvhd hdr(8) + ver/flags(4) + creation(4) + modification(4)
    assert mvhd_dur == 8 * 1024 * 1000 // 44100
    # the two chunk offsets point exactly at the mdat content
    stco = find_deep(out, moov[1], moov[1] + moov[2], b"stco")
    assert stco is not None
    (count,) = struct.unpack_from(">I", out, stco[0] + 12)
    assert count == 2
    assert struct.unpack_from(">II", out, stco[0] + 16) == (mdat[1] + 8, mdat[1] + 8 + 80000)
    # mdhd v0 duration = 8 × 1024 in the 44100 media timescale (mutagen is
    # not used here — the synthetic esds descriptor is a toy it rejects)
    mdhd = find_deep(out, moov[1], moov[1] + moov[2], b"mdhd")
    (mdhd_dur,) = struct.unpack_from(">I", out, mdhd[0] + 8 + 16)
    assert mdhd_dur == 8 * 1024


def test_classic_passthrough_on_classic_input(sp):
    """A file without moof boxes is already classic — classic=True must be a no-op."""
    data, _ = build_classic_source()
    classic = sp.proc(input=data, key=KEY_HEX, classic=True)
    assert sp.proc(input=classic) == sp.proc(input=classic, classic=True)


def test_classic_polishes_the_dash_header(sp):
    """A CDN-style header (ftyp mp41 + dash/cmfc, a moov-level ID32 meta) comes
    back as a clean M4A after classic=True — brands rewritten, the packager
    fingerprint gone, and the audio bytes untouched."""
    data, plain = build_classic_source()
    ftyp = find(data, b"ftyp")[0]
    moov = find(data, b"moov")[0]
    # swap in the CDN's brand claim, and plant an ID32 packager meta inside moov
    dirty_ftyp = box(b"ftyp", b"mp41" + u32(0) + b"iso8" + b"isom" + b"mp41" + b"dash" + b"cmfc")
    id32 = box(b"meta", u32(0) + full_box(b"hdlr", 0, 0, u32(0) + b"ID32" + bytes(8)) + box(b"ID32", b"pack"))
    msize = moov[2]
    grown = msize + len(id32)  # id32 goes INSIDE moov; the ftyp swap is outside
    dirty_moov = (u32(grown) + data[moov[1] + 4:moov[1] + 8] + data[moov[1] + 8:moov[1] + msize] + id32)
    dirty = (data[:ftyp[1]] + dirty_ftyp + data[ftyp[1] + ftyp[2]:moov[1]] + dirty_moov +
             data[moov[1] + msize:])
    out = sp.proc(input=dirty, key=KEY_HEX, strict=True, classic=True)

    f2 = find(out, b"ftyp")[0]
    assert out[f2[1] + 8:f2[1] + 12] == b"M4A ", "major brand must be M4A"
    assert b"dash" not in out and b"cmfc" not in out, "the DASH/CMAF claims must be gone"
    assert b"ID32" not in out, "the packager fingerprint must be dropped"
    mdat = find(out, b"mdat")[0]
    assert out[mdat[1] + 8:mdat[1] + mdat[2]] == b"".join(plain) * 2

    # a second pass is stable: the header is already clean, so nothing changes
    again = sp.proc(input=out, key=KEY_HEX, classic=True)
    assert again[f2[1] + 8:f2[1] + 12] == b"M4A "


def test_classic_aproc_parity(sp):
    data, _ = build_classic_source()
    out = asyncio.run(sp.aproc(input=data, key=KEY_HEX, classic=True))
    assert out == sp.proc(input=data, key=KEY_HEX, classic=True)


def test_classic_moov_first(sp):
    """The real-file layout: moov FIRST, then the fragments (moov-at-end was
    the only shape the earlier tests covered — a typo in the fragment walk
    silently produced empty sample tables there and only broke moov-first
    files, i.e. every real track)."""
    data, plain = build_classic_source()
    ftyp = find(data, b"ftyp")[0]
    moov = find(data, b"moov")[0]
    moofs, mdats = find(data, b"moof"), find(data, b"mdat")
    reordered = (data[ftyp[1]:ftyp[1] + ftyp[2]] + data[moov[1]:moov[1] + moov[2]] +
                 b"".join(data[m[1]:m[1] + m[2]] + data[d[1]:d[1] + d[2]] for m, d in zip(moofs, mdats)))
    out = sp.proc(input=reordered, key=KEY_HEX, strict=True, classic=True)
    mdat = find(out, b"mdat")[0]
    assert out[mdat[1] + 8:mdat[1] + mdat[2]] == b"".join(plain) * 2
    moov2 = find(out, b"moov")[0]
    stco = find_deep(out, moov2[1], moov2[1] + moov2[2], b"stco")
    assert stco is not None
    (count,) = struct.unpack_from(">I", out, stco[0] + 12)
    assert count == 2


def test_classic_track_structure_must_be_exact(sp):
    """The rewrite appends the fresh sample tables to whatever stbl it walks, so
    the track must have exactly one minf/stbl. With none the samples were lost
    silently (success reported, trak holding no tables); with two the tables
    landed twice (4 samples for 2). Both are now refused with code 15."""
    n, size, dur = 2, 4096, 1024
    mvhd = full_box(b"mvhd", 0, 0, u32(0) + u32(0) + u32(1000) + u32(12000) + bytes(80))
    tkhd = full_box(b"tkhd", 0, 7, u32(0) + u32(0) + u32(1) + u32(0) + u32(12000) + u32(0) + u32(0) + bytes(60))
    mdhd = full_box(b"mdhd", 0, 0, u32(0) + u32(0) + u32(44100) + u32(2048) + u32(0) + u32(0))

    def file_with(minf_children):
        trak = box(b"trak", tkhd + box(b"mdia", mdhd + box(b"minf", minf_children)))
        moof = make_moof(1, [make_tfhd(default_duration=dur), make_trun([size] * n, 0, durations=[dur] * n)])
        moof = set_offset(moof, len(moof) + 8)
        return (box(b"ftyp", b"M4A " + u32(0) + b"M4A " + b"mp42" + b"isom") +
                moof + box(b"mdat", bytes(size * n)) + box(b"moov", mvhd + trak))

    for label, minf in [("no stbl", b""),
                        ("two stbl", box(b"stbl", full_box(b"stco", 0, 0, u32(0))) * 2)]:
        try:
            sp.proc(input=file_with(minf), classic=True)
            raise AssertionError(f"{label}: rewrite accepted a track it cannot express")
        except DecrypTuneError as e:
            assert e.code == 15, (label, e)


def test_classic_rejects_sample_data_outside_mdat(sp):
    """A trun data_offset of 0 points at the moof itself. The rewrite used to
    copy those container bytes out as audio (the range was only checked against
    the file end). Sample data must lie inside an mdat payload."""
    n, size, dur = 2, 4096, 1024
    moof = make_moof(1, [make_tfhd(default_duration=dur), make_trun([size] * n, 0, durations=[dur] * n)])
    moof = set_offset(moof, 0)  # aimed at the moof, not the mdat
    data = (box(b"ftyp", b"M4A " + u32(0) + b"M4A " + b"mp42" + b"isom") +
            moof + box(b"mdat", bytes(size * n)) + make_moov())
    try:
        sp.proc(input=data, classic=True)
        raise AssertionError("the rewrite accepted sample data inside the moof")
    except DecrypTuneError as e:
        assert e.code == 15, e


def test_error_tag_too_large(sp, sample):
    """A text tag lands in the ilst verbatim — capped like the cover (code 16)
    so an untrusted tag cannot inflate a 235KB file to 50MB."""
    data, _ = sample
    try:
        sp.proc(input=data, key=KEY_HEX, meta=TuneMeta(title="x" * (32 * 1024 * 1024 + 1)))
        raise AssertionError("a 32MB+ tag was accepted")
    except DecrypTuneError as e:
        assert e.code == 16, e
    # per-tag caps do not bound the total: 10k artists of 10KB used to produce
    # a 96MB file from this 235KB input
    try:
        sp.proc(input=data, key=KEY_HEX, meta=TuneMeta(artists=["y" * 10000 for _ in range(10000)]))
        raise AssertionError("an aggregate-amplified tag block was accepted")
    except DecrypTuneError as e:
        assert e.code == 16, e


def test_truncated_input_is_refused(sp, sample):
    """A partial top-level parse used to be treated as the whole file: a file
    whose 2nd box had a corrupt size came back as a 28-byte "successful" output
    (160KB in, one ftyp out). The walk now requires the boxes to cover the
    input exactly and a top-level moov to exist."""
    data, _ = sample
    # corrupt the size of the second top-level box, whatever it is
    first = struct.unpack_from(">I", data, 0)[0]
    truncated = data[:first] + u32(0x7FFFFFFF) + data[first + 4:]
    for label, src in [("corrupt 2nd box", truncated),
                       ("missing moov", data[:data.rfind(b"moov") - 4]),
                       ("ftyp only", data[:first])]:
        try:
            sp.proc(input=src)
            raise AssertionError(f"{label}: accepted a file with no usable top level")
        except DecrypTuneError as e:
            assert e.code == 4, (label, e)


def test_error_classic_unsupported(sp):
    """A fragmented layout the rewrite cannot express raises coded error 15 —
    wrapped as DecrypTuneError like every other native code (the [N] relay
    range must cover it)."""
    size = 20000
    moof = make_moof(1, [make_tfhd(), make_trun([size] * 2, 0)])
    data = (box(b"ftyp", b"M4A " + u32(0) + b"M4A " + b"mp42" + b"isom") +
            set_offset(moof, 99999999) + box(b"mdat", bytes(size * 2)) + make_moov())  # data outside the file
    try:
        sp.proc(input=data, classic=True)
        raise AssertionError("classic rewrite accepted impossible offsets")
    except DecrypTuneError as e:
        assert e.code == 15, e


def test_classic_chained_trafs(sp):
    """A trun without data_offset continues the previous run's data, chaining
    across trafs of the same moof (ISO 14496-12) — the second traf here relies
    on it. Without the moof-level chain this layout was refused with error 15."""
    size, dur = 20000, 1024
    blob = bytes([(0x33 + i) & 0xFF for i in range(size * 4)])  # 4 samples × 20000
    traf1 = box(b"traf", make_tfhd(default_duration=dur) +
                make_trun([size] * 2, 0, durations=[dur] * 2))   # offset patched below
    traf2 = box(b"traf", make_tfhd(default_duration=dur) +
                make_trun([size] * 2, 0, durations=[dur] * 2, with_offset=False))
    moof = box(b"moof", full_box(b"mfhd", 0, 0, u32(1)) + traf1 + traf2)
    moof = set_offset(moof, len(moof) + 8)  # traf1's run starts at the mdat content
    data = (box(b"ftyp", b"M4A " + u32(0) + b"M4A " + b"mp42" + b"isom") +
            moof + box(b"mdat", blob) + make_moov())
    out = sp.proc(input=data, classic=True)
    mdat = find(out, b"mdat")[0]
    assert out[mdat[1] + 8:mdat[1] + mdat[2]] == blob  # both trafs' samples, in order
    moov = find(out, b"moov")[0]
    stco = find_deep(out, moov[1], moov[1] + moov[2], b"stco")
    (count,) = struct.unpack_from(">I", out, stco[0] + 12)
    assert count == 2
    assert struct.unpack_from(">II", out, stco[0] + 16) == (mdat[1] + 8, mdat[1] + 8 + 40000)


def test_classic_deep_nesting_rejected(sp):
    """Deeply nested containers would recurse the rewrite to a stack overflow
    (uncatchable SIGSEGV) — the depth guard refuses them exactly like the
    decrypt path's rebuild_container. The nest is built in O(n): each level
    prepends an 8-byte trak header, so level k is k concatenated headers."""
    moov = make_moov()
    trak_pos = 8 + 108                       # moov header + the 108-byte mvhd
    (trak_size,) = struct.unpack_from(">I", moov, trak_pos)
    n = 100_000
    nested = b"".join(u32(8 * k) + b"trak" for k in range(n, 0, -1))
    moov = (moov[:trak_pos] + u32(trak_size + len(nested)) + moov[trak_pos + 4:trak_pos + 8] +
            nested + moov[trak_pos + 8:])
    (moov_size,) = struct.unpack_from(">I", moov, 0)
    moov = u32(moov_size + len(nested)) + moov[4:]
    data = box(b"ftyp", b"M4A " + u32(0) + b"M4A " + b"mp42" + b"isom") + make_moof(1, [make_tfhd(), make_trun([2048] * 2, 0)]) + box(b"mdat", bytes(4096)) + moov
    try:
        sp.proc(input=data, classic=True)
        raise AssertionError("deep nesting accepted")
    except DecrypTuneError as e:
        assert e.code == 15, e


def test_classic_overlapping_chunks_rejected(sp):
    """Hostile truns can all reference the same byte range — the summed output
    used to inflate toward the 32-bit cap and force a huge allocation. Legit
    sample bytes never exceed the input, so overlap is rejected."""
    moofs = []
    for seq in range(500):
        m = make_moof(seq + 1, [make_tfhd(default_size=4096, default_duration=1024),
                                make_trun([4096] * 64, 0, with_sizes=False)])
        moofs.append(set_offset(m, 100))     # every fragment claims the same bytes
    ftyp = box(b"ftyp", b"M4A " + u32(0) + b"M4A " + b"mp42" + b"isom")
    data = ftyp + b"".join(moofs) + make_moov()
    try:
        sp.proc(input=data, classic=True)
        raise AssertionError("overlapping chunks accepted")
    except DecrypTuneError as e:
        assert e.code == 15, e


# ---- fixtures ---------------------------------------------------------------

@pytest.fixture(scope="session")
def sp():
    return DecrypTune()


@pytest.fixture(scope="session")
def sample():
    return build_sample_file()   # (file bytes, expected plaintext per fragment)


@pytest.fixture(scope="session")
def src_file(sample, tmp_path_factory):
    path = tmp_path_factory.mktemp("src") / "in.m4a"
    path.write_bytes(sample[0])
    return str(path)


@pytest.fixture(scope="session")
def full_meta(sp):
    # must be created after a DecrypTune instance — TuneMeta binds to the loaded extension
    return TuneMeta(**FULL_META_KWARGS)


@pytest.fixture(scope="session")
def tagged(sp, sample, full_meta):
    data, _ = sample
    return sp.proc(input=data, key=KEY_HEX, meta=full_meta)


# ---- error codes ------------------------------------------------------------

def test_error_invalid_key(sp, src_file):
    with pytest.raises(DecrypTuneError) as e:
        sp.proc(input=src_file, key="nothex")
    assert e.value.code == 1


def test_error_invalid_kid(sp, src_file):
    with pytest.raises(DecrypTuneError) as e:
        sp.proc(input=src_file, key=KEY_HEX, kid="nothex")
    assert e.value.code == 2


def test_error_key_multibyte_utf8(sp, src_file):
    # exactly 32 BYTES with a 2-byte char at an odd offset — the hex decoder
    # must reject it with code 1, not panic on a char-boundary slice
    for bad in ("a" * 29 + "Ω" + "b", "a" * 27 + "Ω" + "bbb"):
        with pytest.raises(DecrypTuneError) as e:
            sp.proc(input=src_file, key=bad)
        assert e.value.code == 1
        with pytest.raises(DecrypTuneError) as e:
            sp.proc(input=src_file, key=KEY_HEX, kid=bad)
        assert e.value.code == 2


def test_error_key_sign_prefixed(sp, src_file):
    # from_str_radix accepts "+f" as 0x0f — the nibble decoder must not
    with pytest.raises(DecrypTuneError) as e:
        sp.proc(input=src_file, key="+f" * 16)
    assert e.value.code == 1


def test_error_surrogate_path(sp, src_file):
    # os.fsdecode on Windows can produce lone surrogates — a coded input error,
    # never a raw UnicodeEncodeError
    with pytest.raises(DecrypTuneError) as e:
        sp.proc(input="D:\\bad\udce9path.mp4")
    assert e.value.code == 9
    with pytest.raises(DecrypTuneError) as e:
        sp.proc(input=src_file, out="D:\\bad\udce9out.m4a")
    assert e.value.code == 10


def test_error_missing_input(sp, tmp_path):
    with pytest.raises(DecrypTuneError) as e:
        sp.proc(input=str(tmp_path / "missing.m4a"), key=KEY_HEX)
    assert e.value.code == 3


def test_error_not_an_mp4(sp):
    with pytest.raises(DecrypTuneError) as e:
        sp.proc(input=__file__, key=KEY_HEX)
    assert e.value.code == 4


def test_error_kid_mismatch(sp, src_file):
    with pytest.raises(DecrypTuneError) as e:
        sp.proc(input=src_file, key=KEY_HEX, kid="f" * 32)
    assert e.value.code == 7


def test_error_write_failed(sp, src_file, tmp_path):
    with pytest.raises(DecrypTuneError) as e:
        sp.proc(input=src_file, out=str(tmp_path / "no_such_dir" / "x.m4a"), key=KEY_HEX)
    assert e.value.code == 6


def test_error_invalid_out_type(sp, src_file):
    with pytest.raises(DecrypTuneError) as e:
        sp.proc(input=src_file, out=123, key=KEY_HEX)
    assert e.value.code == 10


def test_trun_sample_cap_bomb(sp):
    # 200 default-fill truns each claiming 2^32-1 samples: the sizes vec once
    # scaled with the FILE size per trun (~6.4GB from this 32MB file, an
    # allocation abort). The per-fragment sample cap marks the fragment
    # oversized → plain passthrough, identical to the no-key pass.
    ftyp = box(b"ftyp", b"M4A " + u32(0) + b"M4A " + b"mp42" + b"isom")
    traf = box(b"tfhd", u32(0x10) + u32(1) + u32(64))
    traf += (box(b"trun", u32(0) + u32(0xFFFFFFFF)) * 200)
    moof = box(b"moof", box(b"mfhd", u32(0) + u32(1)) + box(b"traf", traf))
    data = ftyp + moof + box(b"mdat", b"\x00" * 65536)
    data += box(b"free", b"\x00" * (32 * 1024 * 1024 - len(data)))
    data += make_moov()
    out = sp.proc(input=data, key=KEY_HEX, strict=True)
    assert out == sp.proc(input=data)


def test_box_spam_rejected(sp):
    # 3M top-level boxes: parse vec saturation now fails the file outright
    # (coded 4) instead of materializing ~96MB of box structures
    data = box(b"ftyp", b"M4A " + u32(0) + b"M4A " + b"mp42" + b"isom") + \
        (u32(8) + b"free") * 3_000_000
    with pytest.raises(DecrypTuneError) as e:
        sp.proc(input=data)
    assert e.value.code == 4


def test_error_bad_cover(sp, src_file):
    with pytest.raises(DecrypTuneError) as e:
        sp.proc(input=src_file, key=KEY_HEX, meta=TuneMeta(cover=b"notanimage"))
    assert e.value.code == 12


def test_error_cover_missing(sp, src_file):
    # additive code 13 — a missing cover path names the cover, not the input
    with pytest.raises(DecrypTuneError) as e:
        sp.proc(input=src_file, key=KEY_HEX, meta=TuneMeta(cover="no_such_cover.jpg"))
    assert e.value.code == 13
    assert "cover file not found" in e.value.message


def test_error_cover_too_large(sp, src_file):
    # additive code 14 — covers land inside the ilst whole, so an absurd one
    # must be refused instead of bloating the output without bound
    with pytest.raises(DecrypTuneError) as e:
        sp.proc(input=src_file, key=KEY_HEX, meta=TuneMeta(cover=b"\x89PNG\r\n\x1a\n" + bytes(33 * 1024 * 1024)))
    assert e.value.code == 14
    assert "cover too large" in e.value.message


def test_path_out_pathlib(sp, src_file, tmp_path):
    # out accepts os.PathLike exactly like input
    dst = tmp_path / "out_pathlib.m4a"
    assert sp.proc(input=src_file, out=dst, key=KEY_HEX) is None
    assert dst.read_bytes() == sp.proc(input=src_file, key=KEY_HEX)


class _BytesPath:
    """os.fspath objects may legally return bytes — must behave like a str path."""

    def __init__(self, p):
        self.p = str(p)

    def __fspath__(self):
        return os.fsencode(self.p)


def test_fspath_bytes_input_and_out(sp, src_file, tmp_path):
    dst = tmp_path / "out_fspath.m4a"
    assert sp.proc(input=_BytesPath(src_file), out=_BytesPath(dst), key=KEY_HEX) is None
    assert dst.read_bytes() == sp.proc(input=src_file, key=KEY_HEX)


class _BadFspath:
    """__fspath__ that returns something that is neither str nor bytes."""

    def __fspath__(self):
        return 42


def test_fspath_bad_return_is_a_coded_error(sp, src_file):
    # a PathLike returning an int is not a path — coded error, not a TypeError leak
    with pytest.raises(DecrypTuneError) as e:
        sp.proc(input=_BadFspath(), key=KEY_HEX)
    assert e.value.code == 9
    with pytest.raises(DecrypTuneError) as e:
        sp.proc(input=src_file, out=_BadFspath(), key=KEY_HEX)
    assert e.value.code == 10


def test_out_is_directory_no_tmp_litter(sp, src_file, tmp_path):
    # rename onto an existing directory fails — the tmp file must not be left behind
    out_dir = tmp_path / "outdir"
    out_dir.mkdir()
    with pytest.raises(DecrypTuneError) as e:
        sp.proc(input=src_file, out=str(out_dir), key=KEY_HEX)
    assert e.value.code == 6
    assert list(tmp_path.glob("*.tmp")) == []


def test_aproc_out_is_directory_no_tmp_litter(sp, src_file, tmp_path):
    out_dir = tmp_path / "aoutdir"
    out_dir.mkdir()
    with pytest.raises(DecrypTuneError) as e:
        asyncio.run(sp.aproc(input=src_file, out=str(out_dir), key=KEY_HEX))
    assert e.value.code == 6
    assert list(tmp_path.glob("*.tmp")) == []


def test_error_tags_need_fragmented(sp):
    # stco offsets point into the mdat AFTER moov — growing moov dangles them
    stco = full_box(b"stco", 0, 0, u32(1) + u32(100))
    moov = box(b"moov", box(b"trak", box(b"mdia", box(b"minf", box(b"stbl", stco)))))
    stco_file = box(b"ftyp", b"M4A isom") + moov + box(b"mdat", b"x" * 64)
    with pytest.raises(DecrypTuneError) as e:
        sp.proc(input=stco_file, meta=TuneMeta(title="X"))
    assert e.value.code == 11


def test_meta_mdat_before_moov(sp):
    # moov-at-end layout: chunk offsets point backward into mdat, so growing
    # moov shifts nothing they reference — tags must land despite a non-empty stco
    stco = full_box(b"stco", 0, 0, u32(1) + u32(24))
    moov = box(b"moov", box(b"trak", box(b"mdia", box(b"minf", box(b"stbl", stco)))))
    plain_file = box(b"ftyp", b"M4A isom") + box(b"mdat", bytes(16)) + moov
    out = sp.proc(input=plain_file, meta=TuneMeta(title="Tail"))
    items = ilst_items(out)
    assert data_payload(items[b"\xa9nam"][0]) == b"Tail"


# ---- proc -------------------------------------------------------------------

def test_path_out(sp, sample, src_file, tmp_path):
    data, expected = sample
    dst = tmp_path / "out.m4a"
    assert sp.proc(input=src_file, out=str(dst), key=KEY_HEX, kid="00" * 16) is None
    assert_decrypted(dst.read_bytes(), expected)


def test_bytes_out(sp, sample):
    data, expected = sample
    out = sp.proc(input=data, key=KEY_HEX)
    assert isinstance(out, bytes)
    assert_decrypted(out, expected)


def test_buffer_inputs(sp, sample):
    data, _ = sample
    ref = sp.proc(input=data, key=KEY_HEX)
    assert sp.proc(input=bytearray(data), key=KEY_HEX) == ref
    assert sp.proc(input=memoryview(data), key=KEY_HEX) == ref
    with pytest.raises(DecrypTuneError) as e:
        sp.proc(input=123, key=KEY_HEX)
    assert e.value.code == 9


def test_fix_only(sp, sample):
    data, _ = sample
    fix = sp.proc(input=data)
    mdat_in = find(data, b"mdat")[0]
    mdat_fix = find(fix, b"mdat")[0]
    assert fix[mdat_fix[1] + 8:mdat_fix[1] + mdat_fix[2]] == data[mdat_in[1] + 8:mdat_in[1] + mdat_in[2]]
    assert b"senc" not in fix and b"pssh" not in fix


def test_kid_ignored_without_key(sp, sample):
    data, _ = sample
    fix = sp.proc(input=data)
    assert sp.proc(input=data, kid="f" * 32) == fix   # wrong kid + no key must NOT raise


def test_strict(sp, sample):
    data, _ = sample
    good = sp.proc(input=data, key=KEY_HEX)
    assert sp.proc(input=data, key=KEY_HEX, strict=True) == good
    with pytest.raises(DecrypTuneError) as e:
        sp.proc(input=data, key=FAKE_KEY_HEX, strict=True)
    assert e.value.code == 8
    assert "fragments:" in str(e.value) and "chi2=" in str(e.value)


def test_strict_judges_4kb_fragments(sp):
    # the judge floor used to sit at 16KB, so a fake-key file of 4KB fragments
    # slipped through strict with every fragment unjudged; 4KB is now judged
    # (noise stays df-bound at ~255, structured 4KB fragments score ~950+)
    parts, sizes = [], []
    for f in range(100):
        iv = struct.pack(">H", f) + bytes([1, 2, 3, 4, 5, 6])
        enc = ctr_crypt(KEY, iv, bytes([0x11]) * 4096)
        moof = make_moof(f + 1, [make_tfhd(), make_trun([4096], 0), make_senc([iv])])
        i = moof.find(b"trun")
        moof = moof[:i + 12] + i32(len(moof) + 8) + moof[i + 16:]
        parts.append(mof := moof + box(b"mdat", enc))
        sizes.append(len(mof))
    data = box(b"ftyp", b"M4A " + u32(0) + b"M4A " + b"mp42" + b"isom") + make_sidx(sizes) + b"".join(parts) + make_moov()
    with pytest.raises(DecrypTuneError) as e:
        sp.proc(input=data, key=FAKE_KEY_HEX, strict=True)
    assert e.value.code == 8
    out = sp.proc(input=data, key=KEY_HEX, strict=True)  # the real key still passes
    assert sp.proc(input=out) == out


def test_single_huge_fragment_strict(sp):
    # one 9MB fragment crosses the parallel gate with a single job — the
    # sample-aligned chunk splitter must produce byte-identical output and the
    # same strict verdict as the serial path
    iv = bytes([9, 8, 7, 6, 5, 4, 3, 2])
    payload = bytes([0x5A * (9 * 1024 * 1024 // 1024) & 0xFF]) * (9 * 1024 * 1024)
    enc = ctr_crypt(KEY, iv, payload)
    moof = make_moof(1, [make_tfhd(), make_trun([len(payload)], 0), make_senc([iv])])
    i = moof.find(b"trun")
    moof = moof[:i + 12] + i32(len(moof) + 8) + moof[i + 16:]
    data = box(b"ftyp", b"M4A " + u32(0) + b"M4A " + b"mp42" + b"isom") + \
        moof + box(b"mdat", enc) + make_moov()
    out = sp.proc(input=data, key=KEY_HEX, strict=True)
    assert out == sp.proc(input=data, key=KEY_HEX)
    assert sp.proc(input=out) == out
    with pytest.raises(DecrypTuneError) as e:
        sp.proc(input=data, key=FAKE_KEY_HEX, strict=True)
    assert e.value.code == 8


def test_shared_mdat_not_decrypted(sp):
    # moof,moof,mdat: the payload is not adjacent to the first fragment, so no
    # plan can be trusted on it — both fragments pass through undecrypted
    # instead of the second fragment's plan mis-decrypting the shared mdat
    def frag(seq, iv):
        moof = make_moof(seq, [make_tfhd(), make_trun([64], 0), make_senc([iv])])
        i = moof.find(b"trun")
        return moof[:i + 12] + i32(len(moof) + 8) + moof[i + 16:]
    data = box(b"ftyp", b"M4A " + u32(0) + b"M4A " + b"mp42" + b"isom") + \
        frag(1, bytes([1, 2, 3, 4, 5, 6, 7, 8])) + \
        frag(2, bytes([9, 8, 7, 6, 5, 4, 3, 2])) + \
        box(b"mdat", ctr_crypt(KEY, bytes([9, 8, 7, 6, 5, 4, 3, 2]), bytes([0x22]) * 64)) + \
        make_moov()
    assert sp.proc(input=data, key=KEY_HEX, strict=True) == sp.proc(input=data)


def test_subsample_encrypted_passthrough(sp):
    # real subsample entries (flags 0x2, non-empty tables) mean partially clear
    # samples — full-sample decryption would corrupt the clear bytes, so the
    # fragment passes through instead of decrypting wrongly
    iv = bytes([5, 5, 5, 5, 5, 5, 5, 5])
    senc = full_box(b"senc", 0, 2, u32(1) + iv + u16(1) + u16(2) + u32(6))  # 2 clear + 6 protected
    moof = make_moof(1, [make_tfhd(), make_trun([64], 0), senc])
    moof = set_offset(moof, len(moof) + 8)
    data = (box(b"ftyp", b"M4A " + u32(0) + b"M4A " + b"mp42" + b"isom") +
            moof + box(b"mdat", ctr_crypt(KEY, iv, bytes([0x33]) * 64)) + make_moov())
    assert sp.proc(input=data, key=KEY_HEX, strict=True) == sp.proc(input=data)


def test_fuzz_no_native_panics(sp, sample):
    data, _ = sample
    random.seed(42)
    for _ in range(300):
        b = bytearray(data)
        for _ in range(random.randint(1, 8)):
            b[random.randrange(len(b))] = random.randrange(256)
        try:
            sp.proc(input=bytes(b), key=KEY_HEX)
        except DecrypTuneError:
            pass


@pytest.mark.parametrize(("version", "content_len"), [(0, 23), (1, 28), (1, 31)])
def test_hostile_truncated_sidx(sp, version, content_len):
    # a v1 header is longer than v0 — the count word must not be read past the
    # box. The input carries a real moov so only the sidx guards are exercised.
    content = bytes([version, 0, 0, 0]) + bytes(content_len - 4)
    hostile = (box(b"ftyp", b"M4A " + u32(0) + b"M4A " + b"mp42" + b"isom") +
               box(b"sidx", content) + make_moov())
    assert isinstance(sp.proc(input=hostile), bytes)


def test_mdat_largesize_preserved(sp, sample):
    # a 64-bit (largesize) mdat must keep its 64-bit header — a u32 rewrite wraps
    data, expected = sample
    m = find(data, b"mdat")[0]
    content = data[m[1] + 8:m[1] + m[2]]
    large = data[:m[1]] + u32(1) + b"mdat" + struct.pack(">Q", len(content) + 16) + content + data[m[1] + m[2]:]
    out = sp.proc(input=large, key=KEY_HEX)
    pos = out.find(b"mdat")            # type word; size field sits right before it
    (size_field,) = struct.unpack_from(">I", out, pos - 4)
    (size64,) = struct.unpack_from(">Q", out, pos + 4)
    assert size_field == 1 and size64 == len(content) + 16
    assert out[pos + 12:pos - 4 + size64] == b"".join(expected[1])


def test_senc_bounded_to_box(sp):
    # senc declares 2 IVs but its box ends before them — the parser must not
    # borrow bytes from the following mdat (would decrypt with garbage IVs
    # and falsely fail strict); instead the fragment counts as partially plain
    enc = ctr_crypt(KEY, bytes(8), bytes([0x5A]) * 40000)
    moof = make_moof(1, [make_tfhd(), make_trun([20000, 20000], 0),
                         full_box(b"senc", 0, 0, u32(2))])
    hostile = box(b"ftyp", b"M4A isom") + moof + box(b"mdat", enc) + make_moov()
    out = sp.proc(input=hostile, key=KEY_HEX, strict=True)   # must NOT raise code 8
    m = find(out, b"mdat")[0]
    assert out[m[1] + 8:m[1] + m[2]] == enc   # untouched passthrough


def test_tfhd_truncated_no_readthrough(sp):
    # tfhd claims the default-size flag but its box ends first — no panic,
    # a coded outcome only (samples fall back to size 0 → undecrypted pass)
    tfhd = full_box(b"tfhd", 0, 0x10, u32(1))
    moof = make_moof(1, [tfhd, make_trun([100] * 4, 0, with_sizes=False),
                         make_senc([bytes(8)] * 4)])
    hostile = box(b"ftyp", b"M4A isom") + moof + box(b"mdat", bytes(400))
    try:
        assert isinstance(sp.proc(input=hostile, key=KEY_HEX, strict=True), bytes)
    except DecrypTuneError as e:
        assert e.code in (4, 8)


def test_aproc_cancel_no_tmp_litter(sp, src_file, tmp_path):
    # futures cancelled anywhere in the write path must never leave *.tmp behind
    async def main():
        tasks = [asyncio.create_task(sp.aproc(input=src_file, out=str(tmp_path / f"c{i}.m4a"), key=KEY_HEX))
                 for i in range(64)]
        await asyncio.sleep(0.002)
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    asyncio.run(main())
    # a dropped future does not abort its spawn_blocking write — give the
    # workers a moment to finish their renames before auditing for litter
    deadline: float = time.time() + 5
    while time.time() < deadline and list(tmp_path.glob("*.tmp")):
        time.sleep(0.05)
    assert list(tmp_path.glob("*.tmp")) == []


def test_aproc_cancel_return(sp, sample):
    # cancelling bytes-return aprocs mid-flight must be memory-safe — the
    # result owner moves into the build task, so a dropped future can never
    # free the output buffer under the writer's feet (use-after-free regression)
    data, _ = sample

    async def main():
        for _ in range(8):
            tasks = [asyncio.create_task(sp.aproc(input=data, key=KEY_HEX)) for _ in range(16)]
            await asyncio.sleep(0.001)
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    asyncio.run(main())


# ---- metadata ---------------------------------------------------------------

def test_udta_last(sp, tagged):
    # both Windows' MP4 property handler and ffmpeg read the LAST udta in moov
    # (measured on two files differing only in order — ours first lost to a
    # stale tag). The fresh subtree must therefore be the final moov child.
    moov = find(tagged, b"moov")[0]
    kids = find_boxes(tagged, moov[1] + 8, moov[1] + moov[2], b"udta")
    assert kids, "the fresh udta must exist"
    last, size = kids[-1]
    assert last + size == moov[1] + moov[2], "our udta must be the LAST child of moov"

def test_metadata_items(tagged):
    items = ilst_items(tagged)
    assert data_payload(items[b"\xa9nam"][0]) == b"Test Song"
    assert data_payload(items[b"\xa9day"][0]) == b"2026"
    assert [data_payload(i) for i in items[b"\xa9ART"]] == [b"A One", b"B Two"]
    assert data_payload(items[b"aART"][0]) == b"A One"
    # freeform: mean/name are standalone tag boxes
    ff = items[b"----"][0]
    assert fb_child(ff, b"mean") == b"com.apple.iTunes"
    assert fb_child(ff, b"name") == b"ISRC"
    assert fb_child(ff, b"data")[4:] == b"IRABC1234567"   # skip 4-byte locale
    assert data_payload(items[b"trkn"][0])[2:6] == bytes([0, 3, 0, 12])
    assert data_payload(items[b"disk"][0])[2:6] == bytes([0, 1, 0, 2])
    assert data_payload(items[b"\xA9alb"][0]) == b"Album X"
    assert data_payload(items[b"\xA9gen"][0]) == b"Pop"
    assert data_payload(items[b"\xA9lyr"][0]) == b"la la"
    assert data_payload(items[b"\xA9wrt"][0]) == b"C One"
    cov = items[b"covr"][0]
    (csize,) = struct.unpack_from(">I", cov, 0)
    (ctype,) = struct.unpack_from(">I", cov, 8)
    assert ctype == 14 and cov[16:csize] == PNG


def test_metadata_wipe(sp, tagged):
    items = ilst_items(sp.proc(input=tagged, key=KEY_HEX, meta=TuneMeta(title="Renamed")))
    assert data_payload(items[b"\xa9nam"][0]) == b"Renamed"
    assert b"\xa9day" not in items and b"\xa9ART" not in items and b"covr" not in items


def test_metadata_two_udta(sp, sample):
    # a second udta must not survive the wipe (it would shadow the fresh subtree)
    data, _ = sample
    extra = box(b"udta", box(b"\xA9day", struct.pack(">II", 1, 0) + b"1999"))
    moov = find(data, b"moov")[0]
    duped = data[:moov[1] + 8] + extra + data[moov[1] + 8:]
    items = ilst_items(sp.proc(input=duped, key=KEY_HEX, meta=TuneMeta(title="Solo")))
    assert data_payload(items[b"\xa9nam"][0]) == b"Solo"
    assert b"\xa9day" not in items


# ---- cover ------------------------------------------------------------------

FIXTURES = os.path.join(_ROOT, "tests", "fixtures")


def test_cover_resize(sp, sample):
    data, _ = sample
    tagged = sp.proc(input=data, key=KEY_HEX, meta=TuneMeta(cover=os.path.join(FIXTURES, "big.jpg")))
    cov = ilst_items(tagged)[b"covr"][0]
    (csize,) = struct.unpack_from(">I", cov, 0)
    (ctype,) = struct.unpack_from(">I", cov, 8)
    w, h = jpeg_dims(cov[16:csize])
    assert ctype == 13 and max(w, h) <= 1000


def test_cover_passthrough(sp, sample):
    data, _ = sample
    with open(os.path.join(FIXTURES, "tiny.jpg"), "rb") as f:
        tiny = f.read()
    tagged = sp.proc(input=data, key=KEY_HEX, meta=TuneMeta(cover=os.path.join(FIXTURES, "tiny.jpg")))
    cov = ilst_items(tagged)[b"covr"][0]
    assert cov[16:struct.unpack_from(">I", cov, 0)[0]] == tiny


def test_cover_odd_height_420(sp, sample):
    # 1100x1099 4:2:0 — the fancy h2v2 upsampler once wrote one row past the
    # output buffer for odd heights (the most common JPEG layout) and panicked
    data, _ = sample
    tagged = sp.proc(input=data, key=KEY_HEX, meta=TuneMeta(cover=os.path.join(FIXTURES, "odd420.jpg")))
    cov = ilst_items(tagged)[b"covr"][0]
    csize = struct.unpack_from(">I", cov, 0)[0]
    assert struct.unpack_from(">I", cov, 8)[0] == 13
    w, h = jpeg_dims(cov[16:csize])
    assert max(w, h) <= 1000 and min(w, h) == 999


def test_cover_bytearray(sp, sample):
    data, _ = sample
    with open(os.path.join(FIXTURES, "tiny.jpg"), "rb") as f:
        tiny = f.read()
    tagged = sp.proc(input=data, key=KEY_HEX, meta=TuneMeta(cover=bytearray(tiny)))
    cov = ilst_items(tagged)[b"covr"][0]
    assert cov[16:struct.unpack_from(">I", cov, 0)[0]] == tiny


# ---- async ------------------------------------------------------------------

def test_async_meta_matches_sync(sp, sample, full_meta, tagged):
    data, _ = sample
    assert asyncio.run(sp.aproc(input=data, key=KEY_HEX, meta=full_meta)) == tagged


def test_async_big_cover_on_worker(sp, sample):
    # cover prepare must run on the worker and stay byte-identical to sync
    data, _ = sample
    big = os.path.join(FIXTURES, "big.jpg")
    sync = sp.proc(input=data, key=KEY_HEX, meta=TuneMeta(cover=big))
    assert asyncio.run(sp.aproc(input=data, key=KEY_HEX, meta=TuneMeta(cover=big))) == sync


def test_async_paths(sp, sample, src_file, tmp_path):
    data, _ = sample
    dst = tmp_path / "async.m4a"
    sync = sp.proc(input=data, key=KEY_HEX)
    assert asyncio.run(sp.aproc(input=data, key=KEY_HEX)) == sync
    assert asyncio.run(sp.aproc(input=src_file, out=str(dst), key=KEY_HEX, kid="00" * 16)) is None
    assert dst.read_bytes() == sync


def test_async_strict_fake_key(sp, sample):
    data, _ = sample
    with pytest.raises(DecrypTuneError) as e:
        asyncio.run(sp.aproc(input=data, key=FAKE_KEY_HEX, strict=True))
    assert e.value.code == 8


# ---- idempotence ------------------------------------------------------------

def test_idempotence(sp, sample):
    data, _ = sample
    out = sp.proc(input=data, key=KEY_HEX)
    assert sp.proc(input=out) == out   # second pass byte-identical
