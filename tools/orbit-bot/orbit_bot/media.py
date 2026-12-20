"""What a decrypted attachment is, and whether it still carries location or
device metadata. Reads the file with seeks (never whole into memory, except
an MP4's moov box, capped at 64 MB, like mp4strip.js).

Checks:
  JPEG  APP1 (Exif or XMP), APP13 (Photoshop / IPTC), COM
  PNG   tEXt, iTXt, zTXt, eXIf chunks
  MP4 / MOV  udta and meta boxes anywhere, (c)xyz, loci, and location key
        strings such as com.apple.quicktime.location.ISO6709
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field

MAX_MOOV = 64 * 1024 * 1024
MP4_CONTAINERS = {b"moov", b"trak", b"mdia", b"minf", b"stbl", b"edts", b"dinf", b"udta", b"tapt", b"meta",
                  b"ilst", b"mvex", b"moof", b"traf", b"tref"}
# Long strings only (box names like ©xyz and loci are found by the box walk:
# 4 bytes could turn up by chance in sample tables).
LOCATION_KEYS = (b"com.apple.quicktime.location.ISO6709", b"com.apple.quicktime.location",
                 b"com.android.capture.location", b"location.ISO6709",
                 b"com.apple.quicktime.make", b"com.apple.quicktime.model", b"com.apple.quicktime.software")


@dataclass
class Report:
    type: str = "unknown"
    size: int = 0
    sha256: str = ""
    width: int | None = None
    height: int | None = None
    duration_ms: int | None = None
    found: list[str] = field(default_factory=list)   # metadata found: "<what> at <where>"
    note: str = ""

    def metadata_line(self) -> str:
        if self.type not in ("JPEG", "PNG", "MP4", "QuickTime MOV", "M4A audio"):
            return "· metadata not checked for this type"
        if self.found:
            return "⚠ found: " + "; ".join(self.found[:6]) + (" …" if len(self.found) > 6 else "")
        return "✓ no location or device metadata found"


def sniff(head: bytes) -> str:
    if head[:3] == b"\xff\xd8\xff":
        return "JPEG"
    if head[:8] == b"\x89PNG\r\n\x1a\n":
        return "PNG"
    if head[:6] in (b"GIF87a", b"GIF89a"):
        return "GIF"
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "WebP"
    if head[:4] == b"\x1aE\xdf\xa3":
        return "WebM/Matroska"
    if head[4:8] == b"ftyp":
        brand = head[8:12]
        if brand == b"qt  ":
            return "QuickTime MOV"
        if brand in (b"heic", b"heix", b"mif1", b"msf1", b"hevc"):
            return "HEIC"
        if brand in (b"M4A ", b"M4B "):
            return "M4A audio"
        return "MP4"
    if head[4:8] in (b"moov", b"mdat", b"wide", b"free"):
        return "QuickTime MOV"
    if head[:5] == b"%PDF-":
        return "PDF"
    if head[:4] == b"PK\x03\x04":
        return "ZIP"
    if head[:4] == b"OggS":
        return "Ogg"
    if head[:3] == b"ID3" or head[:2] in (b"\xff\xfb", b"\xff\xf3"):
        return "MP3"
    try:
        head.decode("utf-8")
        return "text"
    except UnicodeDecodeError:
        return "unknown"


def analyze(path) -> Report:
    r = Report()
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            r.size += len(b)
            h.update(b)
        r.sha256 = h.hexdigest()
        f.seek(0)
        r.type = sniff(f.read(64))
        f.seek(0)
        try:
            if r.type == "JPEG":
                _jpeg(f, r)
            elif r.type == "PNG":
                _png(f, r)
            elif r.type == "GIF":
                f.seek(6)
                r.width, r.height = struct.unpack("<HH", f.read(4))
            elif r.type == "WebP":
                _webp(f, r)
            elif r.type in ("MP4", "QuickTime MOV", "M4A audio", "HEIC"):
                _mp4(f, r)
        except (struct.error, ValueError) as e:
            r.note = "couldn't fully parse it (" + type(e).__name__ + ")"
    return r


# ---------- JPEG ----------

def _jpeg(f, r: Report) -> None:
    f.seek(2)
    while True:
        b = f.read(1)
        if not b:
            return
        if b != b"\xff":
            r.note = "JPEG markers out of order"
            return
        m = f.read(1)
        while m == b"\xff":
            m = f.read(1)
        if not m:
            return
        code = m[0]
        if code in (0xD8, 0x01) or 0xD0 <= code <= 0xD7:
            continue
        if code == 0xD9:
            return
        at = f.tell() - 2
        (ln,) = struct.unpack(">H", f.read(2))
        if ln < 2:
            raise ValueError("bad segment length")
        body_at = f.tell()
        if code == 0xE1:
            ident = f.read(min(ln - 2, 64))
            if ident.startswith(b"Exif\x00"):
                r.found.append(f"Exif (APP1) at byte {at}")
            elif ident.startswith(b"http://ns.adobe.com/xap/1.0/"):
                r.found.append(f"XMP (APP1) at byte {at}")
            else:
                r.found.append(f"APP1 segment at byte {at}")
        elif code == 0xED:
            r.found.append(f"APP13 (Photoshop/IPTC) at byte {at}")
        elif code == 0xFE:
            r.found.append(f"COM comment at byte {at}")
        elif code in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
            _p, hh, ww = struct.unpack(">BHH", f.read(5))
            r.height, r.width = hh, ww
        elif code == 0xDA:
            return   # start of scan: image data follows
        f.seek(body_at + ln - 2)


# ---------- PNG ----------

def _png(f, r: Report) -> None:
    f.seek(8)
    while True:
        hdr = f.read(8)
        if len(hdr) < 8:
            return
        ln, typ = struct.unpack(">I4s", hdr)
        at = f.tell() - 8
        if typ == b"IHDR":
            r.width, r.height = struct.unpack(">II", f.read(8))
            f.seek(at + 8 + ln + 4)
            continue
        if typ in (b"tEXt", b"iTXt", b"zTXt"):
            key = f.read(min(ln, 80)).split(b"\x00", 1)[0].decode("latin-1", "replace")
            r.found.append(f"{typ.decode()} chunk \"{key}\" at byte {at}")
        elif typ == b"eXIf":
            r.found.append(f"eXIf chunk at byte {at}")
        elif typ == b"IEND":
            return
        f.seek(at + 8 + ln + 4)


# ---------- WebP ----------

def _webp(f, r: Report) -> None:
    f.seek(12)
    hdr = f.read(8)
    kind = hdr[:4]
    data = f.read(30)
    if kind == b"VP8 " and data[3:6] == b"\x9d\x01\x2a":
        w, hh = struct.unpack("<HH", data[6:10])
        r.width, r.height = w & 0x3FFF, hh & 0x3FFF
    elif kind == b"VP8L" and data[:1] == b"\x2f":
        b = int.from_bytes(data[1:5], "little")
        r.width, r.height = (b & 0x3FFF) + 1, ((b >> 14) & 0x3FFF) + 1
    elif kind == b"VP8X":
        r.width = int.from_bytes(data[4:7], "little") + 1
        r.height = int.from_bytes(data[7:10], "little") + 1
        if data[0] & 0x08:
            r.found.append("EXIF flag in VP8X")
        if data[0] & 0x04:
            r.found.append("XMP flag in VP8X")


# ---------- MP4 / MOV ----------

def _boxes(f, start: int, end: int):
    pos = start
    while pos + 8 <= end:
        f.seek(pos)
        hdr = f.read(8)
        if len(hdr) < 8:
            return
        size, typ = struct.unpack(">I4s", hdr)
        hl = 8
        if size == 1:
            size = struct.unpack(">Q", f.read(8))[0]
            hl = 16
        elif size == 0:
            size = end - pos
        if size < hl or pos + size > end:
            raise ValueError("box runs past its parent")
        yield typ, pos, hl, size
        pos += size


def _mp4(f, r: Report) -> None:
    f.seek(0, 2)
    end = f.tell()
    moov = None
    for typ, pos, hl, size in _boxes(f, 0, end):
        if typ in (b"udta", b"meta", b"uuid"):
            r.found.append(f"{typ.decode('latin-1')} box at the top level (byte {pos})")
        if typ == b"moov":
            moov = (pos, hl, size)
    if moov is None:
        r.note = "no moov box"
        return
    pos, hl, size = moov
    if size > MAX_MOOV:
        r.note = "moov box too big to check"
        return
    f.seek(pos)
    blob = f.read(size)
    _walk_moov(blob, hl, size, "moov", r, 0)
    taken = []   # (start, end) of strings already reported, so one key isn't reported 3 times
    for key in LOCATION_KEYS:
        i = blob.find(key)
        while i >= 0 and any(a <= i < b for a, b in taken):
            i = blob.find(key, i + 1)
        if i >= 0:
            taken.append((i, i + len(key)))
            shown = key.decode("latin-1").replace("\xa9", "©")
            r.found.append(f"\"{shown}\" inside moov (byte {pos + i})")


def _walk_moov(blob: bytes, start: int, end: int, path: str, r: Report, depth: int) -> None:
    if depth > 12:
        return
    pos = start
    video_dims = None
    while pos + 8 <= end:
        size, typ = struct.unpack(">I4s", blob[pos:pos + 8])
        hl = 8
        if size == 1:
            size = struct.unpack(">Q", blob[pos + 8:pos + 16])[0]
            hl = 16
        elif size == 0:
            size = end - pos
        if size < hl or pos + size > end:
            raise ValueError("box runs past its parent")
        name = typ.decode("latin-1").replace("\xa9", "©")
        here = path + "/" + name
        if typ in (b"udta", b"meta", b"\xa9xyz", b"loci", b"uuid"):
            r.found.append(f"{name} box at {here}")
        elif typ == b"mvhd":
            v = blob[pos + hl]
            if v == 1:
                ts, dur = struct.unpack(">IQ", blob[pos + hl + 20:pos + hl + 32])
            else:
                ts, dur = struct.unpack(">II", blob[pos + hl + 12:pos + hl + 20])
            if ts:
                r.duration_ms = round(dur * 1000 / ts)
        elif typ == b"tkhd":
            w, hh = struct.unpack(">II", blob[pos + size - 8:pos + size])
            if w and hh and video_dims is None:
                video_dims = (w >> 16, hh >> 16)
                if r.width is None:
                    r.width, r.height = video_dims
        if typ in MP4_CONTAINERS:
            inner = pos + hl + (4 if typ == b"meta" and blob[pos + hl + 4:pos + hl + 8] != b"hdlr" else 0)
            _walk_moov(blob, inner, pos + size, here, r, depth + 1)
        pos += size
