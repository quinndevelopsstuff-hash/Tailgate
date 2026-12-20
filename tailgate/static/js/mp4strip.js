// Orbit MP4 / QuickTime (.mov) metadata stripper (Phase E3). Runs on the
// phone, before a video is encrypted, because the server can't see it any
// more. A small purpose-built box filter, not a general MP4 library:
//
//   * Top level: keeps ftyp, moov and mdat, drops free/skip/wide/udta/meta/
//     uuid/pnot, and refuses anything else (fragmented MP4, sidx, ...).
//   * Inside moov: an ALLOWLIST of boxes per container. Everything else
//     (udta, meta with Apple's "com.apple.quicktime.location.ISO6709" keys,
//     uuid/XMP, free, ...) is dropped, at moov level and in every trak.
//     Creation/modification times in mvhd, tkhd and mdhd are zeroed.
//   * Only video ('vide') and audio ('soun') tracks are kept. A dropped track
//     (timed metadata 'meta'/'mebx', timecode, text, ...) also has its sample
//     bytes overwritten with zeros in mdat, so nothing it carried is uploaded.
//   * Every stco/co64 chunk offset is moved to where its mdat now is
//     (moov before mdat, removed boxes before mdat, ...).
//   * The result is re-parsed and checked: only ftyp/moov/mdat at the top, no
//     udta/meta/uuid anywhere in moov, no location key strings, the same
//     duration, the same audio/video tracks, every chunk offset inside an
//     mdat. If anything fails, it throws: the video is NOT sent.
//
// It reads with Blob.slice() (moov is small; mdat is never loaded: the output
// Blob is built from slices of the input), so it works on a 1 GB file. Pure
// JS: runs in the app, in a Worker and in Node's tests.
(function (root) {
  "use strict";
  const MAX_MOOV = 64 * 1024 * 1024;
  const MAX_SAMPLES = 20 * 1000 * 1000;
  const MAX_DEPTH = 12;
  const TOP_KEEP = new Set(["ftyp", "moov", "mdat"]);
  const TOP_DROP = new Set(["free", "skip", "wide", "udta", "meta", "uuid", "pnot", "PICT"]);
  // container -> children kept (anything else is dropped); "*" = keep as leaf
  const ALLOW = {
    moov: ["mvhd", "trak", "iods"],
    trak: ["tkhd", "edts", "mdia", "tref", "tapt"],
    edts: ["elst"],
    mdia: ["mdhd", "hdlr", "minf", "elng"],
    minf: ["vmhd", "smhd", "hdlr", "dinf", "stbl"],
    dinf: ["dref"],
    stbl: ["stsd", "stts", "ctts", "cslg", "stss", "stps", "sdtp", "stsc", "stsz", "stz2", "stco", "co64", "sgpd", "sbgp", "subs", "sdtp"],
    tapt: ["clef", "prof", "enof"],
  };
  const CONTAINERS = new Set(Object.keys(ALLOW));
  const KEEP_HANDLERS = new Set(["vide", "soun"]);
  const FORBIDDEN_IN_MOOV = new Set(["udta", "meta", "uuid", "ilst", "keys", "\u00A9xyz", "loci", "XMP_"]);
  const FORBIDDEN_STRINGS = ["ISO6709", "com.apple.quicktime", "location", "\u00A9xyz", "\u00A9mak", "\u00A9mod", "\u00A9swr", "\u00A9day"];

  class StripError extends Error {
    constructor(reason) {
      super("strip: " + reason);
      this.reason = reason;
      // the reason code goes on the end so a failure on a real phone says
      // where it happened (box types come from the file: printable ASCII only)
      const code = String(reason).replace(/[^\x20-\x7e]/g, "?").slice(0, 60);
      this.userMessage = "This video can't be sent: Orbit couldn't safely remove its location and device details (" + code + ").";
    }
  }
  const fail = (r) => { throw new StripError(r); };

  const read = async (blob, start, end) => new Uint8Array(await blob.slice(start, end).arrayBuffer());
  const u32 = (b, o) => ((b[o] << 24) >>> 0) + (b[o + 1] << 16) + (b[o + 2] << 8) + b[o + 3];
  const u64 = (b, o) => u32(b, o) * 4294967296 + u32(b, o + 4);
  const type4 = (b, o) => String.fromCharCode(b[o], b[o + 1], b[o + 2], b[o + 3]);
  function w32(b, o, v) { b[o] = (v >>> 24) & 255; b[o + 1] = (v >>> 16) & 255; b[o + 2] = (v >>> 8) & 255; b[o + 3] = v & 255; }
  function w64(b, o, v) { w32(b, o, Math.floor(v / 4294967296)); w32(b, o + 4, v % 4294967296); }

  // ---------- top level ----------
  async function topBoxes(blob) {
    const out = [];
    let pos = 0;
    const size = blob.size;
    while (pos < size) {
      if (size - pos < 8) fail("trailing bytes");
      const h = await read(blob, pos, Math.min(size, pos + 16));
      let len = u32(h, 0), hdr = 8;
      const type = type4(h, 4);
      if (len === 1) { if (h.length < 16) fail("short header"); len = u64(h, 8); hdr = 16; }
      else if (len === 0) len = size - pos;            // to the end of the file
      if (len < hdr || pos + len > size) fail("bad box size: " + type);
      out.push({ type, start: pos, end: pos + len, hdr });
      pos += len;
      if (out.length > 10000) fail("too many boxes");
    }
    return out;
  }

  // ---------- boxes in memory (moov) ----------
  // Parse children of a container payload: [{type, payload (Uint8Array view)}]
  function children(buf, start, end, depth) {
    if (depth > MAX_DEPTH) fail("too deep");
    const out = [];
    let pos = start;
    while (pos < end) {
      if (end - pos < 8) fail("trailing bytes in box");
      let len = u32(buf, pos), hdr = 8;
      const type = type4(buf, pos + 4);
      if (len === 1) { if (end - pos < 16) fail("short header"); len = u64(buf, pos + 8); hdr = 16; }
      else if (len === 0) len = end - pos;
      if (len < hdr || pos + len > end) fail("bad child size: " + type);
      out.push({ type, payload: buf.subarray(pos + hdr, pos + len) });
      pos += len;
    }
    return out;
  }
  // A tree of containers -> children, leaves keep their payload.
  function tree(buf, depth) {
    return children(buf, 0, buf.length, depth).map((b) => (CONTAINERS.has(b.type) ? { type: b.type, kids: tree(b.payload, depth + 1) } : b));
  }
  function serialize(node) {
    const parts = [];
    let body;
    if (node.kids) {
      const kidBytes = node.kids.map(serialize);
      let n = 0;
      for (const k of kidBytes) n += k.length;
      body = new Uint8Array(n);
      let o = 0;
      for (const k of kidBytes) { body.set(k, o); o += k.length; }
    } else body = node.payload;
    const big = body.length + 8 > 0xFFFFFFFF;
    const out = new Uint8Array(body.length + (big ? 16 : 8));
    if (big) { w32(out, 0, 1); w64(out, 8, out.length); } else w32(out, 0, out.length);
    for (let i = 0; i < 4; i++) out[4 + i] = node.type.charCodeAt(i);
    out.set(body, big ? 16 : 8);
    parts.push(out);
    return out;
  }
  const find = (node, type) => (node.kids || []).find((k) => k.type === type);
  const findPath = (node, path) => path.reduce((n, t) => (n ? find(n, t) : null), node);
  function walk(node, fn, depth) {
    fn(node, depth || 0);
    for (const k of node.kids || []) walk(k, fn, (depth || 0) + 1);
  }

  function handlerOf(trak) {
    const h = findPath(trak, ["mdia", "hdlr"]);
    if (!h || h.payload.length < 12) return null;
    return type4(h.payload, 8);
  }
  function mvhdInfo(moov) {
    const m = find(moov, "mvhd");
    if (!m || m.payload.length < 20) fail("no mvhd");
    const p = m.payload, v = p[0];
    const timescale = v === 1 ? u32(p, 20) : u32(p, 12);
    const duration = v === 1 ? u64(p, 24) : u32(p, 16);
    if (!timescale) fail("zero timescale");
    return { timescale, duration, ms: Math.round((duration / timescale) * 1000) };
  }
  function zeroTimes(node) {
    // creation_time and modification_time: v0 4+4 bytes, v1 8+8 bytes after version/flags
    if (!node || !node.payload || node.payload.length < 20) return;
    const p = node.payload = node.payload.slice();
    p.fill(0, 4, p[0] === 1 ? 20 : 12);
  }
  function tkhdSize(trak) {
    const t = find(trak, "tkhd");
    if (!t || t.payload.length < 84) return null;
    const p = t.payload, end = p.length;
    let w = u32(p, end - 8) >>> 16, h = u32(p, end - 4) >>> 16;
    const mOff = p[0] === 1 ? 52 : 40;   // the matrix: a, b, ...
    const a = u32(p, mOff) | 0, b = u32(p, mOff + 4) | 0;
    if (a === 0 && Math.abs(b) === 65536) [w, h] = [h, w];   // rotated 90 degrees: portrait
    return w && h ? { width: w, height: h } : null;
  }

  // sample tables -> [[offset, length]] per chunk (for zeroing a dropped track)
  function chunkRanges(stbl) {
    const stco = find(stbl, "stco"), co64 = find(stbl, "co64");
    const stsc = find(stbl, "stsc"), stsz = find(stbl, "stsz"), stz2 = find(stbl, "stz2");
    if (!(stco || co64) || !stsc || !(stsz || stz2)) fail("incomplete sample table");
    const offs = chunkOffsets(stco || co64, !stco);
    const sp = stsc.payload, runs = [];
    const nRuns = u32(sp, 4);
    if (sp.length < 8 + nRuns * 12) fail("stsc");
    for (let i = 0; i < nRuns; i++) runs.push([u32(sp, 8 + i * 12), u32(sp, 12 + i * 12)]);
    let sizes;
    if (stsz) {
      const p = stsz.payload, uniform = u32(p, 4), count = u32(p, 8);
      if (count > MAX_SAMPLES) fail("too many samples");
      if (!uniform && p.length < 12 + count * 4) fail("stsz");
      sizes = (i) => (uniform || u32(p, 12 + i * 4));
      sizes.count = count;
    } else {
      const p = stz2.payload, field = p[7], count = u32(p, 8);
      if (count > MAX_SAMPLES || ![4, 8, 16].includes(field)) fail("stz2");
      if (p.length < 12 + Math.ceil((count * field) / 8)) fail("stz2");
      sizes = (i) => (field === 16 ? (p[12 + i * 2] << 8) | p[13 + i * 2] : field === 8 ? p[12 + i] : (i % 2 ? p[12 + (i >> 1)] & 15 : p[12 + (i >> 1)] >> 4));
      sizes.count = count;
    }
    const out = [];
    let sample = 0;
    for (let c = 0; c < offs.length; c++) {
      let per = 0;
      for (const [first, n] of runs) if (first <= c + 1) per = n;
      let len = 0;
      for (let k = 0; k < per && sample < sizes.count; k++, sample++) len += sizes(sample);
      out.push([offs[c], len]);
    }
    return out;
  }
  function chunkOffsets(box, is64) {
    const p = box.payload, n = u32(p, 4);
    if (p.length < 8 + n * (is64 ? 8 : 4)) fail(is64 ? "co64" : "stco");
    const out = new Array(n);
    for (let i = 0; i < n; i++) out[i] = is64 ? u64(p, 8 + i * 8) : u32(p, 8 + i * 4);
    return out;
  }

  // Keep only allowed children (recursively); returns the filtered node.
  function filter(node) {
    if (!node.kids) return node;
    const allow = ALLOW[node.type] || [];
    return { type: node.type, kids: node.kids.filter((k) => allow.includes(k.type)).map(filter) };
  }

  function contains(hay, needle) {
    const n = Array.from(needle, (ch) => ch.charCodeAt(0) & 255);
    outer: for (let i = 0; i + n.length <= hay.length; i++) {
      for (let j = 0; j < n.length; j++) if (hay[i + j] !== n[j]) continue outer;
      return true;
    }
    return false;
  }

  // Parse a file and summarize it (used for the checks, before and after).
  async function inspect(blob) {
    const top = await topBoxes(blob);
    const moovs = top.filter((b) => b.type === "moov"), mdats = top.filter((b) => b.type === "mdat");
    if (moovs.length !== 1) fail(moovs.length ? "more than one moov" : "no moov");
    if (!mdats.length) fail("no mdat");
    const mb = moovs[0];
    if (mb.end - mb.start > MAX_MOOV) fail("moov too big");
    const moovBytes = await read(blob, mb.start + mb.hdr, mb.end);
    const moov = { type: "moov", kids: tree(moovBytes, 1) };
    const traks = (moov.kids || []).filter((k) => k.type === "trak");
    const handlers = traks.map(handlerOf);
    return { top, moov, moovBytes, mdats, traks, handlers, info: mvhdInfo(moov) };
  }

  async function strip(blob) {
    const src = await inspect(blob);
    for (const b of src.top) {
      if (!TOP_KEEP.has(b.type) && !TOP_DROP.has(b.type)) fail("unsupported top-level box: " + b.type);
    }
    if (src.moov.kids.some((k) => k.type === "mvex")) fail("fragmented MP4");
    const keptTraks = [], holes = [];
    for (const trak of src.traks) {
      if (KEEP_HANDLERS.has(handlerOf(trak))) { keptTraks.push(trak); continue; }
      const stbl = findPath(trak, ["mdia", "minf", "stbl"]);
      if (!stbl) fail("dropped track without a sample table");
      for (const [off, len] of chunkRanges(stbl)) if (len) holes.push([off, off + len]);
    }
    if (!keptTraks.some((t) => handlerOf(t) === "vide")) fail("no video track");
    // the new moov: allowlisted boxes only, without the dropped tracks
    const moov = filter({ type: "moov", kids: src.moov.kids.filter((k) => k.type !== "trak" || keptTraks.includes(k)) });
    zeroTimes(find(moov, "mvhd"));
    for (const t of moov.kids.filter((k) => k.type === "trak")) {
      zeroTimes(find(t, "tkhd"));
      zeroTimes(findPath(t, ["mdia", "mdhd"]));
    }
    // the new layout: same order, only ftyp/moov/mdat
    const moovSize = serialize(moov).length;
    const kept = src.top.filter((b) => TOP_KEEP.has(b.type));
    let pos = 0;
    const where = [];
    for (const b of kept) {
      const len = b.type === "moov" ? moovSize : b.end - b.start;
      where.push({ b, newStart: pos });
      pos += len;
    }
    const mdatMap = where.filter((w) => w.b.type === "mdat");
    const remap = (off) => {
      const m = mdatMap.find((w) => off >= w.b.start + w.b.hdr && off <= w.b.end);
      if (!m) fail("chunk offset outside mdat");
      return off - m.b.start + m.newStart;
    };
    for (const [a, z] of holes) {
      if (!mdatMap.some((w) => a >= w.b.start + w.b.hdr && z <= w.b.end)) fail("dropped samples outside mdat");
    }
    // fix every chunk offset of the kept tracks
    walk(moov, (n) => {
      if (n.type !== "stco" && n.type !== "co64") return;
      const p = n.payload = n.payload.slice();
      const count = u32(p, 4), is64 = n.type === "co64";
      if (p.length < 8 + count * (is64 ? 8 : 4)) fail(n.type);
      for (let i = 0; i < count; i++) {
        const o = 8 + i * (is64 ? 8 : 4);
        const v = remap(is64 ? u64(p, o) : u32(p, o));
        if (is64) w64(p, o, v); else if (v > 0xFFFFFFFF) fail("offset overflow"); else w32(p, o, v);
      }
    });
    const moovOut = serialize(moov);
    if (moovOut.length !== moovSize) fail("moov size changed");
    // assemble from slices of the input (mdat never loaded), zeroing holes
    const parts = [];
    for (const { b } of where) {
      if (b.type === "moov") { parts.push(moovOut); continue; }
      if (b.type === "ftyp") { parts.push(await read(blob, b.start, b.end)); continue; }
      let cur = b.start;
      for (const [a, z] of holes.filter(([a, z]) => a >= b.start && z <= b.end).sort((x, y) => x[0] - y[0])) {
        if (a < cur) { if (z > cur) { parts.push(new Uint8Array(z - cur)); cur = z; } continue; }
        if (a > cur) parts.push(blob.slice(cur, a));
        parts.push(new Uint8Array(z - a));
        cur = z;
      }
      if (cur < b.end) parts.push(blob.slice(cur, b.end));
    }
    const mime = isQuickTime(src.top, blob) ? "video/quicktime" : "video/mp4";
    const out = new Blob(parts, { type: mime });
    // ---- verify what we produced ----
    const chk = await inspect(out);
    if (chk.top.some((b) => !TOP_KEEP.has(b.type))) fail("verify: extra top-level box");
    walk(chk.moov, (n) => { if (FORBIDDEN_IN_MOOV.has(n.type)) fail("verify: " + n.type + " left"); });
    for (const s of FORBIDDEN_STRINGS) if (contains(chk.moovBytes, s)) fail("verify: metadata string left");
    if (chk.info.duration !== src.info.duration || chk.info.timescale !== src.info.timescale) fail("verify: duration changed");
    const av = (hs) => hs.filter((h) => KEEP_HANDLERS.has(h)).sort().join(",");
    if (av(chk.handlers) !== av(src.handlers) || chk.handlers.some((h) => !KEEP_HANDLERS.has(h))) fail("verify: tracks changed");
    walk(chk.moov, (n) => {
      if (n.type !== "stco" && n.type !== "co64") return;
      for (const off of chunkOffsets(n, n.type === "co64")) {
        if (!chk.mdats.some((m) => off >= m.start + m.hdr && off <= m.end)) fail("verify: offset outside mdat");
      }
    });
    const vtrak = chk.traks.find((t) => handlerOf(t) === "vide");
    const size = vtrak ? tkhdSize(vtrak) : null;
    return {
      blob: out, mime, duration_ms: chk.info.ms,
      width: size ? size.width : null, height: size ? size.height : null,
      tracks: chk.handlers.slice(), removedTracks: src.traks.length - keptTraks.length, zeroedBytes: holes.reduce((n, [a, z]) => n + z - a, 0),
    };
  }
  function isQuickTime(top) { return top.length > 0 && top[0].type !== "ftyp" ? true : top._qt === true; }

  async function stripVideo(blob) {
    const r = await strip(blob);
    // ftyp brand decides the mime: 'qt  ' -> QuickTime
    const ft = (await topBoxes(r.blob)).find((b) => b.type === "ftyp");
    if (ft) {
      const h = await read(r.blob, ft.start + 8, ft.start + 12);
      r.mime = type4(h, 0) === "qt  " ? "video/quicktime" : "video/mp4";
      r.blob = new Blob([r.blob], { type: r.mime });
    }
    return r;
  }

  const api = { stripVideo, inspect, StripError };
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.OrbitMp4 = api;
})(typeof self !== "undefined" ? self : globalThis);
