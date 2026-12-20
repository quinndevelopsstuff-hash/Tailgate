// Orbit phone-side media preparation (Phase E3). The server can't see chat
// attachments any more, so the phone does what media.py used to do, BEFORE
// encrypting:
//   * photos are decoded (EXIF orientation applied) and redrawn on a canvas
//     at most 2560 px on the long edge, then exported as JPEG. The canvas
//     carries none of the photo's EXIF, GPS or camera details, but a
//     browser's JPEG encoder may still write its own small segments (Safari
//     writes an APP1 Exif block with the pixel size and color space), so the
//     encoded bytes go through stripJpegMetadata (an allowlist of segments)
//     and the stripped result must pass jpegMetadata() before it's sent.
//     HEIC from the camera decodes like any image.
//   * a tiny JPEG thumbnail (at most 4 KB, stripped the same way).
// A failure tells the person where it happened, as a short code at the end
// of the message: (decode), (canvas), (encode), (verify); attach.js adds
// (worker).
//   * magic-byte checks: what a file really is, decided from its bytes.
// Works in a Worker (OffscreenCanvas + createImageBitmap) and on the main
// thread (an <img> fallback for formats createImageBitmap can't decode).
(function (root) {
  "use strict";
  const PHOTO_MAX_EDGE = 2560;     // the same as media.py
  const PHOTO_QUALITY = 0.88;      // the same as media.py (quality 88)
  const THUMB_MAX_BYTES = 4096;
  const THUMB_EDGES = [64, 48, 32];
  const THUMB_QUALITIES = [0.6, 0.45, 0.3];

  class PrepError extends Error {
    constructor(userMessage, reason) { super(reason || userMessage); this.userMessage = userMessage; }
  }

  // ---------- magic bytes ----------
  const startsWith = (b, sig, at) => sig.every((v, i) => b[(at || 0) + i] === v);
  const ascii = (b, at, n) => String.fromCharCode(...b.subarray(at, at + n));
  // Returns a mime type from the first bytes, or null. Only these are ever
  // shown inline; everything else is a download.
  function sniff(b) {
    if (!b || b.length < 4) return null;
    if (startsWith(b, [0xFF, 0xD8, 0xFF])) return "image/jpeg";
    if (startsWith(b, [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])) return "image/png";
    if (ascii(b, 0, 6) === "GIF87a" || ascii(b, 0, 6) === "GIF89a") return "image/gif";
    if (b.length >= 12 && ascii(b, 0, 4) === "RIFF" && ascii(b, 8, 4) === "WEBP") return "image/webp";
    if (b.length >= 12 && ascii(b, 4, 4) === "ftyp") {
      const brand = ascii(b, 8, 4);
      if (/^(heic|heix|hevc|heim|heis|mif1|msf1)$/.test(brand)) return "image/heic";
      if (brand === "qt  ") return "video/quicktime";
      if (brand === "M4A " || brand === "M4B ") return "audio/mp4";
      return "video/mp4";
    }
    if (b.length >= 8 && ascii(b, 4, 4) === "moov") return "video/quicktime";
    if (startsWith(b, [0x1A, 0x45, 0xDF, 0xA3])) return "video/webm";   // EBML (WebM/Matroska)
    if (ascii(b, 0, 4) === "OggS") return "audio/ogg";
    if (ascii(b, 0, 5) === "%PDF-") return "application/pdf";
    if (startsWith(b, [0x50, 0x4B, 0x03, 0x04])) return "application/zip";
    return null;
  }
  const INLINE = {
    image: ["image/jpeg", "image/png", "image/gif", "image/webp"],
    video: ["video/mp4", "video/quicktime"],
    audio: ["audio/mp4", "video/mp4", "video/webm", "audio/ogg"],   // what MediaRecorder makes (mp4/AAC on iPhone, WebM/Opus elsewhere)
  };
  // May bytes that sniff as `mime` be shown inline as `as` (image/video/audio)?
  const inlineAs = (mime, as) => !!mime && (INLINE[as] || []).includes(mime);

  // Does a JPEG still carry an EXIF (APP1 "Exif") or XMP segment? Walks the
  // segment headers up to the image data.
  function jpegMetadata(b) {
    if (!startsWith(b, [0xFF, 0xD8])) return true;
    let i = 2;
    while (i + 4 <= b.length) {
      if (b[i] !== 0xFF) return true;            // not a clean segment structure
      const marker = b[i + 1];
      if (marker === 0xD8 || (marker >= 0xD0 && marker <= 0xD7) || marker === 0x01) { i += 2; continue; }
      if (marker === 0xDA || marker === 0xD9) return false;   // start of scan: headers done
      const len = (b[i + 2] << 8) | b[i + 3];
      if (len < 2) return true;
      if (marker === 0xE1) return true;                        // APP1: Exif or XMP
      if (marker >= 0xE2 && marker <= 0xEF && marker !== 0xE2) {
        const id = ascii(b, i + 4, Math.min(12, len - 2));
        if (/Exif|http:\/\/ns\.adobe|Photoshop|Ducky/.test(id)) return true;
      }
      i += 2 + len;
    }
    return false;
  }

  // Rebuilds a JPEG keeping only the segments needed to show it:
  //   SOI, APP0 "JFIF"/"JFXX", APP2 "ICC_PROFILE\0" (the color profile:
  //   without it iPhone photos lose their colors), DQT, SOF0-3/5-7/9-11/13-15,
  //   DHT, DRI, then each SOS with its entropy-coded data (RST markers and
  //   0xFF00 stuffing inside), and EOI.
  // Dropped: APP1 (Exif, XMP), every other APPn, COM, and anything after EOI.
  // Anything else (an unknown marker, a length that doesn't fit, no SOF
  // before the scan, no EOI) throws: bytes are never passed through
  // unchecked. Returns a new Uint8Array.
  const ICC_ID = [0x49, 0x43, 0x43, 0x5F, 0x50, 0x52, 0x4F, 0x46, 0x49, 0x4C, 0x45, 0x00];   // "ICC_PROFILE\0"
  const isSOF = (m) => m >= 0xC0 && m <= 0xCF && m !== 0xC4 && m !== 0xC8 && m !== 0xCC;
  function stripJpegMetadata(b) {
    const bad = (why) => { throw new PrepError("bad JPEG", "jpeg: " + why); };
    if (!(b instanceof Uint8Array) || b.length < 4 || b[0] !== 0xFF || b[1] !== 0xD8) bad("no SOI");
    const keep = [b.subarray(0, 2)];
    let i = 2, sawSOF = false, sawSOS = false;
    for (;;) {
      if (i >= b.length) bad("no EOI");
      if (b[i] !== 0xFF) bad("expected a marker at " + i);
      while (i < b.length && b[i] === 0xFF) i++;          // fill bytes
      if (i >= b.length) bad("no EOI");
      const m = b[i++];
      if (m === 0xD9) { keep.push(Uint8Array.of(0xFF, 0xD9)); break; }   // EOI; anything after it is dropped
      if (m === 0x00 || m === 0x01 || m === 0xD8 || (m >= 0xD0 && m <= 0xD7)) bad("stray marker " + m.toString(16));
      if (i + 2 > b.length) bad("truncated segment");
      const len = (b[i] << 8) | b[i + 1];
      if (len < 2 || i + len > b.length) bad("segment length");
      const start = i - 2, end = i + len, body = b.subarray(i + 2, end);
      let take;
      if (m === 0xE0) take = body.length >= 5 && (startsWith(body, [0x4A, 0x46, 0x49, 0x46, 0x00]) || startsWith(body, [0x4A, 0x46, 0x58, 0x58, 0x00]));
      else if (m === 0xE2) take = body.length > ICC_ID.length && startsWith(body, ICC_ID);
      else if ((m >= 0xE1 && m <= 0xEF) || m === 0xFE) take = false;          // Exif, XMP, other APPn, COM
      else if (m === 0xDB || m === 0xC4 || m === 0xDD) take = true;           // DQT, DHT, DRI
      else if (isSOF(m)) { if (sawSOF) bad("second SOF"); sawSOF = true; take = true; }
      else if (m === 0xDA) take = true;
      else bad("unexpected marker " + m.toString(16));
      if (take) keep.push(b.subarray(start, end));
      i = end;
      if (m === 0xDA) {
        if (!sawSOF) bad("SOS before SOF");
        sawSOS = true;
        // entropy-coded data: runs until a marker other than stuffing or RSTn
        const from = i;
        while (i < b.length) {
          if (b[i] !== 0xFF) { i++; continue; }
          const n = b[i + 1];
          if (n === 0x00 || (n >= 0xD0 && n <= 0xD7)) { i += 2; continue; }
          if (n === 0xFF) { i++; continue; }
          break;
        }
        if (i >= b.length) bad("no EOI");
        keep.push(b.subarray(from, i));
      }
    }
    if (!sawSOS) bad("no image data");
    let n = 0;
    for (const k of keep) n += k.length;
    const out = new Uint8Array(n);
    let o = 0;
    for (const k of keep) { out.set(k, o); o += k.length; }
    return out;
  }

  // ---------- decoding ----------
  async function decodeBitmap(file) {
    if (typeof createImageBitmap !== "function") return null;
    try { return await createImageBitmap(file, { imageOrientation: "from-image" }); } catch (_e) { /* try without options */ }
    try { return await createImageBitmap(file); } catch (_e) { return null; }
  }
  // Main thread only: an <img> decodes everything Safari can show (HEIC
  // included) and applies EXIF orientation by default.
  async function decodeImg(file) {
    if (typeof document === "undefined") return null;
    const url = URL.createObjectURL(file);
    try {
      const img = new Image();
      img.src = url;
      await img.decode();
      return img;
    } catch (_e) { return null; } finally { URL.revokeObjectURL(url); }
  }
  function canvas(w, h) {
    if (typeof OffscreenCanvas === "function") return new OffscreenCanvas(w, h);
    const c = document.createElement("canvas");
    c.width = w; c.height = h;
    return c;
  }
  function toBlob(c, type, q) {
    if (c.convertToBlob) return c.convertToBlob({ type, quality: q });
    return new Promise((res, rej) => c.toBlob((b) => (b ? res(b) : rej(new Error("encode"))), type, q));
  }
  const fit = (w, h, max) => { const s = Math.min(1, max / Math.max(w, h)); return [Math.max(1, Math.round(w * s)), Math.max(1, Math.round(h * s))]; };

  async function thumbOf(src, w, h) {
    for (const edge of THUMB_EDGES) {
      const [tw, th] = fit(w, h, edge);
      const c = canvas(tw, th);
      const ctx = c.getContext("2d");
      ctx.fillStyle = "#808080";
      ctx.fillRect(0, 0, tw, th);
      ctx.drawImage(src, 0, 0, tw, th);
      for (const q of THUMB_QUALITIES) {
        let b;
        try { b = stripJpegMetadata(new Uint8Array(await (await toBlob(c, "image/jpeg", q)).arrayBuffer())); } catch (_e) { return null; }
        if (b.length <= THUMB_MAX_BYTES && sniff(b) === "image/jpeg" && !jpegMetadata(b)) return b;
      }
    }
    return null;
  }

  // The whole photo pipeline: decode -> redraw -> JPEG, plus a thumbnail.
  // opts: { maxEdge, thumb (bool), allowImg (main thread fallback) }.
  // Returns { blob (image/jpeg), width, height, thumb (Uint8Array|null) }.
  const photoFail = (code) => new PrepError("This photo can't be sent: Orbit couldn't open it on this phone (" + code + ").", code);
  async function preparePhoto(file, opts) {
    opts = opts || {};
    const maxEdge = opts.maxEdge || PHOTO_MAX_EDGE;
    let src = await decodeBitmap(file);
    let w, h;
    if (src) { w = src.width; h = src.height; }
    else if (opts.allowImg) {
      src = await decodeImg(file);
      if (src) { w = src.naturalWidth; h = src.naturalHeight; }
    }
    if (!src || !w || !h) throw photoFail("decode");
    if (w * h > 120 * 1000 * 1000) throw new PrepError("This photo is too large to send.", "pixels");
    const [ow, oh] = fit(w, h, maxEdge);
    let c;
    try {
      c = canvas(ow, oh);
      const ctx = c.getContext("2d");
      ctx.fillStyle = "#ffffff";          // JPEG has no transparency: white like media.py
      ctx.fillRect(0, 0, ow, oh);
      ctx.drawImage(src, 0, 0, ow, oh);
    } catch (_e) { throw photoFail("canvas"); }
    let encoded;
    try { encoded = new Uint8Array(await (await toBlob(c, "image/jpeg", PHOTO_QUALITY)).arrayBuffer()); }
    catch (_e) { throw photoFail("encode"); }
    if (sniff(encoded) !== "image/jpeg") throw photoFail("encode");
    // strip what the encoder added (Safari: APP1 Exif), then the final check
    // runs on exactly the bytes that are sent
    let clean;
    try { clean = stripJpegMetadata(encoded); } catch (_e) { throw photoFail("verify"); }
    if (sniff(clean) !== "image/jpeg" || jpegMetadata(clean)) throw photoFail("verify");
    const thumb = opts.thumb === false ? null : await thumbOf(src, ow, oh);
    if (src.close) src.close();
    return { blob: new Blob([clean], { type: "image/jpeg" }), width: ow, height: oh, thumb };
  }

  const api = { sniff, inlineAs, jpegMetadata, stripJpegMetadata, preparePhoto, thumbOf, PrepError, PHOTO_MAX_EDGE, THUMB_MAX_BYTES };
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.OrbitMedia = api;
})(typeof self !== "undefined" ? self : globalThis);
