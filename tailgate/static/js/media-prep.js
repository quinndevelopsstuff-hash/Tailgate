// Orbit phone-side media preparation (Phase E3). The server can't see chat
// attachments any more, so the phone does what media.py used to do, BEFORE
// encrypting:
//   * photos are decoded (EXIF orientation applied) and redrawn on a canvas
//     at most 2560 px on the long edge, then exported as JPEG: a canvas has
//     no EXIF, GPS or camera details to export, and the result is checked
//     for an EXIF segment anyway. HEIC from the camera decodes like any image.
//   * a tiny JPEG thumbnail (at most 4 KB) for the bubble.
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
        const b = new Uint8Array(await (await toBlob(c, "image/jpeg", q)).arrayBuffer());
        if (b.length <= THUMB_MAX_BYTES && !jpegMetadata(b)) return b;
      }
    }
    return null;
  }

  // The whole photo pipeline: decode -> redraw -> JPEG, plus a thumbnail.
  // opts: { maxEdge, thumb (bool), allowImg (main thread fallback) }.
  // Returns { blob (image/jpeg), width, height, thumb (Uint8Array|null) }.
  const DECODE_FAIL = "This photo can't be sent: Orbit couldn't open it on this phone.";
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
    if (!src || !w || !h) throw new PrepError(DECODE_FAIL, "decode");
    if (w * h > 120 * 1000 * 1000) throw new PrepError("This photo is too large to send.", "pixels");
    const [ow, oh] = fit(w, h, maxEdge);
    const c = canvas(ow, oh);
    const ctx = c.getContext("2d");
    ctx.fillStyle = "#ffffff";          // JPEG has no transparency: white like media.py
    ctx.fillRect(0, 0, ow, oh);
    ctx.drawImage(src, 0, 0, ow, oh);
    const blob = await toBlob(c, "image/jpeg", PHOTO_QUALITY);
    const head = new Uint8Array(await blob.slice(0, 64 * 1024).arrayBuffer());
    if (sniff(head) !== "image/jpeg" || jpegMetadata(head)) throw new PrepError(DECODE_FAIL, "verify");
    const thumb = opts.thumb === false ? null : await thumbOf(src, ow, oh);
    if (src.close) src.close();
    return { blob: new Blob([blob], { type: "image/jpeg" }), width: ow, height: oh, thumb };
  }

  const api = { sniff, inlineAs, jpegMetadata, preparePhoto, thumbOf, PrepError, PHOTO_MAX_EDGE, THUMB_MAX_BYTES };
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.OrbitMedia = api;
})(typeof self !== "undefined" ? self : globalThis);
