// Test helper: builds JPEGs with the metadata segments real encoders write,
// around the image data of tests/js/fixtures/photo_gps.jpg (a real,
// decodable baseline JPEG). Used by jpegstrip.test.js and photo.test.js.
"use strict";
const fs = require("node:fs");
const path = require("node:path");

const PHOTO = new Uint8Array(fs.readFileSync(path.join(__dirname, "fixtures/photo_gps.jpg")));
const ICC = new Uint8Array(fs.readFileSync(path.join(__dirname, "fixtures/srgb.icc")));   // a real sRGB profile (Pillow)
const enc = new TextEncoder();

const cat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};
const seg = (marker, body) => cat(Uint8Array.of(0xFF, marker, (body.length + 2) >> 8, (body.length + 2) & 0xFF), body);

// The fixture's segments up to SOS, and SOS + scan data + EOI.
function parse(b) {
  const segs = [];
  let i = 2;
  for (;;) {
    const m = b[i + 1], len = (b[i + 2] << 8) | b[i + 3];
    if (m === 0xDA) return { segs, scan: b.subarray(i) };
    segs.push({ m, bytes: b.subarray(i, i + 2 + len) });
    i += 2 + len;
  }
}
const FIX = parse(PHOTO);
const tables = () => FIX.segs.filter((s) => s.m === 0xDB || s.m === 0xC4 || s.m === 0xC0).map((s) => s.bytes);

// APP1 the way Safari's canvas encoder (ImageIO) writes it: a big-endian
// TIFF with IFD0 pointing at an Exif IFD holding ColorSpace and the pixel
// dimensions.
function safariExif(w, h) {
  const t = [];
  const u16 = (v) => t.push(v >> 8, v & 0xFF);
  const u32 = (v) => t.push((v >>> 24) & 0xFF, (v >>> 16) & 0xFF, (v >>> 8) & 0xFF, v & 0xFF);
  t.push(0x4D, 0x4D); u16(42); u32(8);                     // "MM", 42, IFD0 at 8
  u16(1); u16(0x8769); u16(4); u32(1); u32(26); u32(0);    // ExifIFD pointer -> 26
  u16(3);                                                  // Exif IFD: 3 entries
  u16(0xA001); u16(3); u32(1); u16(1); u16(0);             // ColorSpace = sRGB
  u16(0xA002); u16(4); u32(1); u32(w);                     // PixelXDimension
  u16(0xA003); u16(4); u32(1); u32(h);                     // PixelYDimension
  u32(0);
  return seg(0xE1, cat(enc.encode("Exif\0\0"), Uint8Array.from(t)));
}
const xmp = () => seg(0xE1, enc.encode('http://ns.adobe.com/xap/1.0/\0<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF><rdf:Description exif:GPSLatitude="51,30.0N"/></rdf:RDF></x:xmpmeta>'));
const icc = () => seg(0xE2, cat(enc.encode("ICC_PROFILE\0"), Uint8Array.of(1, 1), ICC));
const com = () => seg(0xFE, enc.encode("taken at 51.5N 0.1W"));
const jfif = () => FIX.segs.find((s) => s.m === 0xE0).bytes;

// SOI, JFIF, Safari Exif, ICC, COM, XMP, tables, scan + EOI
function messyJpeg() {
  return cat(Uint8Array.of(0xFF, 0xD8), jfif(), safariExif(3000, 1000), icc(), com(), xmp(), ...tables(), FIX.scan);
}
// Insert one APP1 Exif segment right after SOI of any JPEG (what Safari's
// encoder output looks like).
function withSafariExif(jpeg, w, h) {
  return cat(jpeg.subarray(0, 2), safariExif(w || 1, h || 1), jpeg.subarray(2));
}

module.exports = { PHOTO, ICC, FIX, cat, seg, safariExif, xmp, icc, com, jfif, tables, messyJpeg, withSafariExif };
