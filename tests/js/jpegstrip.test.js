// JPEG metadata stripping (media-prep.js stripJpegMetadata), the same file
// the app runs. Decoding the stripped output in a real browser is in
// photo.test.js. Run from the repo root:  node --test tests/js/jpegstrip.test.js
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const M = require("../../tailgate/static/js/media-prep.js");
const J = require("./jpeg_build.js");

// marker list up to SOS
function markers(b) {
  const out = [];
  let i = 2;
  while (i < b.length) {
    const m = b[i + 1];
    out.push(m);
    if (m === 0xDA) break;
    i += 2 + ((b[i + 2] << 8) | b[i + 3]);
  }
  return out;
}
const has = (hay, needle) => Buffer.from(hay).includes(Buffer.from(needle));

test("Safari-style Exif, ICC, COM and XMP: only the ICC profile and image data survive", () => {
  const input = J.messyJpeg();
  assert.equal(M.jpegMetadata(input), true, "the input really carries metadata");
  const out = M.stripJpegMetadata(input);
  assert.deepEqual(markers(out), [0xE0, 0xE2, 0xDB, 0xDB, 0xC0, 0xC4, 0xC4, 0xC4, 0xC4, 0xDA]);
  assert.equal(M.jpegMetadata(out), false);
  assert.equal(M.sniff(out), "image/jpeg");
  // no APP1 or COM anywhere in the headers, nothing from them left
  assert.ok(!markers(out).includes(0xE1) && !markers(out).includes(0xFE));
  for (const s of ["Exif", "xmpmeta", "GPSLatitude", "51.5N"]) assert.ok(!has(out, s), s);
  // the ICC profile is kept byte for byte, and so is the image data
  assert.ok(has(out, J.icc()));
  assert.ok(has(out, J.ICC));
  assert.deepEqual(out.subarray(out.length - J.FIX.scan.length), J.FIX.scan);
  assert.deepEqual(out.subarray(out.length - 2), Uint8Array.of(0xFF, 0xD9));
  // stripping is idempotent
  assert.deepEqual(M.stripJpegMetadata(out), out);
});

test("the fixture's own camera Exif (GPS, make/model) is dropped too", () => {
  const out = M.stripJpegMetadata(J.PHOTO);
  assert.equal(M.jpegMetadata(J.PHOTO), true);
  assert.equal(M.jpegMetadata(out), false);
  assert.ok(!has(out, "iPhone Test") && !has(out, "Exif"));
});

test("other APPn, non-ICC APP2 (MPF), non-JFIF APP0, fill bytes and data after EOI", () => {
  const enc = new TextEncoder();
  const input = J.cat(Uint8Array.of(0xFF, 0xD8), J.jfif(),
    J.seg(0xE0, enc.encode("AVI1\0junk")),                 // APP0 that isn't JFIF
    J.seg(0xE2, enc.encode("MPF\0\0\0\0\0")),             // APP2 that isn't ICC
    J.seg(0xED, enc.encode("Photoshop 3.0\0")), J.seg(0xEE, enc.encode("Adobe\0")),
    Uint8Array.of(0xFF, 0xFF),                              // fill bytes before a marker
    ...J.tables(), J.FIX.scan, enc.encode("appended second image / trailer"));
  const out = M.stripJpegMetadata(input);
  assert.deepEqual(markers(out), [0xE0, 0xDB, 0xDB, 0xC0, 0xC4, 0xC4, 0xC4, 0xC4, 0xDA]);
  assert.deepEqual(out.subarray(out.length - 2), Uint8Array.of(0xFF, 0xD9), "nothing after EOI");
  assert.ok(!has(out, "AVI1") && !has(out, "MPF") && !has(out, "Photoshop") && !has(out, "trailer"));
});

test("malformed structure throws instead of passing bytes through", () => {
  const good = J.messyJpeg();
  const bad = {
    "segment length past the end": () => { const b = good.slice(); b[4] = 0xFF; b[5] = 0xFF; return b; },
    "segment length below 2": () => { const b = good.slice(); b[4] = 0; b[5] = 1; return b; },
    "no SOI": () => good.slice(2),
    "not a marker where one belongs": () => { const b = good.slice(); b[2] = 0x12; return b; },
    "truncated (no EOI)": () => good.slice(0, good.length - 2000),
    "cut inside the headers": () => good.slice(0, 40),
    "SOS before SOF": () => J.cat(Uint8Array.of(0xFF, 0xD8), J.jfif(), J.FIX.scan),
    "two SOFs": () => J.cat(Uint8Array.of(0xFF, 0xD8), ...J.tables(), J.tables()[2], J.FIX.scan),
    "unknown marker": () => J.cat(Uint8Array.of(0xFF, 0xD8), J.seg(0xF7, Uint8Array.of(1, 2)), ...J.tables(), J.FIX.scan),
    "RST before the scan": () => J.cat(Uint8Array.of(0xFF, 0xD8, 0xFF, 0xD0), ...J.tables(), J.FIX.scan),
    "empty": () => new Uint8Array(0),
  };
  for (const [name, make] of Object.entries(bad)) {
    assert.throws(() => M.stripJpegMetadata(make()), (e) => e instanceof M.PrepError && /^jpeg: /.test(e.message), name);
  }
});
