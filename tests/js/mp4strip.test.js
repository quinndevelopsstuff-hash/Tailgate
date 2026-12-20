// Phase E3: the phone-side MP4/MOV metadata stripper.
// Fixtures in tests/js/fixtures were made with ffmpeg (see the README's test
// plan): location/creator tags in udta, Apple's mdta keys
// (com.apple.quicktime.location.ISO6709) in moov/meta, moov before and after
// mdat, and an extra timecode track.
// Run from the repo root:  node --test tests/js/mp4strip.test.js
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { execFileSync } = require("node:child_process");
const M = require("../../tailgate/static/js/mp4strip.js");

const FIX = path.join(__dirname, "fixtures");
const load = (name) => new Uint8Array(fs.readFileSync(path.join(FIX, name)));
const blobOf = (bytes) => new Blob([bytes]);
const bytesOf = async (blob) => new Uint8Array(await blob.arrayBuffer());
const has = (bytes, s) => Buffer.from(bytes).includes(Buffer.from(s, "latin1"));
const u32 = (b, o) => ((b[o] << 24) >>> 0) + (b[o + 1] << 16) + (b[o + 2] << 8) + b[o + 3];

// every kept track's samples, read through its own chunk offsets
function samples(info, bytes) {
  const out = {};
  for (const trak of info.traks) {
    const h = find(trak, ["mdia", "hdlr"]);
    const handler = Buffer.from(h.payload.subarray(8, 12)).toString("latin1");
    const stbl = find(trak, ["mdia", "minf", "stbl"]);
    const stco = stbl.kids.find((k) => k.type === "stco");
    const stsz = stbl.kids.find((k) => k.type === "stsz");
    const stsc = stbl.kids.find((k) => k.type === "stsc");
    const offs = []; for (let i = 0; i < u32(stco.payload, 4); i++) offs.push(u32(stco.payload, 8 + i * 4));
    const runs = []; for (let i = 0; i < u32(stsc.payload, 4); i++) runs.push([u32(stsc.payload, 8 + i * 12), u32(stsc.payload, 12 + i * 12)]);
    const uniform = u32(stsz.payload, 4), count = u32(stsz.payload, 8);
    const size = (i) => uniform || u32(stsz.payload, 12 + i * 4);
    let s = 0;
    const parts = [];
    offs.forEach((off, c) => {
      let per = 0; for (const [f, n] of runs) if (f <= c + 1) per = n;
      let o = off;
      for (let k = 0; k < per && s < count; k++, s++) { parts.push(Buffer.from(bytes.subarray(o, o + size(s)))); o += size(s); }
    });
    out[handler] = Buffer.concat(parts);
  }
  return out;
}
const find = (n, p) => p.reduce((x, t) => x && (x.kids || []).find((k) => k.type === t), n);
function ffprobeDuration(bytes) {
  try {
    const f = path.join(require("node:os").tmpdir(), "orbit-strip-" + process.pid + ".bin");
    fs.writeFileSync(f, bytes);
    const out = execFileSync("ffprobe", ["-v", "error", "-show_entries", "format=duration:stream=codec_type", "-of", "json", f]).toString();
    fs.unlinkSync(f);
    return JSON.parse(out);
  } catch (_e) { return null; }   // ffprobe isn't installed: the structural checks still ran
}

const CASES = ["loc_end.mp4", "loc_faststart.mp4", "loc_end.mov", "apple_keys.mov", "timecode.mov"];

test("metadata is removed, offsets are fixed, duration and tracks are unchanged", async () => {
  for (const name of CASES) {
    const input = load(name);
    const before = await M.inspect(blobOf(input));
    const r = await M.stripVideo(blobOf(input));
    const out = await bytesOf(r.blob);
    const after = await M.inspect(blobOf(out));
    // only ftyp / moov / mdat at the top
    assert.deepEqual([...new Set(after.top.map((b) => b.type))].sort(), name.includes("faststart") || name === "apple_keys.mov" ? ["ftyp", "mdat", "moov"] : ["ftyp", "mdat", "moov"], name);
    // no udta / meta anywhere, no location strings, no creator tags
    const types = [];
    (function walk(n) { types.push(n.type); (n.kids || []).forEach(walk); })(after.moov);
    for (const t of ["udta", "meta", "uuid", "keys", "ilst"]) assert.ok(!types.includes(t), name + ": " + t + " left");
    for (const s of ["ISO6709", "com.apple.quicktime", "37.7749", "iPhone", "AppleTest", "\u00A9xyz"]) {
      assert.ok(!has(after.moovBytes, s), name + ": '" + s + "' left in moov");
      assert.ok(!has(out, s), name + ": '" + s + "' left in the file");
    }
    // duration unchanged
    assert.equal(after.info.duration, before.info.duration, name + " duration");
    assert.equal(after.info.timescale, before.info.timescale, name + " timescale");
    assert.equal(r.duration_ms, 1000, name + " duration_ms");
    // the audio and video tracks are still there, with byte-identical samples
    assert.deepEqual(after.handlers.slice().sort(), ["soun", "vide"], name + " tracks");
    const s0 = samples(before, input), s1 = samples(after, out);
    for (const h of ["vide", "soun"]) assert.ok(s0[h].length > 0 && s0[h].equals(s1[h]), name + ": " + h + " samples moved correctly");
    assert.equal(r.width, 64, name + " width");
    assert.equal(r.height, 48, name + " height");
    // creation times zeroed
    const mvhd = after.moov.kids.find((k) => k.type === "mvhd");
    assert.equal(u32(mvhd.payload, 4), 0, name + " creation time zeroed");
    // a real player still reads it (when ffprobe is installed)
    const probe = ffprobeDuration(out);
    if (probe) {
      assert.ok(Math.abs(parseFloat(probe.format.duration) - 1) < 0.1, name + " ffprobe duration " + probe.format.duration);
      assert.deepEqual(probe.streams.map((s) => s.codec_type).sort(), ["audio", "video"], name + " ffprobe streams");
    }
    assert.equal(r.mime, name.endsWith(".mov") ? "video/quicktime" : "video/mp4");
  }
});

test("moov before mdat: chunk offsets are rewritten (they shrink with the moov)", async () => {
  const input = load("apple_keys.mov");
  const before = await M.inspect(blobOf(input));
  const r = await M.stripVideo(blobOf(input));
  const after = await M.inspect(r.blob);
  const mdat0 = before.mdats[0].start, mdat1 = after.mdats[0].start;
  assert.ok(mdat1 < mdat0, "mdat moved up: " + mdat0 + " -> " + mdat1);
  const firstOff = (info) => { const s = find(info.traks[0], ["mdia", "minf", "stbl"]).kids.find((k) => k.type === "stco"); return u32(s.payload, 8); };
  assert.equal(firstOff(before) - mdat0, firstOff(after) - mdat1, "the offset moved with its mdat");
});

test("a dropped timecode track's samples are zeroed in mdat", async () => {
  const input = load("timecode.mov");
  const before = await M.inspect(blobOf(input));
  const tmcd = samples(before, input).tmcd;
  assert.ok(tmcd && tmcd.length > 0 && tmcd.some((b) => b !== 0));
  const r = await M.stripVideo(blobOf(input));
  assert.equal(r.removedTracks, 1);
  assert.equal(r.zeroedBytes, tmcd.length);
  const out = Buffer.from(await bytesOf(r.blob));
  assert.ok(!out.includes(tmcd), "timecode bytes gone");
});

async function refuses(bytes, label) {
  await assert.rejects(M.stripVideo(blobOf(bytes)), (e) => e instanceof M.StripError && /couldn.t safely remove its location and device details \([ -~]+\)\.$/.test(e.userMessage), label);
}
function setU32(b, o, v) { b[o] = v >>> 24; b[o + 1] = (v >>> 16) & 255; b[o + 2] = (v >>> 8) & 255; b[o + 3] = v & 255; }
function topBox(bytes, type) {
  for (let i = 0; i < bytes.length;) { const n = u32(bytes, i); if (Buffer.from(bytes.subarray(i + 4, i + 8)).toString("latin1") === type) return [i, n]; i += n; }
  return null;
}

test("malformed or unsupported videos are refused, never passed through", async () => {
  const good = load("loc_end.mp4");
  await refuses(good.slice(0, good.length - 100), "truncated in the moov");
  await refuses(good.slice(0, 3000), "truncated in the mdat (no moov)");
  const badSize = good.slice(); const [mo] = topBox(badSize, "moov"); setU32(badSize, mo, 0x7fffffff);
  await refuses(badSize, "moov size past the end of the file");
  await refuses(new Uint8Array([0, 0, 0, 8, 0x66, 0x74, 0x79, 0x70]), "ftyp only");
  await refuses(new TextEncoder().encode("this is not a video at all, just some text bytes"), "not a box structure");
  // a fragment box we don't handle
  const frag = new Uint8Array(good.length + 16); frag.set(good); setU32(frag, good.length, 16); frag.set(Buffer.from("moofxxxxxxxx", "latin1"), good.length + 4);
  await refuses(frag, "fragmented (moof)");
  // a chunk offset pointing outside every mdat
  const off = good.slice();
  const i = Buffer.from(off).indexOf("stco");
  setU32(off, i + 12, off.length + 1000);   // first entry
  await refuses(off, "chunk offset outside mdat");
  // two moov boxes
  const [ms, ml] = topBox(good, "moov");
  const two = new Uint8Array(good.length + ml); two.set(good); two.set(good.subarray(ms, ms + ml), good.length);
  await refuses(two, "two moovs");
  // no video track (audio only)
  const audioOnly = good.slice();
  const v = Buffer.from(audioOnly).indexOf("vide");
  audioOnly.set(Buffer.from("text", "latin1"), v);
  await refuses(audioOnly, "no video track");
});
