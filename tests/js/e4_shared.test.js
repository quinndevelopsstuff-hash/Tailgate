// Phase E4: the audience picker's rules, encrypted stories/files round trips,
// Files-tab preview gating and the "What's new" logic.
// Run from the repo root:  node --test tests/js/e4_shared.test.js
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const E = require("../../tailgate/static/js/e2ee.js");
const C = require("../../tailgate/static/js/sharedcore.js");
const { v3Device, keysOf } = require("./v3_helpers.js");

function memStore() {
  const m = new Map();
  return { getItem: (k) => (m.has(k) ? m.get(k) : null), setItem: (k, v) => m.set(k, String(v)), raw: m };
}
const people = [{ uid: "uBob", name: "Bob" }, { uid: "uCarol", name: "Carol" }, { uid: "uDan", name: "Dan" }];

// ---------- the picker ----------
test("the picker starts empty the first time and Post needs a choice", () => {
  const st = memStore();
  const sel = C.initialSelection(people, C.recall(st));
  assert.equal(sel.size, 0, "nothing preselected the first time");
  assert.equal(C.whyNot(sel, 50), "none", "Post is disabled with nobody picked");
  sel.add("uBob");
  assert.equal(C.whyNot(sel, 50), null);
  assert.equal(C.whyNot(new Set(["a", "b", "c"]), 2), "too_many", "at most `max` people");
});

test("the last audience is remembered (uids only) and preselected next time", () => {
  const st = memStore();
  C.remember(st, ["uBob", "uDan", "uBob"]);
  assert.deepEqual(JSON.parse(st.raw.get(C.AUDIENCE_KEY)), ["uBob", "uDan"], "uids only, no names, no duplicates");
  const sel = C.initialSelection(people, C.recall(st));
  assert.deepEqual([...sel].sort(), ["uBob", "uDan"]);
  // someone no longer offered (blocked, removed) isn't preselected
  const sel2 = C.initialSelection(people.filter((p) => p.uid !== "uDan"), C.recall(st));
  assert.deepEqual([...sel2], ["uBob"]);
  // junk in storage is ignored
  st.setItem(C.AUDIENCE_KEY, "{not json");
  assert.deepEqual(C.recall(st), []);
  st.setItem(C.AUDIENCE_KEY, JSON.stringify(["ok_1", 5, "<b>", null]));
  assert.deepEqual(C.recall(st), ["ok_1"]);
});

test("Everyone ticks everyone currently listed (an explicit list)", () => {
  const sel = C.everyone(people);
  assert.deepEqual([...sel].sort(), ["uBob", "uCarol", "uDan"]);
  assert.equal(C.whyNot(sel, 50), null);
});

// ---------- previews ----------
const JPEG = [0xFF, 0xD8, 0xFF, 0xE0, 0, 0x10, 0x4A, 0x46, 0x49, 0x46, 0, 1];
const PNG = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0x0D];
const GIF = [0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 1, 0, 1, 0, 0, 0];
const WEBP = [0x52, 0x49, 0x46, 0x46, 4, 0, 0, 0, 0x57, 0x45, 0x42, 0x50];
const SVG = [...Buffer.from("<svg xmlns='http://www.w3.org/2000/svg'>")];
const HTML = [...Buffer.from("<!doctype html><script>")];

test("Files previews only for bytes that really are JPEG/PNG/GIF/WebP", () => {
  assert.equal(C.previewMime(Uint8Array.from(JPEG)), "image/jpeg");
  assert.equal(C.previewMime(Uint8Array.from(PNG)), "image/png");
  assert.equal(C.previewMime(Uint8Array.from(GIF)), "image/gif");
  assert.equal(C.previewMime(Uint8Array.from(WEBP)), "image/webp");
  for (const bad of [SVG, HTML, [0xFF, 0xD8], [], PNG.slice(0, 8)]) {
    assert.equal(C.previewMime(Uint8Array.from(bad)), null, "no preview for " + Buffer.from(bad).toString("hex"));
  }
  // the sender's claimed type only decides whether to try
  assert.equal(C.mayPreview({ mime: "image/png", size: 1000 }), true);
  assert.equal(C.mayPreview({ mime: "image/svg+xml", size: 1000 }), false);
  assert.equal(C.mayPreview({ mime: "text/html", size: 1000 }), false);
  assert.equal(C.mayPreview({ mime: "image/jpeg", size: C.PREVIEW_MAX + 1 }), false, "too big to preview");
  assert.equal(C.mayPreview({ mime: "image/jpeg", size: 0 }), false);
});

// ---------- What's new ----------
test("an unseen version shows the dot and NEW pills; opening clears them", () => {
  const st = memStore();
  assert.equal(C.lastSeen(st), 0);
  assert.equal(C.hasUnseen(5, C.lastSeen(st)), true, "dot on a fresh device");
  assert.deepEqual([5, 4, 3].filter((v) => C.isNew(v, C.lastSeen(st))), [5, 4, 3]);
  C.markSeen(st, 5);   // opening What's new
  assert.equal(C.hasUnseen(5, C.lastSeen(st)), false);
  assert.deepEqual([5, 4].filter((v) => C.isNew(v, C.lastSeen(st))), []);
  // a release later: only the new one
  assert.equal(C.hasUnseen(6, C.lastSeen(st)), true);
  assert.deepEqual([6, 5, 4].filter((v) => C.isNew(v, C.lastSeen(st))), [6]);
  st.setItem(C.SEEN_KEY, "junk");
  assert.equal(C.lastSeen(st), 0);
  assert.equal(C.hasUnseen(undefined, 0), false);
});

// ---------- round trips ----------
async function encryptBytes(bytes, att) {
  const secret = E.newAttachmentSecret();
  const chunks = [];
  await E.encryptBlob(new Blob([bytes]), att, secret, async (i, ct) => { chunks[i] = ct; });
  return { secret, chunks };
}
async function decryptBytes(p, chunks) {
  const parts = [];
  await E.decryptChunks({ att_id: p.att_id, key: p.key, nonce: p.nonce, chunks: p.chunks, size: p.size },
    async (i) => chunks[i], async (i, pt) => { parts[i] = pt; });
  return Buffer.concat(parts.map((x) => Buffer.from(x)));
}
const L = { storyMax: 50 * 1024 * 1024, fileMax: 2 * 1024 * 1024 * 1024, storyVideoMs: 15000 };

test("story round trip: poster encrypts to the audience, a member decrypts, others can't", async () => {
  const poster = await v3Device(), bob = await v3Device(), outsider = await v3Device();
  const att = "StoryUpload01234567890";
  const bytes = Uint8Array.from([...JPEG, ...new Array(3000).fill(7)]);
  const { secret, chunks } = await encryptBytes(bytes, att);
  const plain = { kind: "story", type: "photo", att_id: att, key: E.b64e(secret.key), nonce: E.b64e(secret.nonce),
    chunks: E.chunkCount(bytes.length), size: bytes.length, mime: "image/jpeg", width: 1080, height: 1920,
    duration_ms: null, thumb: null };
  const env = await E.encryptV3("story", { att }, poster.sender, [poster.rcpt, bob.rcpt], plain, { limits: L });
  const expect = { scope: "story", att, limits: L };
  const r = await E.openEnvelope(env, expect, bob.me, keysOf(poster), new Map(), 1);
  assert.equal(r.ok, true, r.reason);
  assert.deepEqual(r.plain, plain);
  assert.ok(Buffer.from(bytes).equals(await decryptBytes(r.plain, chunks)));
  // the poster's own other devices read it too
  assert.equal((await E.openEnvelope(env, expect, poster.me, keysOf(poster), new Map(), 1)).ok, true);
  // not addressed to this device
  assert.equal((await E.openEnvelope(env, expect, outsider.me, keysOf(poster), new Map(), 1)).reason, "not_for_this_device");
  // bound to its upload and its scope
  assert.equal((await E.openEnvelope(env, Object.assign({}, expect, { att: "SomeOtherUpload0123456" }), bob.me, keysOf(poster), new Map(), 1)).ok, false);
  assert.equal((await E.openEnvelope(env, { scope: "file", att, limits: L }, bob.me, keysOf(poster), new Map(), 1)).ok, false);
  // a different signer: refused
  assert.equal((await E.openEnvelope(env, expect, bob.me, keysOf(outsider), new Map(), 1)).ok, false);
  // the envelope must name the same upload as the plaintext
  await assert.rejects(E.encryptV3("story", { att: "SomeOtherUpload0123456" }, poster.sender, [bob.rcpt], plain, { limits: L }));
  // a video longer than the limit can't even be sealed
  const long = Object.assign({}, plain, { type: "video", mime: "video/mp4", duration_ms: 15251, width: null, height: null });
  await assert.rejects(E.encryptV3("story", { att }, poster.sender, [bob.rcpt], long, { limits: L }));
  const ok = Object.assign({}, long, { duration_ms: 15200 });
  await E.encryptV3("story", { att }, poster.sender, [bob.rcpt], ok, { limits: L });
});

test("file round trip: the name, type and bytes come back exactly", async () => {
  const poster = await v3Device(), bob = await v3Device();
  const att = "FileUpload0123456789AB";
  const bytes = new Uint8Array(E.ATT_CHUNK + 4321);
  for (let i = 0; i < bytes.length; i += 65536) crypto.getRandomValues(bytes.subarray(i, Math.min(bytes.length, i + 65536)));
  const { secret, chunks } = await encryptBytes(bytes, att);
  const plain = { kind: "file", att_id: att, key: E.b64e(secret.key), nonce: E.b64e(secret.nonce),
    chunks: E.chunkCount(bytes.length), size: bytes.length, mime: "application/pdf", name: "Trip plan.pdf" };
  const env = await E.encryptV3("file", { att }, poster.sender, [poster.rcpt, bob.rcpt], plain, { limits: L });
  const r = await E.openEnvelope(env, { scope: "file", att, limits: L }, bob.me, keysOf(poster), new Map(), 1);
  assert.equal(r.ok, true, r.reason);
  assert.equal(r.plain.name, "Trip plan.pdf");
  assert.equal(r.plain.chunks, 2);
  assert.ok(Buffer.from(bytes).equals(await decryptBytes(r.plain, chunks)));
  // names with path separators or control characters aren't valid
  for (const name of ["../etc/passwd", "a\u0000b", ""]) {
    await assert.rejects(E.encryptV3("file", { att }, poster.sender, [bob.rcpt], Object.assign({}, plain, { name }), { limits: L }), undefined, name);
  }
});
