// Phase E3: chunked attachment encryption and the "attachment" plaintext kind.
// Run from the repo root:  node --test tests/js/e3_attach.test.js
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const E = require("../../tailgate/static/js/e2ee.js");

const MiB = E.ATT_CHUNK;
const ATT = "AttachmentId0123456789";   // 22 characters
const ATT2 = "OtherAttachment9876543";
const rand = (n) => { const b = new Uint8Array(n); for (let i = 0; i < n; i += 65536) crypto.getRandomValues(b.subarray(i, Math.min(n, i + 65536))); return b; };
const meta = (attId, secret, size) => ({ att_id: attId, key: E.b64e(secret.key), nonce: E.b64e(secret.nonce), chunks: E.chunkCount(size), size });

async function encrypt(bytes, attId, secret) {
  const chunks = [];
  await E.encryptBlob(new Blob([bytes]), attId, secret, async (i, ct) => { chunks[i] = ct; });
  return chunks;
}
async function decrypt(m, chunks) {
  const parts = [];
  await E.decryptChunks(m, async (i) => chunks[i], async (i, pt) => { parts[i] = pt; });
  return Buffer.concat(parts.map((p) => Buffer.from(p)));
}

test("round trip across sizes: 0, 1, exactly 1 MiB, 1 MiB + 1, multi-MiB", async () => {
  for (const size of [0, 1, 17, MiB - 1, MiB, MiB + 1, 3 * MiB + 12345]) {
    const bytes = rand(size), secret = E.newAttachmentSecret();
    const chunks = await encrypt(bytes, ATT, secret);
    assert.equal(chunks.length, E.chunkCount(size), "chunk count for " + size);
    const total = chunks.reduce((n, c) => n + c.length, 0);
    assert.equal(total, E.ciphertextSize(size), "ciphertext = plaintext + 16 per chunk for " + size);
    assert.equal(total, size + 16 * chunks.length);
    for (let i = 0; i < chunks.length; i++) {
      const [a, b] = E.ctRange(i, total);
      assert.equal(b - a, chunks[i].length, "ctRange matches chunk " + i);
    }
    const back = await decrypt(meta(ATT, secret, size), chunks);
    assert.ok(Buffer.from(bytes).equals(back), "round trip for " + size);
  }
});

test("fresh key and nonce for every attachment", () => {
  const a = E.newAttachmentSecret(), b = E.newAttachmentSecret();
  assert.equal(a.key.length, 32);
  assert.equal(a.nonce.length, 12);
  assert.notDeepEqual(a.key, b.key);
  assert.notDeepEqual(a.nonce, b.nonce);
});

test("truncation, reordering, a swapped chunk and a flipped final flag all fail", async () => {
  const size = 3 * MiB + 5;
  const bytes = rand(size), secret = E.newAttachmentSecret(), m = meta(ATT, secret, size);
  const chunks = await encrypt(bytes, ATT, secret);
  const fails = async (label, mm, cs) => assert.rejects(decrypt(mm, cs), undefined, label);

  // truncated: drop the last chunk (claiming 3 chunks), or claim the right count with one missing
  await fails("dropped last chunk", Object.assign({}, m, { chunks: 3, size: 3 * MiB }), chunks.slice(0, 3));
  await fails("missing chunk", m, [chunks[0], chunks[1], chunks[2], undefined]);
  // truncated at a chunk boundary even with a full-size claim
  await fails("short", Object.assign({}, m, { chunks: 3 }), chunks.slice(0, 3));
  // reordered
  await fails("reordered", m, [chunks[1], chunks[0], chunks[2], chunks[3]]);
  // a chunk from ANOTHER attachment (same key even, different id)
  const other = await encrypt(rand(size), ATT2, secret);
  await fails("swapped from another attachment", m, [chunks[0], other[1], chunks[2], chunks[3]]);
  // the same bytes moved to another attachment id
  await fails("moved to another att_id", Object.assign({}, m, { att_id: ATT2 }), chunks);
  // a flipped bit
  const bad = chunks.map((c) => c.slice());
  bad[2][100] ^= 1;
  await fails("tampered byte", m, bad);
  // flipped final flag: encrypt chunk 1 as if it were the last
  const key = await E.importAttKey(secret.key);
  const early = await E.encryptChunk(key, secret.nonce, ATT, 1, true, bytes.subarray(MiB, 2 * MiB));
  await fails("final flag on a middle chunk", m, [chunks[0], early, chunks[2], chunks[3]]);
  const lastNotFinal = await E.encryptChunk(key, secret.nonce, ATT, 3, false, bytes.subarray(3 * MiB));
  await fails("no final flag on the last chunk", m, [chunks[0], chunks[1], chunks[2], lastNotFinal]);
  // wrong size claim
  await fails("size mismatch", Object.assign({}, m, { size: size - 1 }), chunks);
  // the real thing still decrypts
  assert.ok(Buffer.from(bytes).equals(await decrypt(m, chunks)));
});

test("an att_id that isn't exactly 22 safe characters is refused (no ambiguous aad)", async () => {
  const key = await E.importAttKey(E.newAttachmentSecret().key);
  await assert.rejects(E.encryptChunk(key, new Uint8Array(12), "short", 0, true, new Uint8Array(1)));
  await assert.rejects(E.encryptChunk(key, new Uint8Array(12), ATT + "x", 0, true, new Uint8Array(1)));
});

// ---------- the "attachment" plaintext ----------
const jpeg = (n) => E.b64e(Uint8Array.from([0xFF, 0xD8, 0xFF, 0xE0, ...new Array(Math.max(0, n - 4)).fill(1)]));
function plain(over) {
  const s = E.newAttachmentSecret();
  return Object.assign({
    kind: "attachment", type: "photo", att_id: ATT, key: E.b64e(s.key), nonce: E.b64e(s.nonce),
    chunks: 1, size: 1000, mime: "image/jpeg", name: "IMG_0001.jpg", width: 800, height: 600,
    duration_ms: null, thumb: jpeg(300), reply_to: null,
  }, over || {});
}
const ok = (p) => assert.equal(E.validatePlain(p, "group"), null, JSON.stringify(p).slice(0, 120));
const bad = (p, why) => assert.notEqual(E.validatePlain(p, "dm"), null, why);

test("attachment plaintext: valid kinds pass", () => {
  ok(plain());
  ok(plain({ type: "viewonce", thumb: null }));
  ok(plain({ type: "doodle", mime: "image/png", thumb: null, name: "doodle.png" }));
  ok(plain({ type: "video", mime: "video/quicktime", duration_ms: 15000, size: 5 * MiB + 1, chunks: 6 }));
  ok(plain({ type: "video", mime: "video/mp4", width: null, height: null, duration_ms: 0, thumb: null }));
  ok(plain({ type: "voice", mime: "audio/mp4", width: null, height: null, duration_ms: 119500, thumb: null, name: "voice.m4a" }));
  ok(plain({ type: "file", mime: "application/pdf", width: null, height: null, thumb: null, name: "notes.pdf", size: 0, chunks: 1 }));
  ok(plain({ reply_to: "abcDEF123456" }));
});

test("attachment plaintext: anything off is refused", () => {
  bad(plain({ extra: 1 }), "extra key");
  const missing = plain(); delete missing.thumb; bad(missing, "missing key");
  bad(plain({ type: "story" }), "unknown type");
  bad(plain({ att_id: "x" }), "short att_id");
  bad(plain({ key: E.b64e(new Uint8Array(16)) }), "short key");
  bad(plain({ nonce: E.b64e(new Uint8Array(8)) }), "short nonce");
  bad(plain({ chunks: 2 }), "chunk count must match the size");
  bad(plain({ size: 26 * MiB, chunks: 26 }), "photo over 25 MB");
  bad(plain({ size: -1 }), "negative size");
  bad(plain({ size: 1.5 }), "fractional size");
  bad(plain({ size: 0 }), "empty photo");
  bad(plain({ type: "file", mime: "application/pdf", width: null, height: null, thumb: null, size: 1025 * MiB, chunks: 1025 }), "file over 1 GB");
  bad(plain({ mime: "image/png" }), "photo must be JPEG (the phone re-encodes it)");
  bad(plain({ mime: "image/svg+xml" }), "never SVG for a photo");
  bad(plain({ type: "file", mime: "text/html; charset=utf-8", width: null, height: null, thumb: null }), "odd mime");
  bad(plain({ name: "../../etc/passwd" }), "path in name");
  bad(plain({ name: "a\u202Egpj.exe" }), "bidi control in name");
  bad(plain({ name: "x".repeat(181) }), "long name");
  bad(plain({ width: 0 }), "zero width");
  bad(plain({ height: null }), "photo needs dimensions");
  bad(plain({ duration_ms: 10 }), "photo has no duration");
  bad(plain({ type: "voice", mime: "audio/mp4", width: null, height: null, duration_ms: 125000, thumb: null }), "voice over 2 minutes");
  bad(plain({ type: "voice", mime: "audio/mp4", width: null, height: null, duration_ms: null, thumb: null }), "voice needs a duration");
  bad(plain({ type: "video", mime: "video/mp4", width: 10, height: null, duration_ms: 1 }), "half dimensions");
  bad(plain({ type: "viewonce" }), "no thumbnail for view once");
  bad(plain({ thumb: jpeg(5000) }), "thumbnail over 4 KB");
  bad(plain({ thumb: E.b64e(new Uint8Array([0x89, 0x50, 0x4E, 0x47, 1, 2])) }), "thumbnail must be JPEG");
  bad(plain({ reply_to: "../x" }), "bad reply_to");
});

test("an attachment envelope round-trips and its kind is checked", async () => {
  const d = await E.generateDevice();
  const me = { deviceId: d.deviceId, xPriv: d.xPriv, xPub: d.bundle.x25519_pub, edPriv: d.edPriv };
  const p = plain();
  const env = await E.encryptV2("group", { group: "groupAAAAAAAAAAAAAAAAAAAAA" }, me, [{ device_id: d.deviceId, x25519_pub: d.bundle.x25519_pub }], p);
  const keys = new Map([[d.deviceId, d.bundle.ed25519_pub]]);
  const r = await E.openEnvelope(env, { scope: "group", group: "groupAAAAAAAAAAAAAAAAAAAAA", kind: "attachment" }, me, keys, new Map(), "m1");
  assert.ok(r.ok, r.reason);
  assert.deepEqual(r.plain, p);
  const r2 = await E.openEnvelope(env, { scope: "group", group: "groupAAAAAAAAAAAAAAAAAAAAA", kind: "text" }, me, keys, new Map(), "m1");
  assert.equal(r2.ok, false);
  await assert.rejects(E.encryptV2("group", { group: "g" }, me, [], plain({ size: 0 })));
});
