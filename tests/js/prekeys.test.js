// Phase E3.5: daily keys and envelope v3 (tailgate/static/js/e2ee.js and
// prekeystore.js, the same files the app runs), over Node's WebCrypto.
// Run from the repo root:  node --test tests/js/prekeys.test.js
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const E = require("../../tailgate/static/js/e2ee.js");
const PK = require("../../tailgate/static/js/prekeystore.js");
const KW = require("../../tailgate/static/js/keywatch.js");
const { asOldVersion } = require("./v3_helpers.js");

const DAY = 24 * 60 * 60 * 1000, HOUR = 60 * 60 * 1000;
const LIFETIME = 24 * HOUR;   // what the server's hello says (lifetime_ms)
const T0 = Date.UTC(2026, 11, 20, 12, 0, 0);   // "server time" in these tests
const CONV = "AAAAAAAAAAAAAAAAAAAAAAAA";
const GROUP = "GGGGGGGGGGGGGGGGGGGGGGGG";
const TEXT = { kind: "text", body: "see you at 8", reply_to: null };

// IndexedDB stand-in: records cloned in and out, like the real thing.
function memBackend() {
  const m = new Map();
  return {
    m,
    list: async () => [...m.values()].map((v) => structuredClone(v)),
    get: async (id) => (m.has(id) ? structuredClone(m.get(id)) : null),
    put: async (rec) => { m.set(rec.prekeyId, structuredClone(rec)); },
    del: async (id) => { m.delete(id); },
  };
}

// A phone: device keys, its daily keys (topped up at server time `now`),
// and the directory bundle the server would hand out at `now`.
async function phone(now) {
  const d = await E.generateDevice(T0 - 30 * DAY);
  const dev = { deviceId: d.deviceId, edPriv: d.edPriv, xPriv: d.xPriv, xPub: d.bundle.x25519_pub, bundle: d.bundle };
  const store = memBackend();
  const r = await PK.topUp(E, store, dev, now);
  const p = { dev, store, uploaded: r.upload };
  p.me = Object.assign({}, dev, { prekey: (id) => PK.open(E, store, id) });
  p.bundleAt = (t) => Object.assign({}, d.bundle, { uid: "u-" + d.deviceId.slice(0, 4), removed: false,
    prekey: p.uploaded.find((k) => k.not_before <= t && t < k.not_after) || null });
  return p;
}
const senderKeys = (...ps) => new Map(ps.map((p) => [p.dev.deviceId, p.dev.bundle.ed25519_pub]));

test("v3 round trip: DM text, group poll, a reaction and an attachment message", async () => {
  const alice = await phone(T0), bob = await phone(T0), carol = await phone(T0);
  const { recipients, stale } = await E.recipientsV3([alice.bundleAt(T0), bob.bundleAt(T0)], T0);
  assert.equal(stale.length, 0);
  const env = await E.encryptV3("dm", { conv: CONV }, alice.dev, recipients, TEXT);
  assert.equal(env.v, 3);
  for (const r of env.recipients) {
    assert.deepEqual(Object.keys(r).sort(), ["device_id", "eph_pub", "prekey_id", "wrap_nonce", "wrapped"]);
  }
  // wrapped to the daily keys, not the permanent ones
  assert.equal(env.recipients.find((r) => r.device_id === bob.dev.deviceId).prekey_id, bob.bundleAt(T0).prekey.prekey_id);
  for (const p of [alice, bob]) {
    const out = await E.openEnvelope(env, { scope: "dm", conv: CONV, kind: "text" }, p.me, senderKeys(alice), new Map(), "m1");
    assert.equal(out.ok, true, JSON.stringify(out));
    assert.equal(out.plain.body, "see you at 8");
    assert.equal(out.aad.v, 3);
  }
  // a device holding only its permanent key can't open it
  const permOnly = Object.assign({}, bob.dev, { prekey: undefined });
  assert.equal((await E.openEnvelope(env, { scope: "dm", conv: CONV }, permOnly, senderKeys(alice), new Map(), "m1")).reason, "prekey_deleted");

  // group poll + reaction
  const gr = (await E.recipientsV3([alice, bob, carol].map((p) => p.bundleAt(T0)), T0)).recipients;
  const poll = { kind: "poll", question: "Where?", options: ["Park", "Beach"], multi: false };
  const genv = await E.encryptV3("group", { group: GROUP }, bob.dev, gr, poll);
  const gout = await E.openEnvelope(genv, { scope: "group", group: GROUP, kind: "poll" }, carol.me, senderKeys(bob), new Map(), "g1");
  assert.equal(gout.ok, true);
  assert.deepEqual(gout.plain.options, ["Park", "Beach"]);
  const renv = await E.encryptV3("react", { group: GROUP }, carol.dev, gr, { kind: "react", emoji: E.LIMITS.reactions[0] }, { target: "g1" });
  assert.equal((await E.openEnvelope(renv, { scope: "react", group: GROUP, target: "g1" }, alice.me, senderKeys(carol), new Map(), "r")).ok, true);

  // an attachment message: the file key travels inside, so it's covered too
  const s = E.newAttachmentSecret();
  const att = { kind: "attachment", type: "photo", att_id: "abcdefghijklmnopqrstuv", key: E.b64e(s.key), nonce: E.b64e(s.nonce), chunks: 1, size: 10, mime: "image/jpeg", name: "photo.jpg",
    width: 10, height: 10, duration_ms: null, thumb: null, reply_to: null };
  const aenv = await E.encryptV3("dm", { conv: CONV }, alice.dev, recipients, att);
  const aout = await E.openEnvelope(aenv, { scope: "dm", conv: CONV, kind: "attachment" }, bob.me, senderKeys(alice), new Map(), "a1");
  assert.equal(aout.ok, true);
  assert.equal(aout.plain.key, att.key);

  // the signature covers each recipient's prekey_id
  const moved = structuredClone(env);
  moved.recipients[0].prekey_id = bob.uploaded[1].prekey_id;
  assert.equal((await E.openEnvelope(moved, { scope: "dm", conv: CONV }, bob.me, senderKeys(alice), new Map(), "m1")).reason, "bad_signature");
});

test("a tampered daily key is treated as missing: no fallback to the permanent key", async () => {
  const alice = await phone(T0), bob = await phone(T0);
  const tamper = {
    "signature from another device": async (pk) => Object.assign({}, pk, { sig: (await phone(T0)).uploaded[0].sig }),
    "x25519_pub swapped": async (pk) => Object.assign({}, pk, { x25519_pub: alice.uploaded[0].x25519_pub }),
    "window moved": async (pk) => Object.assign({}, pk, { not_before: pk.not_before - HOUR, not_after: pk.not_after - HOUR }),
    "another device's key": async () => alice.uploaded[0],
    "48-hour window": async (pk) => Object.assign({}, pk, { not_after: pk.not_after + DAY }),
  };
  for (const [name, f] of Object.entries(tamper)) {
    const b = bob.bundleAt(T0);
    b.prekey = await f(b.prekey);
    assert.equal(await E.usablePrekey(b, T0), null, name);
    const { recipients, stale } = await E.recipientsV3([alice.bundleAt(T0), b], T0);
    assert.deepEqual(recipients.map((r) => r.device_id), [alice.dev.deviceId], name);
    assert.deepEqual(stale.map((x) => x.device_id), [bob.dev.deviceId], name);
    // and nothing is wrapped to Bob's permanent key
    const env = await E.encryptV3("dm", { conv: CONV }, alice.dev, recipients, TEXT);
    assert.ok(!env.recipients.some((r) => r.device_id === bob.dev.deviceId), name);
  }
  // no daily key at all, a removed device: the same
  const none = Object.assign(bob.bundleAt(T0), { prekey: null });
  assert.equal(await E.usablePrekey(none, T0), null);
  assert.equal(await E.usablePrekey(Object.assign(bob.bundleAt(T0), { removed: true }), T0), null);
  // a recipient without a daily key can't be passed to encryptV3 at all
  await assert.rejects(E.encryptV3("dm", { conv: CONV }, alice.dev, [{ device_id: bob.dev.deviceId, x25519_pub: bob.dev.xPub }], TEXT));
});

test("once the private daily key is deleted: 'can't be decrypted on this device any more'", async () => {
  const alice = await phone(T0), bob = await phone(T0);
  const { recipients } = await E.recipientsV3([alice.bundleAt(T0), bob.bundleAt(T0)], T0);
  const env = await E.encryptV3("dm", { conv: CONV }, alice.dev, recipients, TEXT);
  const open = () => E.openEnvelope(env, { scope: "dm", conv: CONV }, bob.me, senderKeys(alice), new Map(), "m1");
  assert.equal((await open()).ok, true);
  // 26 hours after its window ends, the sweep deletes it
  const pk = bob.bundleAt(T0).prekey;
  const gone = await PK.sweep(bob.store, pk.not_after + LIFETIME + 2 * HOUR, LIFETIME);
  assert.ok(gone.includes(pk.prekey_id));
  assert.deepEqual(await open(), { ok: false, reason: "prekey_deleted" });
  // the device's permanent keys are still there and still don't help
  assert.ok(bob.me.xPriv);
});

test("the deletion schedule deletes exactly the keys 26 hours past their window", async () => {
  const recs = [-3, -2, -1, 0, 1].map((i) => ({ prekeyId: "k" + i, notBefore: T0 + i * DAY, notAfter: T0 + (i + 1) * DAY }));
  // at T0 + 26h - 1ms, key "k-1" (window ended at T0) has 1 ms left; k-2 ended a day earlier
  const at = (t) => PK.due(recs, t, LIFETIME).map((r) => r.prekeyId);
  assert.deepEqual(at(T0), ["k-3"]);                                // ended at T0 - 2 days: 48h ago
  assert.deepEqual(at(T0 + 2 * HOUR - 1), ["k-3"]);                 // k-2 ended 24h ago: 26h - 1ms isn't enough
  assert.deepEqual(at(T0 + 2 * HOUR), ["k-3", "k-2"]);              // exactly 26h after k-2's window
  assert.deepEqual(at(T0 + 26 * HOUR - 1), ["k-3", "k-2"]);
  assert.deepEqual(at(T0 + 26 * HOUR), ["k-3", "k-2", "k-1"]);
  // the lifetime comes from the server: a 1-hour lifetime means 3 hours
  assert.deepEqual(PK.due(recs, T0 + 3 * HOUR, HOUR).map((r) => r.prekeyId), ["k-3", "k-2", "k-1"]);
  // no lifetime known: nothing is decided
  assert.deepEqual(PK.due(recs, T0 + 100 * DAY, undefined), []);
  // sweep deletes exactly those from storage
  const be = memBackend();
  for (const r of recs) await be.put(r);
  assert.deepEqual((await PK.sweep(be, T0 + 2 * HOUR, LIFETIME)).sort(), ["k-2", "k-3"]);
  assert.deepEqual([...be.m.keys()].sort(), ["k-1", "k0", "k1"]);
});

test("top-up: back-to-back windows a week ahead, never uploading a key that failed the read-back", async () => {
  const d = await E.generateDevice();
  const dev = { deviceId: d.deviceId, edPriv: d.edPriv, bundle: d.bundle };
  const be = memBackend();
  const r = await PK.topUp(E, be, dev, T0);
  assert.equal(r.failed, false);
  assert.equal(r.made, 8);
  const w = r.upload;
  assert.equal(w.length, 8);
  assert.ok(w[0].not_before <= T0 && T0 < w[0].not_after, "the first one is current");
  for (let i = 0; i < w.length; i++) {
    assert.equal(w[i].not_after - w[i].not_before, DAY);
    if (i) assert.equal(w[i].not_before, w[i - 1].not_after, "back to back");
    assert.ok(await E.verifyPrekey(w[i], dev.deviceId, dev.bundle.ed25519_pub));
  }
  assert.ok(w[w.length - 1].not_after >= T0 + 7 * DAY, "a week covered");
  // the private halves are PKCS#8 bytes, one record per key
  for (const rec of be.m.values()) assert.ok(rec.pkcs8 instanceof Uint8Array && rec.version === 1);
  // an hour later nothing new; a day later exactly one more, right after the last
  assert.equal((await PK.topUp(E, be, dev, T0 + HOUR)).made, 0);
  const later = await PK.topUp(E, be, dev, T0 + DAY + HOUR);
  assert.equal(later.made, 1);
  assert.equal(later.upload.length, 8);
  assert.equal(later.upload[7].not_before, w[7].not_after);

  // storage that mangles the private half of the 3rd key it's given
  const bad = memBackend();
  let n = 0;
  const put = bad.put;
  bad.put = async (rec) => { n++; return put(n === 3 ? Object.assign({}, rec, { pkcs8: new Uint8Array(rec.pkcs8.length) }) : rec); };
  const r2 = await PK.topUp(E, bad, dev, T0);
  assert.equal(r2.failed, true);
  assert.equal(r2.made, 2);
  assert.equal(r2.upload.length, 2, "only the two verified keys are uploaded");
  assert.equal(bad.m.size, 2, "the broken one was deleted, and nothing after it was made");
  // storage that loses writes, or can't be read back
  const lossy = memBackend(); lossy.put = async () => {};
  assert.deepEqual((await PK.topUp(E, lossy, dev, T0)).upload, []);
  const unreadable = memBackend(); unreadable.get = async () => { throw new Error("DataError"); };
  const r3 = await PK.topUp(E, unreadable, dev, T0);
  assert.equal(r3.failed, true);
  assert.deepEqual(r3.upload, []);
  // a later top-up with working storage carries on from the last good key
  bad.put = put;
  const r4 = await PK.topUp(E, bad, dev, T0);
  assert.equal(r4.failed, false);
  assert.equal(r4.upload.length, 8);
  for (let i = 1; i < 8; i++) assert.equal(r4.upload[i].not_before, r4.upload[i - 1].not_after);
});

test("daily keys rotating never shows 'security code changed'", async () => {
  const bob = await phone(T0);
  const m = new Map();
  const store = { get: (k) => (m.has(k) ? m.get(k) : null), set: (k, v) => m.set(k, String(v)), del: (k) => m.delete(k) };
  assert.equal(KW.checkPerson(store, "bob", [bob.bundleAt(T0)]), false);   // first look: records only
  for (let day = 1; day <= 7; day++) {
    const t = T0 + day * DAY;
    assert.equal(KW.checkPerson(store, "bob", [bob.bundleAt(t)]), false, "day " + day);
  }
  // stale (no daily key at all) doesn't change it either
  assert.equal(KW.checkPerson(store, "bob", [Object.assign(bob.bundleAt(T0), { prekey: null })]), false);
  assert.equal(KW.changed(store, "bob"), false);
  // the safety code ignores daily keys entirely
  const a = await E.safetyCode([bob.bundleAt(T0).ed25519_pub]);
  const b = await E.safetyCode([bob.bundleAt(T0 + 3 * DAY).ed25519_pub]);
  assert.deepEqual(a, b);
});

test("with a frozen clock, the sender picks by the SERVER's time", async () => {
  const bob = await phone(T0);
  const b = Object.assign({}, bob.bundleAt(T0));
  const realNow = Date.now;
  try {
    // this phone's clock is two days fast; the server says T0
    Date.now = () => T0 + 2 * DAY;
    assert.equal((await E.usablePrekey(b, T0)).prekey_id, bob.uploaded[0].prekey_id);
    // this phone's clock is two days slow; the server's time is past the key's window
    Date.now = () => T0 - 2 * DAY;
    assert.equal(await E.usablePrekey(b, T0 + DAY + 1), null);
    const r = await E.recipientsV3([b], T0 + DAY + 1);
    assert.equal(r.recipients.length, 0);
    // and the top-up plans from the server's time, not the clock
    const plan = PK.plan([], "x", T0);
    assert.ok(plan[0].notBefore <= T0 && T0 < plan[0].notAfter);
  } finally {
    Date.now = realNow;
  }
});

test("older v1/v2 messages are refused (Phase E4): the permanent key never decrypts", async () => {
  const alice = await phone(T0), bob = await phone(T0);
  const { recipients } = await E.recipientsV3([alice.bundleAt(T0), bob.bundleAt(T0)], T0);
  const env = await E.encryptV3("dm", { conv: CONV }, alice.dev, recipients, TEXT);
  for (const v of [1, 2]) {
    assert.equal((await E.openEnvelope(asOldVersion(env, v), { scope: "dm", conv: CONV }, bob.me, senderKeys(alice), new Map(), "x")).reason, "old_format");
  }
});

// ---------- the top-up bug: a week of top-ups against the server's real rules ----------
// The same rules as tailgate/e2ee.py on_prekeys_upload + db.pk_add: an
// unchanged re-send of a stored key is skipped (the same id with other
// fields is a conflict); a NEW key must be a 24-hour window that hasn't
// ended, started at most 24h + 5 min ago and starts at most 8 days ahead,
// with a valid signature; windows overlap by at most 5 minutes; at most 8
// unexpired per device. All or nothing. earliest: how far back a new
// window may start (the old rule was 1 hour, to test phones against it).
function fakeServer(device, earliest = DAY + 5 * 60 * 1000) {
  const stored = new Map();   // prekey_id -> prekey
  const FIELDS = ["device_id", "prekey_id", "x25519_pub", "not_before", "not_after", "sig"];
  const same = (a, b) => Object.keys(a).sort().join() === FIELDS.slice().sort().join() && FIELDS.every((k) => a[k] === b[k]);
  return {
    stored,
    batches: [],
    refuseNext: null,
    async upload(pks, now) {
      this.batches.push(pks.map((p) => p.prekey_id));
      if (this.refuseNext) { const e = this.refuseNext; this.refuseNext = null; return { ok: false, error: e }; }
      const fresh = [];
      for (const p of pks) {
        const old = stored.get(p.prekey_id);
        if (old) { if (same(p, old)) continue; return { ok: false, error: "conflict" }; }
        if (p.not_after - p.not_before !== DAY) return { ok: false, error: "bad_window" };
        if (p.not_after <= now || !(now - earliest <= p.not_before && p.not_before <= now + 8 * DAY)) return { ok: false, error: "bad_window" };
        if (!(await E.verifyPrekey(p, device.deviceId, device.bundle.ed25519_pub))) return { ok: false, error: "bad_signature" };
        fresh.push(p);
      }
      const have = [...stored.values()].filter((k) => k.not_after > now);
      for (let i = 0; i < fresh.length; i++) {
        for (const b of have.concat(fresh.slice(0, i))) {
          if (Math.min(fresh[i].not_after, b.not_after) - Math.max(fresh[i].not_before, b.not_before) > 5 * 60 * 1000) return { ok: false, error: "overlap" };
        }
      }
      if (have.length + fresh.length > 8) return { ok: false, error: "too_many_prekeys" };
      for (const p of fresh) stored.set(p.prekey_id, p);
      return { ok: true, server_time: now };
    },
    storedIds(now) { return [...stored.values()].filter((k) => k.not_after > now).map((k) => k.prekey_id); },
    stale(now) { return ![...stored.values()].some((k) => k.not_before <= now && now < k.not_after); },
  };
}

// What devices.js refreshPrekeys does: sweep, top up, send what the server
// hasn't acknowledged, mark it only after an ok.
// On a refusal for the window rules, drop never-acknowledged keys that
// have started and try once more (devices.js does the same).
async function refresh(be, dev, server, now) {
  await PK.reconcile(be, dev.deviceId, server.storedIds(now), now);
  await PK.sweep(be, now, LIFETIME);
  let out = null;
  for (let attempt = 0; attempt < 2; attempt++) {
    const r = await PK.topUp(E, be, dev, now);
    if (!r.upload.length) return out ? Object.assign(out, { ok: !r.failed }) : { ok: !r.failed, sent: [] };
    const res = await server.upload(r.upload, now);
    const sent = r.upload.map((p) => p.prekey_id);
    if (res.ok) await PK.markUploaded(be, sent);
    out = { ok: res.ok && !r.failed, error: res.error, firstError: out ? out.firstError : res.error, sent, dropped: out ? out.dropped : [] };
    if (!res.ok && attempt === 0 && ["bad_window", "overlap", "conflict"].includes(res.error)) {
      out.dropped = await PK.dropUnacknowledged(be, dev.deviceId, now);
      if (out.dropped.length) continue;
    }
    return out;
  }
  return out;
}

test("10 days of top-ups every 6 hours (and 3 days offline): never stale, only unacknowledged keys sent", async () => {
  const d = await E.generateDevice();
  const dev = { deviceId: d.deviceId, edPriv: d.edPriv, bundle: d.bundle };
  const be = memBackend();
  const server = fakeServer(dev);
  const everSent = new Set();
  let now = T0, steps = 0;
  const end = T0 + 10 * DAY;
  while (now <= end) {
    assert.equal(server.stale(now) && steps > 0, false, "not stale before the top-up at +" + (now - T0) / HOUR + "h");
    const r = await refresh(be, dev, server, now);
    assert.equal(r.ok, true, "top-up at +" + (now - T0) / HOUR + "h: " + r.error);
    assert.equal(server.stale(now), false, "not stale after the top-up at +" + (now - T0) / HOUR + "h");
    for (const id of r.sent) {
      assert.ok(!everSent.has(id), "a key the server already acknowledged was sent again");
      everSent.add(id);
    }
    // what the server holds covers a week ahead
    const maxEnd = Math.max(...[...server.stored.values()].map((k) => k.not_after));
    assert.ok(maxEnd >= now + 7 * DAY - 6 * HOUR, "a week ahead is on the server");
    steps++;
    // once, 3 days without opening Orbit
    now += steps === 12 ? 3 * DAY : 6 * HOUR;
  }
  assert.equal(server.batches[0].length, 8, "the first top-up sends the whole week");
  assert.ok(server.batches.slice(1).every((b) => b.length <= 4), "later ones only what's new: " + server.batches.map((b) => b.length));
  assert.ok(server.batches.length >= 5, "new days kept being added");
});

test("a refused or unanswered upload leaves keys unmarked, and they're retried", async () => {
  const d = await E.generateDevice();
  const dev = { deviceId: d.deviceId, edPriv: d.edPriv, bundle: d.bundle };
  const be = memBackend();
  const server = fakeServer(dev);
  assert.equal((await refresh(be, dev, server, T0)).ok, true);
  let now = T0 + DAY + HOUR;
  server.refuseNext = "unknown_device";
  const r1 = await refresh(be, dev, server, now);
  assert.equal(r1.ok, false);
  assert.equal(r1.sent.length, 1);
  assert.equal((await be.get(r1.sent[0])).uploaded, undefined, "not marked");
  now += 6 * HOUR;
  const r2 = await refresh(be, dev, server, now);
  assert.equal(r2.ok, true);
  assert.deepEqual(r2.sent, r1.sent, "the same key is sent again");
  assert.equal((await be.get(r1.sent[0])).uploaded, true);
  assert.deepEqual((await PK.topUp(E, be, dev, now)).upload, [], "nothing left to send");
  // marking doesn't change what the read-back checks or what's opened
  const rec = await be.get(r1.sent[0]);
  assert.ok(await PK.open(E, be, rec.prekeyId));
});

test("old phones: re-sending every unexpired key (no marks) works against the fixed server", async () => {
  const d = await E.generateDevice();
  const dev = { deviceId: d.deviceId, edPriv: d.edPriv, bundle: d.bundle };
  const be = memBackend();
  const server = fakeServer(dev);
  for (let t = T0; t <= T0 + 10 * DAY; t += 6 * HOUR) {
    await PK.sweep(be, t, LIFETIME);
    const all = (await be.list()).filter((r) => r.notAfter > t).sort((a, b) => a.notBefore - b.notBefore).map(PK.publicOf);
    await PK.topUp(E, be, dev, t);
    const every = (await be.list()).filter((r) => r.notAfter > t).sort((a, b) => a.notBefore - b.notBefore).map(PK.publicOf);
    assert.ok(every.length >= all.length);
    const res = await server.upload(every, t);
    assert.equal(res.ok, true, "at +" + (t - T0) / HOUR + "h: " + res.error);
    assert.equal(server.stale(t), false);
  }
});

test("keys the server lost (e.g. restored from a backup) are sent again, even though they were acknowledged", async () => {
  const d = await E.generateDevice();
  const dev = { deviceId: d.deviceId, edPriv: d.edPriv, bundle: d.bundle };
  const be = memBackend();
  const server = fakeServer(dev);
  assert.equal((await refresh(be, dev, server, T0)).ok, true);
  assert.equal(server.stale(T0 + HOUR), false);
  const keep = new Map(server.stored);
  server.stored.clear();   // the server forgot them, soon after
  assert.equal(server.stale(T0 + HOUR), true);
  const r = await refresh(be, dev, server, T0 + 30 * 1000);
  assert.equal(r.ok, true, r.error);
  assert.equal(r.sent.length, 8, "all of them, today's included (still inside the server's 1-hour rule)");
  assert.equal(server.stale(T0 + 30 * 1000), false);
  // forgotten again, 20 hours into today's key: it hasn't ended, so the
  // server takes it back too, and the device is covered at once
  server.stored.clear();
  const t = T0 + 20 * HOUR;
  const r2 = await refresh(be, dev, server, t);
  assert.equal(r2.ok, true, r2.error);
  assert.ok(r2.sent.includes([...keep.values()][0].prekey_id), "today's key is sent again");
  assert.equal(server.stale(t), false);
  // without a list from the server (an older server) nothing is unmarked
  assert.deepEqual(await PK.reconcile(be, dev.deviceId, undefined, T0), { marked: [], unmarked: [] });
  // another device's records are never touched
  assert.deepEqual(await PK.reconcile(be, "someone-else", [], T0), { marked: [], unmarked: [] });
});

// ---------- phones stuck by the top-up bug ----------
// While the bug was live a phone kept making keys the server refused; its
// key for TODAY was made days ago, started hours ago, and was never stored.
async function stuckPhone() {
  const d = await E.generateDevice();
  const dev = { deviceId: d.deviceId, edPriv: d.edPriv, bundle: d.bundle };
  const be = memBackend();
  // made 3 days + 6 hours ago, never acknowledged: at T0 today's key started 6h ago
  await PK.topUp(E, be, dev, T0 - 3 * DAY - 6 * HOUR);
  await PK.topUp(E, be, dev, T0 - DAY);   // and topped up since, still never acknowledged
  const today = (await be.list()).find((r) => r.notBefore <= T0 && T0 < r.notAfter);
  assert.ok(T0 - today.notBefore > 6 * HOUR, "today's key started over 6 hours ago");
  assert.ok((await be.list()).every((r) => r.uploaded !== true));
  return { dev, be, today };
}

test("a stuck phone (today's key never uploaded, started 6h ago): the next top-up is accepted, not stale", async () => {
  const { dev, be, today } = await stuckPhone();
  const server = fakeServer(dev);
  const r = await refresh(be, dev, server, T0);
  assert.equal(r.ok, true, r.error);
  assert.equal(r.firstError, undefined, "accepted the first time, keys kept");
  assert.ok(r.sent.includes(today.prekeyId));
  assert.equal(server.stale(T0), false);
  assert.ok((await be.list()).filter((k) => k.notAfter > T0).every((k) => k.uploaded === true));
});

test("belt and braces: against the OLD 1-hour rule, a stuck phone drops its started keys and recovers from now", async () => {
  const { dev, be, today } = await stuckPhone();
  const server = fakeServer(dev, HOUR);
  const r = await refresh(be, dev, server, T0);
  assert.equal(r.firstError, "bad_window");
  assert.ok(r.dropped.includes(today.prekeyId), "today's never-acknowledged key was deleted");
  assert.equal(await be.get(today.prekeyId), null);
  assert.equal(r.ok, true, r.error);
  assert.equal(server.stale(T0), false, "a fresh key from now covers the device");
  const fresh = (await be.list()).find((k) => k.notBefore <= T0 && T0 < k.notAfter);
  assert.ok(T0 - fresh.notBefore <= 60 * 1000, "made from now");
  // acknowledged keys are never dropped
  const before = (await be.list()).map((k) => k.prekeyId).sort();
  assert.deepEqual(await PK.dropUnacknowledged(be, dev.deviceId, T0 + HOUR), []);
  assert.deepEqual((await be.list()).map((k) => k.prekeyId).sort(), before);
});

test("keys on the server's list are marked acknowledged, even if this phone never saw the ok", async () => {
  const d = await E.generateDevice();
  const dev = { deviceId: d.deviceId, edPriv: d.edPriv, bundle: d.bundle };
  const be = memBackend();
  const r = await PK.topUp(E, be, dev, T0);
  const ids = r.upload.map((p) => p.prekey_id);
  const res = await PK.reconcile(be, dev.deviceId, ids.slice(0, 3), T0);
  assert.deepEqual(res.marked.sort(), ids.slice(0, 3).sort());
  assert.deepEqual((await PK.topUp(E, be, dev, T0)).upload.map((p) => p.prekey_id), ids.slice(3));
});
