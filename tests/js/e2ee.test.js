// Orbit E2EE core tests. Dev-only: Node's own WebCrypto (X25519, Ed25519,
// HKDF, AES-GCM) and node:test, no packages. Run from the repo root:
//   node --test tests/js/e2ee.test.js
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const E = require("../../tailgate/static/js/e2ee.js");
const { withPrekey, asOldVersion } = require("./v3_helpers.js");

const CONV = "AAAAAAAAAAAAAAAAAAAAAAAA";
const OTHER_CONV = "BBBBBBBBBBBBBBBBBBBBBBBB";

// Envelope v3 (the only one phones open since Phase E4): every device has a
// current daily key, and messages are wrapped to it.
async function people() {
  const alicePhone = await withPrekey(await E.generateDevice());
  const aliceLaptop = await withPrekey(await E.generateDevice());
  const bobPhone = await withPrekey(await E.generateDevice());
  const mallory = await withPrekey(await E.generateDevice());
  return { alicePhone, aliceLaptop, bobPhone, mallory };
}
const me = (d) => d.me;
const sender = (d) => ({ deviceId: d.deviceId, edPriv: d.edPriv });
const keysOf = (...devs) => new Map(devs.map((d) => [d.deviceId, d.bundle.ed25519_pub]));
const recips = (...devs) => devs.map((d) => d.rcpt);
const encDM = (conv, s, r, plain) => E.encryptV3("dm", { conv }, s, r, plain);
const decDM = (env, conv, m, keys, seen, id) => E.openEnvelope(env, { scope: "dm", conv, kind: "text" }, m, keys, seen, id);
const PLAIN = { kind: "text", body: "the picnic is at 4 \u{1F9FA}", reply_to: null };

// flip one bit of a base64url field
function flip(b64, at) {
  const bytes = E.b64d(b64);
  bytes[at === undefined ? bytes.length - 1 : at] ^= 1;
  return E.b64e(bytes);
}
const clone = (o) => JSON.parse(JSON.stringify(o));

test("feature detection finds X25519 and Ed25519", async () => {
  assert.equal(await E.supported(), true);
});

test("device keys: private keys are non-extractable, bundle signature verifies", async () => {
  const d = await E.generateDevice();
  assert.equal(d.xPriv.extractable, false);
  assert.equal(d.edPriv.extractable, false);
  assert.equal(E.b64d(d.deviceId).length, 16);
  assert.equal(await E.verifyBundle(d.bundle), true);
  const bad = clone(d.bundle);
  bad.created_at += 1;
  assert.equal(await E.verifyBundle(bad), false);
  const other = await E.generateDevice();
  assert.equal(await E.verifyBundle({ ...d.bundle, x25519_pub: other.bundle.x25519_pub }), false);
});

test("round trip to every recipient device, the sender's own included", async () => {
  const p = await people();
  const env = await encDM(CONV, sender(p.alicePhone), recips(p.bobPhone, p.alicePhone, p.aliceLaptop), PLAIN);
  assert.deepEqual(Object.keys(env).sort(), ["aad", "ciphertext", "nonce", "recipients", "sig", "v"]);
  assert.ok(!JSON.stringify(env).includes("picnic"));
  for (const d of [p.bobPhone, p.alicePhone, p.aliceLaptop]) {
    const r = await decDM(env, CONV, me(d), keysOf(p.alicePhone, p.aliceLaptop), new Map(), "m1");
    assert.equal(r.ok, true, r.reason);
    assert.deepEqual(r.plain, PLAIN);
    assert.equal(r.aad.conv, CONV);
  }
  // a device that wasn't addressed can't read it
  const r = await decDM(env, CONV, me(p.mallory), keysOf(p.alicePhone), new Map(), "m1");
  assert.deepEqual(r, { ok: false, reason: "not_for_this_device" });
});

test("tampered ciphertext, nonce, aad or wrapped key fails", async () => {
  const p = await people();
  const env = await encDM(CONV, sender(p.alicePhone), recips(p.bobPhone, p.alicePhone), PLAIN);
  const keys = keysOf(p.alicePhone);
  const cases = {
    ciphertext: (e) => { e.ciphertext = flip(e.ciphertext); },
    ciphertext_first: (e) => { e.ciphertext = flip(e.ciphertext, 0); },
    nonce: (e) => { e.nonce = flip(e.nonce); },
    aad: (e) => { e.aad = E.b64e(new TextEncoder().encode(new TextDecoder().decode(E.b64d(e.aad)).replace(/"ts":\d+/, '"ts":1'))); },
    wrapped: (e) => { e.recipients[0].wrapped = flip(e.recipients[0].wrapped); },
    wrap_nonce: (e) => { e.recipients[0].wrap_nonce = flip(e.recipients[0].wrap_nonce); },
    eph_pub: (e) => { e.recipients[0].eph_pub = flip(e.recipients[0].eph_pub, 3); },
    device_id: (e) => { e.recipients[0].device_id = p.mallory.deviceId; },
    sig: (e) => { e.sig = flip(e.sig); },
    version: (e) => { e.v = 2; },
    prekey_id: (e) => { e.recipients[0].prekey_id = e.recipients[1].prekey_id; },
  };
  for (const [name, tamper] of Object.entries(cases)) {
    const e = clone(env);
    tamper(e);
    const r = await decDM(e, CONV, me(p.bobPhone), keys, new Map(), "m1");
    assert.equal(r.ok, false, name + " was accepted");
    assert.equal(r.plain, undefined);
  }
  // the untouched envelope still decrypts
  assert.equal((await decDM(env, CONV, me(p.bobPhone), keys, new Map(), "m1")).ok, true);
});

test("a removed recipient entry fails (the signature covers the recipients list)", async () => {
  const p = await people();
  const env = await encDM(CONV, sender(p.alicePhone), recips(p.bobPhone, p.alicePhone, p.aliceLaptop), PLAIN);
  const e = clone(env);
  e.recipients = e.recipients.filter((r) => r.device_id !== p.aliceLaptop.deviceId);
  const r = await decDM(e, CONV, me(p.bobPhone), keysOf(p.alicePhone), new Map(), "m1");
  assert.deepEqual(r, { ok: false, reason: "bad_signature" });
  // and reordering them changes nothing (they're sorted before signing)
  const e2 = clone(env);
  e2.recipients.reverse();
  assert.equal((await decDM(e2, CONV, me(p.bobPhone), keysOf(p.alicePhone), new Map(), "m1")).ok, true);
});

test("a signature from a different device fails", async () => {
  const p = await people();
  // Mallory signs, but claims to be Alice's phone
  const env = await encDM(CONV, { deviceId: p.alicePhone.deviceId, edPriv: p.mallory.edPriv }, recips(p.bobPhone), PLAIN);
  const r = await decDM(env, CONV, me(p.bobPhone), keysOf(p.alicePhone), new Map(), "m1");
  assert.deepEqual(r, { ok: false, reason: "bad_signature" });
  // a sender device that isn't one of the author's devices
  const env2 = await encDM(CONV, sender(p.mallory), recips(p.bobPhone), PLAIN);
  assert.deepEqual(await decDM(env2, CONV, me(p.bobPhone), keysOf(p.alicePhone), new Map(), "m1"),
    { ok: false, reason: "unknown_sender" });
});

test("a message replayed into another conversation is rejected", async () => {
  const p = await people();
  const env = await encDM(CONV, sender(p.alicePhone), recips(p.bobPhone), PLAIN);
  const r = await decDM(env, OTHER_CONV, me(p.bobPhone), keysOf(p.alicePhone), new Map(), "m9");
  assert.deepEqual(r, { ok: false, reason: "wrong_conversation" });
});

test("a duplicate client_id is dropped", async () => {
  const p = await people();
  const env = await encDM(CONV, sender(p.alicePhone), recips(p.bobPhone), PLAIN);
  const seen = new Map();
  assert.equal((await decDM(env, CONV, me(p.bobPhone), keysOf(p.alicePhone), seen, "m1")).ok, true);
  // the same message again (a reload) is fine
  assert.equal((await decDM(env, CONV, me(p.bobPhone), keysOf(p.alicePhone), seen, "m1")).ok, true);
  // the same envelope stored again as a new message: a replay
  assert.deepEqual(await decDM(env, CONV, me(p.bobPhone), keysOf(p.alicePhone), seen, "m2"), { ok: false, reason: "duplicate" });
});

test("garbage never throws, never yields plaintext", async () => {
  const p = await people();
  for (const env of [null, {}, { v: 1 }, { v: 1, recipients: [] , aad: "!!"}, { v: 3, recipients: [], aad: "!!" }, "str", 42]) {
    const r = await decDM(env, CONV, me(p.bobPhone), keysOf(p.alicePhone), new Map(), "m1");
    assert.equal(r.ok, false);
  }
});

test("E1/E2 envelopes (v1, v2) are refused: the permanent key never decrypts", async () => {
  const p = await people();
  const env = await encDM(CONV, sender(p.alicePhone), recips(p.bobPhone), PLAIN);
  for (const v of [1, 2]) {
    assert.deepEqual(await decDM(asOldVersion(env, v), CONV, me(p.bobPhone), keysOf(p.alicePhone), new Map(), "m1"),
      { ok: false, reason: "old_format" });
  }
  // and a v3 recipient whose daily key is gone can't fall back to the permanent key
  const noDaily = { deviceId: p.bobPhone.deviceId, prekey: async () => null, xPriv: p.bobPhone.xPriv };
  assert.deepEqual(await decDM(env, CONV, noDaily, keysOf(p.alicePhone), new Map(), "m1"), { ok: false, reason: "prekey_deleted" });
});

test("safety code: 12 groups of 5 digits, the same on both phones, changes with the device set", async () => {
  const p = await people();
  const a = [p.alicePhone.bundle.ed25519_pub, p.bobPhone.bundle.ed25519_pub];
  const code1 = await E.safetyCode(a);
  const code2 = await E.safetyCode(a.slice().reverse());
  assert.equal(code1.length, 12);
  for (const g of code1) assert.match(g, /^\d{5}$/);
  assert.deepEqual(code1, code2);
  const code3 = await E.safetyCode([...a, p.aliceLaptop.bundle.ed25519_pub]);
  assert.notDeepEqual(code1, code3);
});
