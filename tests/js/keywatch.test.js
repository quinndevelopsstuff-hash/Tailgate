// Key-change detection (tailgate/static/js/keywatch.js), the same file the
// app runs. Run from the repo root:  node --test tests/js/keywatch.test.js
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const KW = require("../../tailgate/static/js/keywatch.js");

// localStorage stand-in
function memStore() {
  const m = new Map();
  return { m, get: (k) => (m.has(k) ? m.get(k) : null), set: (k, v) => m.set(k, String(v)), del: (k) => m.delete(k) };
}
let n = 0;
const dev = (extra) => Object.assign({ device_id: "dev" + (++n), ed25519_pub: crypto.randomBytes(32).toString("base64url"), removed: false }, extra);
const CONV = "conv1";

// One of my phones is looking at a DM with Sam: I have `mine`, Sam has `sams`.
function setup() {
  const store = memStore();
  const myPhone = dev(), sams = [dev()];
  const keys = { me: [myPhone], other: sams };
  assert.equal(KW.checkChat(store, CONV, keys), null, "first look only records");
  assert.deepEqual(KW.checkAccount(store, [myPhone.device_id], myPhone.device_id), [], "first look only records");
  store.set(KW.keys.verified(CONV), "12345 67890");
  return { store, myPhone, keys };
}
const accountIds = (keys) => keys.me.filter((b) => !b.removed).map((b) => b.device_id);

test("first load on a fresh device records without warning", () => {
  const store = memStore();
  const me = dev(), other = dev(), extra = dev();
  assert.equal(KW.checkChat(store, CONV, { me: [me, extra], other: [other] }), null);
  assert.deepEqual(KW.checkAccount(store, [me.device_id, extra.device_id], me.device_id), []);
  assert.equal(store.get(KW.keys.change(CONV)), null);
  // and nothing changed since: still quiet
  assert.equal(KW.checkChat(store, CONV, { me: [me, extra], other: [other] }), null);
  assert.deepEqual(KW.checkAccount(store, [me.device_id, extra.device_id], me.device_id), []);
});

test("a device added to MY account triggers the per-chat notice and the account notice", () => {
  const { store, myPhone, keys } = setup();
  const intruder = dev();
  const now = { me: [myPhone, intruder], other: keys.other };
  assert.equal(KW.checkChat(store, CONV, now), "me");
  assert.equal(store.get(KW.keys.change(CONV)), "me", "per-chat 'security code changed'");
  assert.equal(store.get(KW.keys.verified(CONV)), null, "verified dropped");
  assert.deepEqual(KW.checkAccount(store, accountIds(now), myPhone.device_id), [intruder.device_id], "account notice");
  // seen once: no repeat
  assert.deepEqual(KW.checkAccount(store, accountIds(now), myPhone.device_id), []);
  assert.equal(KW.checkChat(store, CONV, now), null);
});

test("a device added to the other person's account triggers the per-chat notice only", () => {
  const { store, myPhone, keys } = setup();
  const now = { me: keys.me, other: keys.other.concat(dev()) };
  assert.equal(KW.checkChat(store, CONV, now), "other");
  assert.equal(store.get(KW.keys.change(CONV)), "other");
  assert.equal(store.get(KW.keys.verified(CONV)), null);
  assert.deepEqual(KW.checkAccount(store, accountIds(now), myPhone.device_id), [], "not my account");
});

test("removing a device on either side changes the code too, without an account notice", () => {
  const a = setup();
  const meBefore = a.keys.me.concat(dev());
  // re-baseline with two devices of mine, then remove one
  KW.checkChat(a.store, CONV, { me: meBefore, other: a.keys.other });
  KW.checkAccount(a.store, accountIds({ me: meBefore }), a.myPhone.device_id);
  a.store.del(KW.keys.change(CONV));
  const after = { me: [meBefore[0], Object.assign({}, meBefore[1], { removed: true })], other: a.keys.other };
  assert.equal(KW.checkChat(a.store, CONV, after), "me");
  assert.deepEqual(KW.checkAccount(a.store, accountIds(after), a.myPhone.device_id), []);
  const b = setup();
  assert.equal(KW.checkChat(b.store, CONV, { me: b.keys.me, other: [Object.assign({}, b.keys.other[0], { removed: true }), dev()] }), "other");
});

test("this device's own new identity isn't reported as a new device", () => {
  const { store, myPhone } = setup();
  const reborn = dev();   // removed elsewhere, this phone made new keys
  assert.deepEqual(KW.checkAccount(store, [reborn.device_id], reborn.device_id), []);
  assert.deepEqual(KW.checkAccount(store, [reborn.device_id, myPhone.device_id], reborn.device_id), [myPhone.device_id]);
});

test("a pending 'other' notice isn't downgraded by a later change of mine", () => {
  const { store, keys } = setup();
  const step1 = { me: keys.me, other: keys.other.concat(dev()) };
  assert.equal(KW.checkChat(store, CONV, step1), "other");
  assert.equal(KW.checkChat(store, CONV, { me: keys.me.concat(dev()), other: step1.other }), "me");
  assert.equal(store.get(KW.keys.change(CONV)), "other");
});

test("the earlier stored format (other person's keys only) carries over", () => {
  const store = memStore();
  const me = dev(), other = dev();
  store.set(KW.keys.legacy(CONV), KW.fingerprint([other]));
  assert.equal(KW.checkChat(store, CONV, { me: [me], other: [other] }), null, "my side had no baseline: recorded");
  assert.equal(store.get(KW.keys.legacy(CONV)), null);
  assert.equal(KW.checkChat(store, CONV, { me: [me, dev()], other: [other] }), "me");
  const s2 = memStore();
  s2.set(KW.keys.legacy(CONV), KW.fingerprint([other]));
  assert.equal(KW.checkChat(s2, CONV, { me: [me], other: [dev()] }), "other");
});

test("no baseline while one side has no devices", () => {
  const store = memStore();
  const me = dev();
  assert.equal(KW.checkChat(store, CONV, { me: [me], other: [] }), null);
  assert.equal(store.get(KW.keys.code(CONV)), null);
  assert.equal(KW.checkChat(store, CONV, { me: [me], other: [dev()] }), null, "their first device isn't a 'change'");
});
