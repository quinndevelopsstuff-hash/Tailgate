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
const ME = "uid-me", SAM = "uid-sam", CONV = "conv1";
const ids = (list) => list.filter((b) => !b.removed).map((b) => b.device_id);

test("first look records without warning, for people and for the account", () => {
  const store = memStore();
  const mine = [dev(), dev()], sams = [dev()];
  assert.equal(KW.checkPerson(store, SAM, sams), false);
  assert.equal(KW.checkPerson(store, ME, mine), false);
  assert.deepEqual(KW.checkAccount(store, ids(mine), mine[0].device_id), []);
  assert.equal(KW.changed(store, SAM), false);
  assert.equal(KW.checkPerson(store, SAM, sams), false, "unchanged: still quiet");
  assert.deepEqual(KW.checkAccount(store, ids(mine), mine[0].device_id), []);
});

test("a changed device of a person sets their notice (shared by every chat with them) and drops verified", () => {
  const store = memStore();
  const sams = [dev()];
  KW.checkPerson(store, SAM, sams);
  KW.markVerified(store, SAM, "11111 22222");
  assert.equal(KW.isVerified(store, SAM, "11111 22222"), true);
  assert.equal(KW.checkPerson(store, SAM, sams.concat(dev())), true, "added");
  assert.equal(KW.changed(store, SAM), true);
  assert.equal(KW.isVerified(store, SAM, "11111 22222"), false);
  KW.clearChanged(store, SAM);
  assert.equal(KW.checkPerson(store, SAM, [Object.assign({}, sams[0], { removed: true }), dev()]), true, "removed + new");
  assert.equal(KW.changed(store, SAM), true);
});

test("a device added to MY account triggers my notice and the account notice", () => {
  const store = memStore();
  const phone = dev();
  KW.checkPerson(store, ME, [phone]);
  KW.checkAccount(store, [phone.device_id], phone.device_id);
  const intruder = dev();
  assert.equal(KW.checkPerson(store, ME, [phone, intruder]), true);
  assert.equal(KW.changed(store, ME), true);
  assert.deepEqual(KW.checkAccount(store, [phone.device_id, intruder.device_id], phone.device_id), [intruder.device_id]);
  assert.deepEqual(KW.checkAccount(store, [phone.device_id, intruder.device_id], phone.device_id), [], "seen once: no repeat");
});

test("a device added to the other person's account: their notice only, no account notice", () => {
  const store = memStore();
  const phone = dev(), sams = [dev()];
  KW.checkPerson(store, ME, [phone]);
  KW.checkPerson(store, SAM, sams);
  KW.checkAccount(store, [phone.device_id], phone.device_id);
  assert.equal(KW.checkPerson(store, SAM, sams.concat(dev())), true);
  assert.equal(KW.checkPerson(store, ME, [phone]), false);
  assert.equal(KW.changed(store, ME), false);
  assert.deepEqual(KW.checkAccount(store, [phone.device_id], phone.device_id), []);
});

test("this device's own new identity isn't reported as a new device", () => {
  const store = memStore();
  const old = dev(), reborn = dev();
  KW.checkAccount(store, [old.device_id], old.device_id);
  assert.deepEqual(KW.checkAccount(store, [reborn.device_id], reborn.device_id), []);
  assert.deepEqual(KW.checkAccount(store, [reborn.device_id, old.device_id], reborn.device_id), [old.device_id]);
});

test("a migrated E1 record doesn't warn; a device that changed since does", () => {
  for (const format of ["code", "peer"]) {
    const store = memStore();
    const phone = dev(), sams = [dev()];
    if (format === "code") store.set(KW.keys.code(CONV), JSON.stringify({ me: KW.fingerprint([phone]), other: KW.fingerprint(sams) }));
    else store.set(KW.keys.legacy(CONV), KW.fingerprint(sams));
    store.set(KW.keys.verifiedConv(CONV), "12345 67890");
    KW.migrateChat(store, CONV, ME, SAM);
    assert.equal(store.get(KW.keys.code(CONV)), null, format + ": E1 records removed");
    assert.equal(store.get(KW.keys.legacy(CONV)), null);
    assert.equal(KW.checkPerson(store, SAM, sams), false, format + ": same devices, no alarm");
    assert.equal(KW.checkPerson(store, ME, [phone]), false);
    assert.equal(KW.isVerified(store, SAM, "12345 67890"), true, format + ": verified carried over");
    assert.equal(KW.checkPerson(store, SAM, sams.concat(dev())), true, format + ": a real change still warns");
    assert.equal(KW.isVerified(store, SAM, "12345 67890"), false);
  }
  // a pending E1 notice carries over to the person
  const store = memStore();
  store.set(KW.keys.change(CONV), "other");
  KW.migrateChat(store, CONV, ME, SAM);
  assert.equal(KW.changed(store, SAM), true);
});

test("migration never overwrites a per-person baseline that already exists", () => {
  const store = memStore();
  const sams = [dev()], newer = [dev()];
  KW.checkPerson(store, SAM, newer);
  store.set(KW.keys.legacy(CONV), KW.fingerprint(sams));   // an older DM record
  KW.migrateChat(store, CONV, ME, SAM);
  assert.equal(KW.checkPerson(store, SAM, newer), false);
});

test("no baseline while a person has no devices", () => {
  const store = memStore();
  assert.equal(KW.checkPerson(store, SAM, []), false);
  assert.equal(store.get(KW.keys.person(SAM)), null);
  assert.equal(KW.checkPerson(store, SAM, [dev()]), false, "their first device isn't a 'change'");
});
