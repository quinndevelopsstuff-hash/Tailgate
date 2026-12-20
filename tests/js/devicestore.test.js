// Device key storage (tailgate/static/js/devicestore.js), the same file the
// app runs, over Node's WebCrypto. The backend stand-in keeps records through
// structuredClone, like IndexedDB does, and survives "relaunches" (a fresh
// module instance). Run from the repo root:
//   node --test tests/js/devicestore.test.js
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");

const E = require("../../tailgate/static/js/e2ee.js");
const { withPrekey } = require("./v3_helpers.js");
const STORE_PATH = require.resolve("../../tailgate/static/js/devicestore.js");
// A relaunch: drop the module from require's cache and load it again.
function freshStore() {
  delete require.cache[STORE_PATH];
  return require(STORE_PATH);
}

// IndexedDB stand-in: one record plus the v1 mark, cloned in and out.
function memBackend() {
  const m = new Map();
  return {
    m,
    has: async () => m.has("device"),
    get: async () => (m.has("device") ? structuredClone(m.get("device")) : null),
    put: async (rec) => { m.set("device", structuredClone(rec)); m.delete("mark"); },
    mark: async (v) => { m.set("mark", structuredClone(v)); },
    getMark: async () => m.get("mark") || null,
  };
}

const sender = (d) => ({ deviceId: d.deviceId, edPriv: d.edPriv });
const CONV = "AAAAAAAAAAAAAAAAAAAAAAAA";

test("first run: no record -> 'none'", async () => {
  const DS = freshStore();
  assert.deepEqual(await DS.load(E, memBackend()), { state: "none" });
});

test("save -> relaunch (fresh module) -> same device, keys work", async () => {
  const be = memBackend();
  const created = await freshStore().create(E, be, 1700000000000);
  assert.equal(created.version, 2);
  assert.equal(created.xPriv.extractable, false);
  assert.equal(created.edPriv.extractable, false);
  assert.ok(await E.verifyBundle(created.bundle));

  const DS = freshStore();
  const r = await DS.load(E, be);
  assert.equal(r.state, "ok");
  assert.equal(r.legacy, false);
  assert.equal(r.device.deviceId, created.deviceId);
  assert.equal(r.device.createdAt, 1700000000000);
  assert.deepEqual(r.device.bundle, created.bundle);
  assert.equal(r.device.xPriv.extractable, false);
  assert.equal(r.device.edPriv.extractable, false);

  // the reloaded keys still pass the self-check (a signature and an X25519
  // agreement), and what the device signed before the relaunch verifies
  // against the same bundle as what it signs after: daily keys made before
  // and after carry valid signatures
  assert.ok(await E.checkDeviceKeys(r.device));
  const before = (await E.generatePrekey(created, 1700000000000)).prekey;
  const after = (await E.generatePrekey(r.device, 1700000000000)).prekey;
  for (const pk of [before, after]) assert.ok(await E.verifyPrekey(pk, created.deviceId, created.bundle.ed25519_pub));
  // and a message it seals verifies for the other side
  const rcv = await withPrekey(await E.generateDevice());
  const keys = new Map([[created.deviceId, created.bundle.ed25519_pub]]);
  const env = await E.encryptV3("dm", { conv: CONV }, sender(r.device), [rcv.rcpt], { kind: "text", body: "again", reply_to: null });
  assert.equal((await E.openEnvelope(env, { scope: "dm", conv: CONV }, rcv.me, keys, new Map(), "m2")).plain.body, "again");

  // and again: loading is repeatable
  assert.equal((await freshStore().load(E, be)).device.deviceId, created.deviceId);
});

test("v2 record format: exactly the documented fields, private keys as PKCS#8 bytes", async () => {
  const be = memBackend();
  const d = await freshStore().create(E, be);
  const rec = be.m.get("device");
  assert.deepEqual(Object.keys(rec).sort(), ["bundle", "createdAt", "deviceId", "edPkcs8", "version", "xPkcs8"]);
  assert.equal(rec.version, 2);
  assert.equal(rec.deviceId, d.deviceId);
  assert.ok(rec.xPkcs8 instanceof Uint8Array && rec.edPkcs8 instanceof Uint8Array);
  // no CryptoKey objects stored
  for (const v of Object.values(rec)) assert.ok(!(v instanceof CryptoKey));
  // the bytes re-import as non-extractable keys that match the bundle
  const k = await E.importDeviceKeys(rec.xPkcs8, rec.edPkcs8);
  assert.equal(k.xPriv.extractable, false);
  assert.ok(await E.checkDeviceKeys({ bundle: rec.bundle, xPriv: k.xPriv, edPriv: k.edPriv }));
});

test("corrupted record -> 'broken', never a silent new device", async () => {
  const cases = {
    "garbage bytes": (r) => { r.xPkcs8 = new Uint8Array(48).fill(7); },
    "truncated key": (r) => { r.edPkcs8 = r.edPkcs8.slice(0, 20); },
    "missing key": (r) => { delete r.xPkcs8; },
    "keys of another device": async (r) => {
      const other = await E.generateDeviceForStorage();
      r.edPkcs8 = other.edPkcs8;
    },
    "x25519 swapped": async (r) => {
      const other = await E.generateDeviceForStorage();
      r.xPkcs8 = other.xPkcs8;
    },
    "unknown version": (r) => { r.version = 3; },
    "not an object": (_r, be) => { be.m.set("device", "nonsense"); },
  };
  for (const [name, corrupt] of Object.entries(cases)) {
    const be = memBackend();
    await freshStore().create(E, be);
    const before = structuredClone(be.m.get("device"));
    const rec = be.m.get("device");
    await corrupt(rec, be);
    const r = await freshStore().load(E, be);
    assert.equal(r.state, "broken", name);
    assert.equal(r.reason, "import", name);
    assert.equal(r.device, undefined, name);
    // load() itself never writes: deciding to replace is the caller's job
    assert.equal(be.m.has("device"), true, name);
    assert.notDeepEqual(be.m.get("device"), before, name + " (sanity)");
  }
});

test("record that can't be read back -> 'broken' (read); storage down -> 'unavailable'", async () => {
  const be = memBackend();
  await freshStore().create(E, be);
  be.get = async () => { throw new Error("DataError"); };
  assert.deepEqual(await freshStore().load(E, be), { state: "broken", reason: "read" });

  const down = memBackend();
  down.has = async () => { throw new Error("InvalidStateError"); };
  assert.deepEqual(await freshStore().load(E, down), { state: "unavailable" });
});

test("create() verifies the read-back before returning a device", async () => {
  const DS = freshStore();
  // storage that silently loses what it was given
  const lossy = memBackend();
  lossy.put = async () => {};
  await assert.rejects(DS.create(E, lossy), (e) => e instanceof DS.StoreError && e.code === "verify_failed");
  // storage that mangles the bytes
  const mangling = memBackend();
  const put = mangling.put;
  mangling.put = async (rec) => put(Object.assign({}, rec, { xPkcs8: new Uint8Array(rec.xPkcs8.length) }));
  await assert.rejects(DS.create(E, mangling), (e) => e.code === "verify_failed");
  // storage that refuses to write
  const full = memBackend();
  full.put = async () => { throw new Error("QuotaExceededError"); };
  await assert.rejects(DS.create(E, full), (e) => e.code === "save_failed");
  // reads that fail right after the write
  const unreadable = memBackend();
  unreadable.get = async () => { throw new Error("DataError"); };
  await assert.rejects(DS.create(E, unreadable), (e) => e.code === "verify_failed");
});

test("v1 record (CryptoKeys) that works: used as-is, marked; once it fails it's 'legacy' broken", async () => {
  const g = await E.generateDevice(1690000000000);
  const be = memBackend();
  // a v1 record as E1 wrote it (Node can't structuredClone CryptoKeys the way
  // WebKit does, so it is stored by reference)
  be.m.set("device", { deviceId: g.deviceId, createdAt: g.createdAt, xPriv: g.xPriv, edPriv: g.edPriv, bundle: g.bundle });
  be.get = async () => (be.m.has("device") ? Object.assign({}, be.m.get("device")) : null);

  const r = await freshStore().load(E, be);
  assert.equal(r.state, "ok");
  assert.equal(r.legacy, true);
  assert.equal(r.device.version, 1);
  assert.equal(r.device.deviceId, g.deviceId);
  assert.equal(be.m.get("mark").deviceId, g.deviceId);
  // not converted: the stored record is untouched
  assert.equal(be.m.get("device").version, undefined);

  // the relaunch where WebKit can't read the CryptoKeys back
  be.get = async () => { throw new Error("DataError"); };
  assert.deepEqual(await freshStore().load(E, be), { state: "broken", reason: "legacy" });
  // or reads them but they don't work
  be.get = async () => Object.assign({}, be.m.get("device"), { xPriv: (await E.generateDevice()).xPriv });
  assert.deepEqual(await freshStore().load(E, be), { state: "broken", reason: "legacy" });

  // replacing it writes a v2 record and clears the mark
  be.get = async () => (be.m.has("device") ? structuredClone(be.m.get("device")) : null);
  const d = await freshStore().create(E, be);
  assert.equal(be.m.has("mark"), false);
  assert.equal((await freshStore().load(E, be)).device.deviceId, d.deviceId);
});

test("checkDeviceKeys: private keys must match the bundle", async () => {
  const a = await E.generateDevice(), b = await E.generateDevice();
  assert.equal(await E.checkDeviceKeys(a), true);
  assert.equal(await E.checkDeviceKeys({ bundle: a.bundle, xPriv: a.xPriv, edPriv: b.edPriv }), false);
  assert.equal(await E.checkDeviceKeys({ bundle: a.bundle, xPriv: b.xPriv, edPriv: a.edPriv }), false);
  assert.equal(await E.checkDeviceKeys({ bundle: a.bundle }), false);
});
