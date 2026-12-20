// Orbit device key storage (E1 fix). Pure logic over a tiny async backend
// ({ has, get, put }: IndexedDB in the app, a Map in tests), so Node tests
// exactly what the app runs. Optional: { mark, getMark } for v1 records.
//
// Record format v2 (what create() writes):
//   { version: 2, deviceId, createdAt, bundle, xPkcs8, edPkcs8 }
// xPkcs8 / edPkcs8 are the X25519 and Ed25519 private keys as PKCS#8 bytes
// (Uint8Array). They are only ever read back here and re-imported as
// NON-extractable CryptoKeys; they are never sent anywhere, logged, or put
// in localStorage. Why bytes and not CryptoKeys: iPhone home-screen apps can
// fail to read back CryptoKey objects stored in IndexedDB after a relaunch.
//
// Format v1 (E1): { deviceId, createdAt, bundle, xPriv, edPriv } with
// non-extractable CryptoKeys, which can't be converted. A v1 record that
// still works keeps being used, and load() writes a small mark next to it
// (backend.mark) so that once it stops loading (even if it can't be read at
// all) it's reported as an old-format record; then it's "broken" like any
// unreadable record and create() replaces it (backend.put clears the mark).
//
// load() -> { state: "none" }                       no record: first run
//         | { state: "ok", device, legacy }         keys imported and checked
//         | { state: "broken", reason }             a record exists but can't be used
//         | { state: "unavailable" }                storage itself failed: decide nothing
// create() -> device, after writing the record, reading it back from storage,
// re-importing it and checking a signature and an X25519 derivation. Throws
// StoreError("verify_failed" | "save_failed") instead of returning a device
// that would be lost.
(function (root) {
  "use strict";

  class StoreError extends Error {
    constructor(code) { super(code); this.code = code; }
  }
  const B64URL = /^[A-Za-z0-9_-]+$/;
  const isBytes = (v) => v instanceof Uint8Array && v.length > 0 && v.length <= 256;
  const isKey = (v) => typeof CryptoKey !== "undefined" ? v instanceof CryptoKey : !!(v && v.type === "private");
  function okBundle(b, deviceId) {
    return !!b && typeof b === "object" && b.device_id === deviceId
      && typeof b.x25519_pub === "string" && B64URL.test(b.x25519_pub)
      && typeof b.ed25519_pub === "string" && B64URL.test(b.ed25519_pub)
      && typeof b.bundle_sig === "string" && Number.isFinite(b.created_at);
  }
  const okHead = (rec) => !!rec && typeof rec === "object" && typeof rec.deviceId === "string"
    && B64URL.test(rec.deviceId) && Number.isFinite(rec.createdAt) && okBundle(rec.bundle, rec.deviceId);

  // record -> usable device, or null. Never throws.
  async function open(E, rec) {
    try {
      if (!okHead(rec)) return null;
      let keys;
      if (rec.version === 2) {
        if (!isBytes(rec.xPkcs8) || !isBytes(rec.edPkcs8)) return null;
        keys = await E.importDeviceKeys(rec.xPkcs8, rec.edPkcs8);
      } else if (rec.version === undefined && isKey(rec.xPriv) && isKey(rec.edPriv)) {
        keys = { xPriv: rec.xPriv, edPriv: rec.edPriv };
      } else {
        return null;
      }
      const dev = { version: rec.version === 2 ? 2 : 1, deviceId: rec.deviceId, createdAt: rec.createdAt, bundle: rec.bundle, xPriv: keys.xPriv, edPriv: keys.edPriv };
      return (await E.checkDeviceKeys(dev)) ? dev : null;
    } catch (_e) {
      return null;
    }
  }

  async function load(E, backend) {
    let has;
    try { has = await backend.has(); } catch (_e) { return { state: "unavailable" }; }
    if (!has) return { state: "none" };
    // a v1 record that failed to even read back is recognised by its mark
    const marked = async () => { try { return !!(backend.getMark && await backend.getMark()); } catch (_e) { return false; } };
    let rec;
    try { rec = await backend.get(); } catch (_e) { rec = null; }
    if (!rec) return { state: "broken", reason: (await marked()) ? "legacy" : "read" };
    const legacy = typeof rec === "object" && rec.version === undefined && ("xPriv" in rec || "edPriv" in rec);
    const device = await open(E, rec);
    if (!device) return { state: "broken", reason: legacy || (await marked()) ? "legacy" : "import" };
    if (legacy && backend.mark) { try { await backend.mark({ deviceId: rec.deviceId, seenAt: Date.now() }); } catch (_e) { /* best effort */ } }
    return { state: "ok", device, legacy };
  }

  async function create(E, backend, now) {
    const g = await E.generateDeviceForStorage(now);
    const rec = { version: 2, deviceId: g.deviceId, createdAt: g.createdAt, bundle: g.bundle, xPkcs8: g.xPkcs8, edPkcs8: g.edPkcs8 };
    try { await backend.put(rec); } catch (_e) { throw new StoreError("save_failed"); }
    // read it back from storage, not from memory
    let back;
    try { back = await backend.get(); } catch (_e) { throw new StoreError("verify_failed"); }
    if (!back || back.version !== 2 || back.deviceId !== rec.deviceId) throw new StoreError("verify_failed");
    const device = await open(E, back);
    if (!device) throw new StoreError("verify_failed");
    return device;
  }

  const api = { load, create, StoreError };
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.OrbitDeviceStore = api;
})(typeof self !== "undefined" ? self : globalThis);
