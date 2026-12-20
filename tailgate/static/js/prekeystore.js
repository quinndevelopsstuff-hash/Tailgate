// Orbit daily keys on the phone (Phase E3.5). Pure logic over a small async
// backend ({ list, get, put, del }: an IndexedDB store in the app, a Map in
// tests), so Node tests exactly what the app runs.
//
// Record (one per daily key, keyed by prekeyId):
//   { version: 1, prekeyId, deviceId, notBefore, notAfter, xPub, sig, pkcs8 }
// pkcs8 is the private half as PKCS#8 bytes (Uint8Array), the same way as
// the device's own keys (devicestore.js): it's only ever read back here and
// imported as a NON-extractable key, never sent anywhere, logged or put in
// localStorage.
//
// topUp: keeps 7 days of daily keys ahead of the SERVER's time, in
// back-to-back 24-hour windows (the next one starts exactly where the last
// one ends). Each new key is written, read back from storage, re-imported
// and checked (its private half must match its public half, and its
// signature must verify) BEFORE its public half may be uploaded; the first
// one that fails is deleted and the top-up stops there, so nothing after a
// gap is made either.
//
// sweep: deletes a private daily key once the server's time is past
// notAfter + message lifetime + 2 hours (26 hours with the 24-hour
// lifetime): by then every message wrapped to it has expired on the server.
// It only runs while Orbit is open (on open and every hour).
(function (root) {
  "use strict";
  const DAY = 24 * 60 * 60 * 1000;
  const AHEAD = 7 * DAY;           // keep this much covered
  const START_SLACK = 60 * 1000;   // a first window starts a minute early, so it's current at once
  const MARGIN = 2 * 60 * 60 * 1000;
  const MAX_UNEXPIRED = 8;         // the server's per-device limit

  const publicOf = (r) => ({ device_id: r.deviceId, prekey_id: r.prekeyId, x25519_pub: r.xPub,
    not_before: r.notBefore, not_after: r.notAfter, sig: r.sig });

  // The windows to create now: [{notBefore, notAfter}], back to back after
  // this device's newest unexpired key (or starting now), until serverNow +
  // 7 days is covered, never more than 8 unexpired in all.
  function plan(records, deviceId, serverNow) {
    const live = records.filter((r) => r.deviceId === deviceId && r.notAfter > serverNow);
    let end = live.length ? Math.max(...live.map((r) => r.notAfter)) : serverNow - START_SLACK;
    let count = live.length;
    const out = [];
    while (end < serverNow + AHEAD && count < MAX_UNEXPIRED) {
      out.push({ notBefore: end, notAfter: end + DAY });
      end += DAY;
      count++;
    }
    return out;
  }

  // Does a record read back from storage hold a working key that matches
  // what was made? Never throws.
  async function verifyRecord(E, rec, want, device) {
    try {
      if (!rec || rec.version !== 1 || !(rec.pkcs8 instanceof Uint8Array)) return false;
      for (const k of ["prekeyId", "deviceId", "notBefore", "notAfter", "xPub", "sig"]) if (rec[k] !== want[k]) return false;
      const priv = await E.importPrekey(rec.pkcs8);
      if (!(await E.checkPrekeyPair(priv, rec.xPub))) return false;
      return await E.verifyPrekey(publicOf(rec), device.deviceId, device.bundle.ed25519_pub);
    } catch (_e) {
      return false;
    }
  }

  // device: { deviceId, edPriv, bundle }. Returns { upload: [public prekeys
  // to send, oldest first: every unexpired, verified key of this device],
  // made: n, failed: bool }.
  async function topUp(E, backend, device, serverNow) {
    let failed = false, made = 0;
    for (const w of plan(await backend.list(), device.deviceId, serverNow)) {
      const g = await E.generatePrekey(device, w.notBefore);
      const p = g.prekey;
      const rec = { version: 1, prekeyId: p.prekey_id, deviceId: p.device_id, notBefore: p.not_before, notAfter: p.not_after,
        xPub: p.x25519_pub, sig: p.sig, pkcs8: g.pkcs8 };
      let back = null;
      try { await backend.put(rec); back = await backend.get(rec.prekeyId); } catch (_e) { back = null; }
      if (!(await verifyRecord(E, back, rec, device))) {
        try { await backend.del(rec.prekeyId); } catch (_e) { /* it may not be there */ }
        failed = true;
        break;
      }
      made++;
    }
    const upload = (await backend.list())
      .filter((r) => r.deviceId === device.deviceId && r.notAfter > serverNow && r.version === 1 && r.pkcs8 instanceof Uint8Array)
      .sort((a, b) => a.notBefore - b.notBefore)
      .map(publicOf);
    return { upload, made, failed };
  }

  // The records whose private keys are due for deletion.
  function due(records, serverNow, lifetimeMs) {
    if (!Number.isFinite(lifetimeMs) || lifetimeMs <= 0) return [];   // no lifetime from the server: decide nothing
    return records.filter((r) => !(Number.isFinite(r.notAfter) && serverNow < r.notAfter + lifetimeMs + MARGIN));
  }
  // Deletes them; returns the deleted prekeyIds.
  async function sweep(backend, serverNow, lifetimeMs) {
    const gone = [];
    for (const r of due(await backend.list(), serverNow, lifetimeMs)) {
      await backend.del(r.prekeyId);
      gone.push(r.prekeyId);
    }
    return gone;
  }

  // The private half of one daily key: { priv (non-extractable), pub } or
  // null if it's gone (or unreadable).
  async function open(E, backend, prekeyId) {
    try {
      const r = await backend.get(prekeyId);
      if (!r || r.prekeyId !== prekeyId || !(r.pkcs8 instanceof Uint8Array)) return null;
      return { priv: await E.importPrekey(r.pkcs8), pub: r.xPub };
    } catch (_e) {
      return null;
    }
  }

  const api = { plan, topUp, due, sweep, open, publicOf, DAY, AHEAD, MARGIN };
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.OrbitPrekeys = api;
})(typeof self !== "undefined" ? self : globalThis);
