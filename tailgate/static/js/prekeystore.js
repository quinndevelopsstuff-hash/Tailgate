// Orbit daily keys on the phone (Phase E3.5). Pure logic over a small async
// backend ({ list, get, put, del }: an IndexedDB store in the app, a Map in
// tests), so Node tests exactly what the app runs.
//
// Record (one per daily key, keyed by prekeyId):
//   { version: 1, prekeyId, deviceId, notBefore, notAfter, xPub, sig, pkcs8,
//     uploaded? }
// uploaded: true once the server acknowledged it (markUploaded). Only
// records without it are sent, so a top-up never re-sends a key the server
// already has (the server refuses a NEW key whose window began more than an
// hour ago; an unchanged re-send is skipped there too, for older phones).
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
  // to send, oldest first: every unexpired, verified key of this device the
  // server hasn't acknowledged yet], made: n, failed: bool }.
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
      .filter((r) => r.deviceId === device.deviceId && r.notAfter > serverNow && r.version === 1 && r.pkcs8 instanceof Uint8Array
        && r.uploaded !== true)
      .sort((a, b) => a.notBefore - b.notBefore)
      .map(publicOf);
    return { upload, made, failed };
  }

  // The server acknowledged these (an ok answer to the batch that held
  // them): mark each so it isn't sent again. Call ONLY after an ok; after
  // unknown_device or any failure leave them unmarked, so they're retried.
  // A mark that fails to save just means one more (harmless) re-send.
  async function markUploaded(backend, prekeyIds) {
    for (const id of prekeyIds) {
      try {
        const r = await backend.get(id);
        if (r && r.prekeyId === id && r.uploaded !== true) await backend.put(Object.assign({}, r, { uploaded: true }));
      } catch (_e) { /* retried next time */ }
    }
  }

  // The server's list of this device's unexpired keys it holds. A record on
  // it is acknowledged (marked, even if this phone never saw the ok: an
  // older page, or a lost answer). A record marked uploaded that isn't on it
  // (the server lost it, e.g. restored from a backup) is unmarked, so the
  // next top-up sends it again; the server takes any key whose window hasn't
  // ended. Returns { marked, unmarked } (ids). Without a list (an older
  // server) nothing changes.
  async function reconcile(backend, deviceId, storedIds, serverNow) {
    const out = { marked: [], unmarked: [] };
    if (!Array.isArray(storedIds)) return out;
    const have = new Set(storedIds);
    for (const r of await backend.list()) {
      if (r.deviceId !== deviceId || r.notAfter <= serverNow) continue;
      const on = have.has(r.prekeyId);
      if (on === (r.uploaded === true)) continue;
      try {
        const next = Object.assign({}, r);
        if (on) next.uploaded = true; else delete next.uploaded;
        await backend.put(next);
        (on ? out.marked : out.unmarked).push(r.prekeyId);
      } catch (_e) { /* tried again next time */ }
    }
    return out;
  }

  // The server refused a batch for its window rules (bad_window, overlap,
  // conflict): delete this device's records that were never acknowledged and
  // whose window has already started, so the next top-up makes fresh ones
  // from now. If that leaves nothing covering now, the later never-
  // acknowledged ones go too (the top-up continues after the newest key, so
  // they would keep the gap). Safe: a key the server never stored was never
  // handed to anyone, so nothing was encrypted to it. Returns deleted ids.
  async function dropUnacknowledged(backend, deviceId, serverNow) {
    const mine = (await backend.list()).filter((r) => r.deviceId === deviceId && r.notAfter > serverNow);
    const unacked = (r) => r.uploaded !== true;
    let gone = mine.filter((r) => unacked(r) && r.notBefore <= serverNow);
    const left = mine.filter((r) => !gone.includes(r));
    if (!left.some((r) => r.notBefore <= serverNow && serverNow < r.notAfter)) {
      // nothing covers now: later unacknowledged keys would only push the
      // next new key past the gap (and block one for now by overlap).
      // Acknowledged ones stay: the server has them.
      gone = gone.concat(left.filter(unacked));
    }
    const ids = [];
    for (const r of gone) {
      try { await backend.del(r.prekeyId); ids.push(r.prekeyId); } catch (_e) { /* tried again next time */ }
    }
    return ids;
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

  const api = { plan, topUp, markUploaded, reconcile, dropUnacknowledged, due, sweep, open, publicOf, DAY, AHEAD, MARGIN };
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.OrbitPrekeys = api;
})(typeof self !== "undefined" ? self : globalThis);
