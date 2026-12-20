// Orbit key-change detection. Pure logic over a small key/value store
// (localStorage in the app, a Map in tests), so Node can test exactly what
// the app runs. No crypto here; a fingerprint is just the sorted Ed25519
// public keys of a person's ACTIVE devices.
//
// Per PERSON (Phase E2): one stored fingerprint per uid, shared by your DM
// with them and every group you're both in. When it changes, every chat you
// share with them shows "<name>'s security code changed" until you look at
// your safety code with them, and "verified" for them is dropped. Your own
// uid is tracked the same way ("Your security code changed").
//
// Per account: checkAccount compares this account's device ids with the list
// this device saw last time and reports ids it has never seen (not this
// device's own). The first look on a device only records the list.
//
// E1 kept one record per DM ("orbit-code:<conv>" = {me, other}, or before
// that "orbit-peer:<conv>" = the other person's fingerprint). migrateChat
// turns those into per-person baselines, so updating raises no false alarm
// (a device that really changed since still does).
(function (root) {
  "use strict";
  const active = (list) => (list || []).filter((b) => !b.removed);
  const fp = (list) => active(list).map((b) => b.ed25519_pub).sort().join(".");

  const K = {
    person: (uid) => "orbit-person:" + uid,
    changed: (uid) => "orbit-changed:" + uid,
    verified: (uid) => "orbit-verified-u:" + uid,
    account: "orbit-mydevices",
    // E1 (per DM), read once by migrateChat and then removed
    code: (conv) => "orbit-code:" + conv,
    legacy: (conv) => "orbit-peer:" + conv,
    change: (conv) => "orbit-keychange:" + conv,
    verifiedConv: (conv) => "orbit-verified:" + conv,
  };

  function parse(text) {
    try { const v = JSON.parse(text); return v && typeof v === "object" ? v : null; } catch (_e) { return null; }
  }

  // E1's per-DM records -> per-person baselines (only where none exists yet).
  function migrateChat(store, conv, meUid, otherUid) {
    const code = parse(store.get(K.code(conv)));
    const peer = store.get(K.legacy(conv));
    const other = (code && code.other) || peer || null;
    const mine = code && code.me;
    if (other && otherUid && !store.get(K.person(otherUid))) store.set(K.person(otherUid), other);
    if (mine && meUid && !store.get(K.person(meUid))) store.set(K.person(meUid), mine);
    const verified = store.get(K.verifiedConv(conv));
    if (verified && otherUid && !store.get(K.verified(otherUid))) store.set(K.verified(otherUid), verified);
    const pending = store.get(K.change(conv));
    if (pending === "other" || pending === "1") { if (otherUid) store.set(K.changed(otherUid), "1"); }
    else if (pending === "me" && meUid) store.set(K.changed(meUid), "1");
    for (const k of [K.code(conv), K.legacy(conv), K.verifiedConv(conv), K.change(conv)]) store.del(k);
  }

  // A person's active devices as seen now. Returns true if they changed
  // since the stored baseline (then: pending notice set, verified dropped).
  // No devices yet: no baseline, no notice.
  function checkPerson(store, uid, bundles) {
    const now = fp(bundles);
    if (!now) return false;
    const prev = store.get(K.person(uid));
    store.set(K.person(uid), now);
    if (!prev || prev === now) return false;
    store.set(K.changed(uid), "1");
    store.del(K.verified(uid));
    return true;
  }

  const changed = (store, uid) => store.get(K.changed(uid)) === "1";
  const clearChanged = (store, uid) => store.del(K.changed(uid));
  const isVerified = (store, uid, code) => !!code && store.get(K.verified(uid)) === code;
  const markVerified = (store, uid, code) => store.set(K.verified(uid), code);

  // ids: this account's active device ids; ownId: this device's id.
  // Returns the ids never seen before on this device ([] on the first look).
  function checkAccount(store, ids, ownId) {
    const prevText = store.get(K.account);
    const prev = prevText ? parse(prevText) : null;
    store.set(K.account, JSON.stringify(ids.slice().sort()));
    if (!Array.isArray(prev)) return [];
    const known = new Set(prev);
    return ids.filter((id) => id !== ownId && !known.has(id));
  }

  const api = { checkPerson, migrateChat, changed, clearChanged, isVerified, markVerified, checkAccount, fingerprint: fp, keys: K };
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.OrbitKeyWatch = api;
})(typeof self !== "undefined" ? self : globalThis);
