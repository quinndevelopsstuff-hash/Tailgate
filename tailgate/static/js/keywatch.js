// Orbit key-change detection (Phase E1). Pure logic over a small key/value
// store (localStorage in the app, a Map in tests), so Node can test exactly
// what the app runs. No crypto here; fingerprints are just the sorted
// Ed25519 public keys of ACTIVE devices.
//
// Per chat: the safety code covers BOTH people's devices, so a device added
// to or removed from EITHER account changes it. checkChat compares with what
// this device saw last time, marks the chat ("other" or "me") and drops
// "verified".
//
// Per account: checkAccount compares this account's device ids with the list
// this device saw last time and reports ids it has never seen (not this
// device's own). The first look on a device only records the list.
(function (root) {
  "use strict";
  const active = (list) => (list || []).filter((b) => !b.removed);
  const fp = (list) => active(list).map((b) => b.ed25519_pub).sort().join(".");

  const K = {
    code: (conv) => "orbit-code:" + conv,
    legacy: (conv) => "orbit-peer:" + conv,   // E1's first format: the other person's keys only
    change: (conv) => "orbit-keychange:" + conv,
    verified: (conv) => "orbit-verified:" + conv,
    account: "orbit-mydevices",
  };

  function parse(text) {
    try { const v = JSON.parse(text); return v && typeof v === "object" ? v : null; } catch (_e) { return null; }
  }

  // keys: { me: [bundle], other: [bundle] }. Returns "other", "me" or null.
  function checkChat(store, conv, keys) {
    const now = { me: fp(keys.me), other: fp(keys.other) };
    if (!now.other || !now.me) return null;   // not set up on one side yet: no baseline
    let prev = parse(store.get(K.code(conv)));
    if (!prev) {
      const legacy = store.get(K.legacy(conv));
      if (legacy) prev = { me: null, other: legacy };   // my side unknown: record it, don't warn on it
    }
    let changed = null;
    if (prev) {
      if (prev.other && prev.other !== now.other) changed = "other";
      else if (prev.me && prev.me !== now.me) changed = "me";
    }
    if (changed) {
      // "other" wins over "me" if both are pending
      if (!(changed === "me" && store.get(K.change(conv)) === "other")) store.set(K.change(conv), changed);
      store.del(K.verified(conv));
    }
    store.set(K.code(conv), JSON.stringify(now));
    store.del(K.legacy(conv));
    return changed;
  }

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

  const api = { checkChat, checkAccount, fingerprint: fp, keys: K };
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.OrbitKeyWatch = api;
})(typeof self !== "undefined" ? self : globalThis);
