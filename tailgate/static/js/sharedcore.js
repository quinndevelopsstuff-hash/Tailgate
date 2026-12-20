// Orbit Phase E4: the pure logic behind the audience picker, the Files-tab
// previews and "What's new". No DOM, no network: the same file runs in the
// app (window.OrbitSharedCore) and in Node's tests (require).
(function (root) {
  "use strict";

  // ---------- the audience picker ----------
  // The poster MUST choose: nothing is preselected the first time, and the
  // last audience is remembered on this device (uids only) and preselected
  // next time, limited to the people who can still be picked.
  const AUDIENCE_KEY = "orbit.audience.v1";
  const UID = /^[A-Za-z0-9_-]{1,64}$/;

  // storage: a localStorage-like object ({getItem, setItem}).
  function recall(storage) {
    try {
      const v = JSON.parse(storage.getItem(AUDIENCE_KEY) || "null");
      return Array.isArray(v) ? v.filter((u) => typeof u === "string" && UID.test(u)) : [];
    } catch (_e) {
      return [];
    }
  }
  function remember(storage, uids) {
    const clean = [...new Set(uids)].filter((u) => typeof u === "string" && UID.test(u));
    try { storage.setItem(AUDIENCE_KEY, JSON.stringify(clean)); } catch (_e) { /* private mode: not remembered */ }
    return clean;
  }
  // candidates: [{uid, name}] (who can be picked right now). -> Set of uids
  function initialSelection(candidates, remembered) {
    const can = new Set(candidates.map((c) => c.uid));
    return new Set((remembered || []).filter((u) => can.has(u)));
  }
  // "Everyone": a quick way to tick everyone currently listed. It's a
  // selection like any other; the audience is always an explicit list.
  const everyone = (candidates) => new Set(candidates.map((c) => c.uid));
  // Can Post be pressed? -> null, or why not ("none" | "too_many")
  function whyNot(selection, max) {
    if (!selection || selection.size === 0) return "none";
    if (selection.size > max) return "too_many";
    return null;
  }

  // ---------- Files-tab previews ----------
  // The server never makes previews any more. The phone decrypts a file and
  // shows it inline only when its BYTES are JPEG, PNG, GIF or WebP; the type
  // the sender wrote in the envelope only decides whether it's worth trying
  // (and small enough).
  const PREVIEW_TYPES = ["image/jpeg", "image/png", "image/gif", "image/webp"];
  const PREVIEW_MAX = 10 * 1024 * 1024;
  function sniffImage(b) {
    if (!b || b.length < 12) return null;
    if (b[0] === 0xFF && b[1] === 0xD8 && b[2] === 0xFF) return "image/jpeg";
    if (b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4E && b[3] === 0x47 && b[4] === 0x0D && b[5] === 0x0A && b[6] === 0x1A && b[7] === 0x0A) return "image/png";
    if (b[0] === 0x47 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x38 && (b[4] === 0x37 || b[4] === 0x39) && b[5] === 0x61) return "image/gif";
    if (b[0] === 0x52 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x46 && b[8] === 0x57 && b[9] === 0x45 && b[10] === 0x42 && b[11] === 0x50) return "image/webp";
    return null;
  }
  // Before decrypting: is this file worth trying to preview?
  const mayPreview = (plain) => !!plain && PREVIEW_TYPES.includes(plain.mime) && plain.size > 0 && plain.size <= PREVIEW_MAX;
  // After decrypting: the MIME type to show it as, or null (a download only).
  const previewMime = (head) => sniffImage(head);

  // ---------- What's new ----------
  const SEEN_KEY = "orbit.whatsnew.seen";
  function lastSeen(storage) {
    try {
      const n = Number(storage.getItem(SEEN_KEY));
      return Number.isInteger(n) && n >= 0 ? n : 0;
    } catch (_e) {
      return 0;
    }
  }
  // The dot on the menu row: the latest version is newer than the last one
  // this device has seen.
  const hasUnseen = (latest, seen) => Number.isInteger(latest) && latest > seen;
  // Which versions get a "NEW" pill.
  const isNew = (version, seen) => version > seen;
  // Opening What's new: everything up to `latest` is seen.
  function markSeen(storage, latest) {
    try { storage.setItem(SEEN_KEY, String(latest)); } catch (_e) { /* not remembered */ }
  }

  const api = {
    AUDIENCE_KEY, recall, remember, initialSelection, everyone, whyNot,
    PREVIEW_TYPES, PREVIEW_MAX, sniffImage, mayPreview, previewMime,
    SEEN_KEY, lastSeen, hasUnseen, isNew, markSeen,
  };
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.OrbitSharedCore = api;
})(typeof self !== "undefined" ? self : globalThis);
