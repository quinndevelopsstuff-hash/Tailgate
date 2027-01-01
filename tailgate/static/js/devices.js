// Orbit device keys and key directory (Phase E1).
//
// This device's keys: an X25519 pair (key agreement) and an Ed25519 pair
// (signing). devicestore.js keeps them in IndexedDB ("orbit-e2ee") as
// PKCS#8 bytes (record format v2) and re-imports them as NON-EXTRACTABLE
// CryptoKeys on every load; a new record is read back and checked before
// the device is registered. A record that exists but can't be loaded is
// never replaced silently: Settings and a status line say so. Only the
// public bundle goes to the server (device_register), which checks its
// signature and keeps it in the key directory.
//
// Daily keys (Phase E3.5): prekeystore.js keeps a week of signed,
// short-lived X25519 keys ahead (private halves in their own IndexedDB
// store, written, read back and checked before their public halves are
// uploaded with prekeys_upload) and deletes each private half 26 hours
// after its window ends. Both run when Orbit opens, when it comes back to
// the foreground, and every hour while it's open; never otherwise.
//
// Also here: the keys_for cache (the public bundles of the two people in a
// DM), the "Encryption devices" list in Settings, and the per-conversation
// state that decides whether a DM may claim to be end-to-end encrypted.
// User-visible text only ever goes through textContent.
(() => {
  "use strict";
  const T = window.Tailgate;
  const E = window.OrbitE2EE;
  const DS = window.OrbitDeviceStore;
  const PK = window.OrbitPrekeys;
  if (!T || !E || !DS || !PK) return;
  const { socket, el } = T;
  const $ = (id) => document.getElementById(id);

  // ---------- IndexedDB ----------
  // version 2 (Phase E3.5) adds the "prekeys" store next to "keys"
  const DB_NAME = "orbit-e2ee", STORE = "keys", KEY = "device", PK_STORE = "prekeys";
  function idb() {
    return new Promise((resolve, reject) => {
      const req = indexedDB.open(DB_NAME, 2);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(STORE)) db.createObjectStore(STORE);
        if (!db.objectStoreNames.contains(PK_STORE)) db.createObjectStore(PK_STORE);
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }
  // A fresh connection per call, closed afterwards, so a read-back really
  // comes from storage.
  async function idbReq(mode, fn, store) {
    const db = await idb();
    try {
      return await new Promise((resolve, reject) => {
        const tx = db.transaction(store || STORE, mode);
        const r = fn(tx.objectStore(store || STORE));
        let out;
        if (r) { r.onsuccess = () => { out = r.result; }; r.onerror = () => reject(r.error); }
        tx.oncomplete = () => resolve(out);
        tx.onerror = () => reject(tx.error);
        tx.onabort = () => reject(tx.error || new Error("abort"));
      });
    } finally { db.close(); }
  }
  const MARK = "v1-mark";
  const backend = {
    has: async () => (await idbReq("readonly", (st) => st.getKey(KEY))) !== undefined,   // doesn't deserialize the value
    get: async () => (await idbReq("readonly", (st) => st.get(KEY))) || null,
    put: (rec) => idbReq("readwrite", (st) => { st.put(rec, KEY); st.delete(MARK); }),
    mark: (m) => idbReq("readwrite", (st) => { st.put(m, MARK); }),
    getMark: async () => (await idbReq("readonly", (st) => st.get(MARK))) || null,
  };
  // the daily keys' private halves, one record per prekeyId
  const pkBackend = {
    list: async () => (await idbReq("readonly", (st) => st.getAll(), PK_STORE)) || [],
    get: async (id) => (await idbReq("readonly", (st) => st.get(id), PK_STORE)) || null,
    put: (rec) => idbReq("readwrite", (st) => { st.put(rec, rec.prekeyId); }, PK_STORE),
    del: (id) => idbReq("readwrite", (st) => { st.delete(id); }, PK_STORE),
  };

  // ---------- this device ----------
  // status: "loading" -> "ready" | "too_many" | "error"
  const D = { status: "loading", device: null, max: 5 };
  let readyWaiters = [];
  function setStatus(s) {
    D.status = s;
    if (s !== "loading") { for (const w of readyWaiters) w(); readyWaiters = []; }
    document.dispatchEvent(new CustomEvent("orbit:e2ee", { detail: { status: s } }));
  }
  D.whenSettled = () => (D.status !== "loading" ? Promise.resolve() : new Promise((r) => readyWaiters.push(r)));
  D.ready = () => D.status === "ready" && !!D.device;

  // D.notice: why this device's keys were replaced (shown in Settings).
  // D.errorText: why there are no usable keys at all.
  D.notice = ""; D.errorText = "";
  let persisted = false;
  async function newDevice() {
    const dev = await DS.create(E, backend, Date.now());   // saved, read back, checked
    if (!persisted && navigator.storage && navigator.storage.persist) {
      persisted = true;
      navigator.storage.persist().catch(() => {});
    }
    return dev;
  }
  async function loadDevice() {
    const r = await DS.load(E, backend);
    if (r.state === "ok") return r.device;
    if (r.state === "unavailable") throw new DS.StoreError("unavailable");
    if (r.state === "broken") {
      D.notice = "This device's encryption keys couldn't be loaded" + (r.reason === "legacy" ? " (they were saved in an older format this device can't read back)" : "") +
        ", so Orbit set up new ones. Messages sent to the old keys can't be read here. You can remove the old entry below.";
      const dev = await newDevice();
      T.showStatus("This device's encryption keys couldn't be loaded, so Orbit set up new ones. See Settings → Encryption devices.", 10000);
      return dev;
    }
    return newDevice();   // no record: first run
  }
  const emitAck = (ev, data) => new Promise((resolve) => {
    socket.timeout(8000).emit(ev, data, (err, res) => resolve(err ? { ok: false, error: "timeout" } : res));
  });

  // ---------- daily keys (Phase E3.5) ----------
  // prekeyId -> Promise<{priv, pub} | null>; forgotten when a key is deleted
  const pkCache = new Map();
  function prekeyOf(id) {
    if (!pkCache.has(id)) {
      const p = PK.open(E, pkBackend, id);
      p.then((v) => { if (!v) pkCache.delete(id); }, () => pkCache.delete(id));
      pkCache.set(id, p);
    }
    return pkCache.get(id);
  }
  // The server's time, as far as this phone knows it (app.js keeps the
  // offset; it's refreshed from every answer that carries server_time).
  function noteServerTime(t) { if (Number.isFinite(t)) T.state.offset = t - Date.now(); }
  D.noteServerTime = noteServerTime;
  D.serverNow = () => T.now();
  // D.prekeys: "ok" | "failed" (this device can't receive new messages
  // until a top-up works) | "unknown"
  D.prekeys = "unknown";
  // why "failed": "storage" (a key couldn't be saved and read back) or
  // "server" (the server refused the upload; its code is logged)
  D.prekeysWhy = null;
  let refreshing = null;
  // first: the run right after registering, before the status says ready
  async function refreshPrekeys(first) {
    if (!D.device || (D.status !== "ready" && !first)) return;
    const dev = D.device;
    // the server's time first: windows and deletion follow ITS clock
    const t = await emitAck("prekeys_upload", { prekeys: [], device_id: dev.deviceId });
    if (!t || !t.ok) return;
    noteServerTime(t.server_time);
    const now = t.server_time;
    try {
      // 0. keys marked as acknowledged that the server no longer holds: send again
      await PK.reconcile(pkBackend, dev.deviceId, t.stored, now);
      // 1. delete private halves 26 hours (lifetime + 2h) past their window
      const gone = await PK.sweep(pkBackend, now, T.state.lifetime);
      for (const id of gone) pkCache.delete(id);
      // 2. a week ahead, each new key verified as saved before upload;
      // only keys the server hasn't acknowledged are sent
      let why = null;
      for (let attempt = 0; attempt < 2; attempt++) {
        const r = await PK.topUp(E, pkBackend, dev, now);
        why = r.failed ? "storage" : null;
        if (!r.upload.length) break;
        const res = await emitAck("prekeys_upload", { prekeys: r.upload });
        if (res && res.ok) {
          noteServerTime(res.server_time);
          await PK.markUploaded(pkBackend, r.upload.map((p) => p.prekey_id));
          break;
        }
        // left unmarked: retried at the next top-up
        const code = (res && res.error) || "no answer";
        if (attempt === 0) console.warn("[e2ee] the server refused this device's daily keys:", code);
        why = why || "server";
        // refused for its window rules: keys it never took that have
        // already started are dropped and made afresh from now (once)
        if (attempt === 0 && (code === "bad_window" || code === "overlap" || code === "conflict")) {
          const gone = await PK.dropUnacknowledged(pkBackend, dev.deviceId, now);
          for (const id of gone) pkCache.delete(id);
          if (gone.length) continue;
        }
        break;
      }
      const was = D.prekeys;
      D.prekeys = why ? "failed" : "ok";
      D.prekeysWhy = why;
      if (was !== D.prekeys) document.dispatchEvent(new CustomEvent("orbit:e2ee", { detail: { status: D.status } }));
    } catch (_e) {
      D.prekeys = "failed";
      D.prekeysWhy = "storage";
    }
  }
  function refreshSoon() {
    if (!refreshing) refreshing = refreshPrekeys().finally(() => { refreshing = null; });
    return refreshing;
  }
  D.refreshPrekeys = refreshSoon;
  setInterval(refreshSoon, 60 * 60 * 1000);
  document.addEventListener("visibilitychange", () => { if (document.visibilityState === "visible") refreshSoon(); });

  let registering = null;
  async function register() {
    try {
      let rec = D.device || await loadDevice();
      let res = await emitAck("device_register", rec.bundle);
      if (!res.ok && (res.error === "device_removed" || res.error === "conflict")) {
        // removed in Settings (from another device) or an id clash: this
        // device starts over with a brand-new identity
        rec = await newDevice();
        res = await emitAck("device_register", rec.bundle);
      }
      D.device = Object.assign({}, rec, { xPub: rec.bundle.x25519_pub, edPub: rec.bundle.ed25519_pub, prekey: prekeyOf });
      if (res.ok) {
        D.errorText = "";
        noteServerTime(res.server_time);
        // daily keys before "ready": this device must be able to receive
        // (and read its own messages) before anything is sent
        if (refreshing) await refreshing;
        refreshing = refreshPrekeys(true).finally(() => { refreshing = null; });
        await refreshing;
        setStatus("ready");
        watchAccount();
      }
      else if (res.error === "too_many_devices") { D.max = res.max || 5; setStatus("too_many"); }
      else if (D.status === "loading" || res.error !== "timeout") setStatus("error");
    } catch (e) {
      const code = e && e.code;
      if (code === "verify_failed" || code === "save_failed") {
        D.errorText = "Orbit couldn't save this device's encryption keys, so it didn't add this device: they would have been lost. Encrypted chats won't work here until it can. Make sure there's free storage, then reopen Orbit.";
        T.showStatus("Orbit couldn't save this device's encryption keys. See Settings → Encryption devices.", 10000);
      } else if (code === "unavailable") {
        D.errorText = "This device's encryption keys couldn't be loaded. Reopen Orbit to try again.";
      }
      setStatus("error");
    }
  }
  socket.on("hello", () => {
    if (!registering) registering = register().finally(() => { registering = null; });
  });

  // ---------- key directory ----------
  // A daily key that doesn't verify against its device's identity key is
  // dropped from the bundle right here: that device counts as having none
  // (stale). The window is checked against the server's time at send time.
  async function checkPrekey(b) {
    if (b.prekey && !(await E.verifyPrekey(b.prekey, b.device_id, b.ed25519_pub))) b.prekey = null;
  }
  // conv -> Promise<{ me: [bundle], other: [bundle] } | null>; bundles whose
  // own signature doesn't verify are dropped here, on top of the server's check.
  const keyCache = new Map();
  D.invalidate = (conv) => { if (conv) keyCache.delete(conv); else keyCache.clear(); };
  D.keysFor = (conv) => {
    if (!keyCache.has(conv)) {
      const p = (async () => {
        const res = await emitAck("keys_for", { conv });
        if (!res || !res.ok) return null;
        noteServerTime(res.server_time);
        const meUid = T.state.me && T.state.me.uid;
        const out = { me: [], other: [], fetchedAt: Date.now() };
        for (const b of res.devices) {
          if (!(await E.verifyBundle(b))) continue;
          await checkPrekey(b);
          (b.uid === meUid ? out.me : out.other).push(b);
        }
        return out;
      })();
      p.then((v) => { if (!v) keyCache.delete(conv); }, () => keyCache.delete(conv));
      keyCache.set(conv, p);
    }
    return keyCache.get(conv);
  };
  // Phase E2: every current member's public bundles for ONE group, only for
  // a member (the server's member() check). Cached as "g:<group id>".
  // -> { members: [uid], byUid: Map uid -> [bundle] } | null
  D.keysForGroup = (gid) => {
    const k = "g:" + gid;
    if (!keyCache.has(k)) {
      const p = (async () => {
        const res = await emitAck("g_keys_for", { group: gid });
        if (!res || !res.ok || !Array.isArray(res.members)) return null;
        noteServerTime(res.server_time);
        const members = res.members.filter((u) => typeof u === "string");
        const byUid = new Map(members.map((u) => [u, []]));
        for (const b of res.devices) {
          if (!byUid.has(b.uid) || !(await E.verifyBundle(b))) continue;
          await checkPrekey(b);
          byUid.get(b.uid).push(b);
        }
        return { members, byUid, fetchedAt: Date.now() };
      })();
      p.then((v) => { if (!v) keyCache.delete(k); }, () => keyCache.delete(k));
      keyCache.set(k, p);
    }
    return keyCache.get(k);
  };
  socket.on("keys_changed", (p) => {
    if (p && typeof p.conv === "string") D.invalidate(p.conv);
    if (p && typeof p.group === "string") D.invalidate("g:" + p.group);
    document.dispatchEvent(new CustomEvent("orbit:keys", { detail: { conv: p && p.conv, group: p && p.group } }));
  });
  socket.on("devices_changed", () => {
    D.invalidate();
    watchAccount();
    document.dispatchEvent(new CustomEvent("orbit:keys", { detail: { conv: null } }));
    // this device may have been removed from another one: re-register
    if (!registering) registering = register().finally(() => { registering = null; });
    if (!$("settings").open) return;
    loadDeviceList();
  });

  // ---------- new devices on MY account ----------
  // Compare this account's devices with the list this device saw last time
  // (keywatch.js). The first look on a fresh device only records the list.
  const store = {
    get: (k) => { try { return localStorage.getItem(k); } catch (_e) { return null; } },
    set: (k, val) => { try { localStorage.setItem(k, val); } catch (_e) { /* private mode */ } },
    del: (k) => { try { localStorage.removeItem(k); } catch (_e) { /* ignore */ } },
  };
  function watchAccount() {
    if (!window.OrbitKeyWatch) return;
    socket.timeout(8000).emit("device_list", (err, res) => {
      if (err || !res || !res.ok || !D.device) return;
      const fresh = window.OrbitKeyWatch.checkAccount(store, res.devices.map((d) => d.device_id), D.device.deviceId);
      if (fresh.length) {
        T.showStatus("A new device was added to your account. If this wasn't you, remove it in Settings → Encryption devices.", 10000);
      }
    });
  }

  // The safety code: both people's ACTIVE device keys (the same code in your
  // DM with someone and in every group you share with them).
  D.safetyCode = (keys) => E.safetyCode(keys.me.concat(keys.other).filter((b) => !b.removed).map((b) => b.ed25519_pub));

  // ---------- Settings: Encryption devices ----------
  const ui = { list: $("devices-list"), msg: $("devices-msg") };
  function fmtDate(ms) {
    try { return new Date(ms).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" }); } catch (_e) { return ""; }
  }
  function showMsg(text) { ui.msg.textContent = text; ui.msg.hidden = !text; }
  function loadDeviceList() {
    socket.timeout(8000).emit("device_list", (err, res) => {
      if (err || !res || !res.ok) { showMsg("Couldn't load your devices."); return; }
      const mine = D.device && D.device.deviceId;
      const lines = [];
      if (D.status === "too_many") lines.push("This device can't use encrypted chats yet: you already have " + D.max + " devices. Remove one you no longer use, then reopen Orbit.");
      else if (D.status === "error") lines.push(D.errorText || "Encryption keys couldn't be set up on this device. Reopen Orbit to try again.");
      if (D.status === "ready" && D.prekeys === "failed") {
        lines.push(D.prekeysWhy === "server"
          ? "This device's daily keys couldn't be sent to the server, so it can't receive new messages right now. Reopen Orbit to try again."
          : "This device couldn't save its daily encryption keys, so it can't receive new messages right now. Make sure there's free storage, then reopen Orbit.");
      }
      if (D.notice) lines.push(D.notice);
      showMsg(lines.join("\n"));
      // this device first, clearly marked, so old entries are easy to spot
      const devices = res.devices.slice().sort((a, b) => (b.device_id === mine) - (a.device_id === mine));
      ui.list.replaceChildren(...devices.map((d) => {
        const li = el("li", "device-row");
        const txt = el("span", "device-text");
        const isThis = d.device_id === mine;
        const name = el("span", "device-name", isThis ? "This device" : "Device " + d.device_id.slice(0, 6));
        if (isThis) { li.classList.add("this-device"); name.appendChild(el("span", "device-badge", "in use here")); }
        txt.append(name,
          el("span", "device-sub", (isThis ? "Device " + d.device_id.slice(0, 6) + " · added " : "Added ") + fmtDate(d.created_at) + (isThis ? "" : " · last used " + fmtDate(d.last_seen))));
        li.appendChild(txt);
        if (!isThis) {
          const b = el("button", "btn ghost small-btn", "Remove");
          b.type = "button";
          b.addEventListener("click", () => {
            if (!window.confirm("Remove this device? It won't be able to read new messages, and the people you talk to will see your security code change.")) return;
            b.disabled = true;
            socket.timeout(8000).emit("device_remove", { device_id: d.device_id }, (e2, r) => {
              if (e2 || !r || !r.ok) { b.disabled = false; showMsg("Couldn't remove that device."); return; }
              li.remove();
              if (D.status === "too_many") register();   // a slot is free now
            });
          });
          li.appendChild(b);
        }
        return li;
      }));
    });
  }
  document.addEventListener("tailgate:settings", loadDeviceList);

  T.e2ee = D;
})();
