// Orbit device keys and key directory (Phase E1).
//
// This device's keys: an X25519 pair (key agreement) and an Ed25519 pair
// (signing), made by OrbitE2EE.generateDevice with NON-EXTRACTABLE private
// keys and kept as CryptoKey objects in IndexedDB ("orbit-e2ee"). The page
// can use them; nothing can read them out. Only the public bundle goes to
// the server (device_register), which checks its signature and keeps it in
// the key directory.
//
// Also here: the keys_for cache (the public bundles of the two people in a
// DM), the "Encryption devices" list in Settings, and the per-conversation
// state that decides whether a DM may claim to be end-to-end encrypted.
// User-visible text only ever goes through textContent.
(() => {
  "use strict";
  const T = window.Tailgate;
  const E = window.OrbitE2EE;
  if (!T || !E) return;
  const { socket, el } = T;
  const $ = (id) => document.getElementById(id);

  // ---------- IndexedDB ----------
  const DB_NAME = "orbit-e2ee", STORE = "keys", KEY = "device";
  function idb() {
    return new Promise((resolve, reject) => {
      const req = indexedDB.open(DB_NAME, 1);
      req.onupgradeneeded = () => req.result.createObjectStore(STORE);
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }
  async function idbGet() {
    const db = await idb();
    return new Promise((resolve, reject) => {
      const r = db.transaction(STORE, "readonly").objectStore(STORE).get(KEY);
      r.onsuccess = () => resolve(r.result || null);
      r.onerror = () => reject(r.error);
    });
  }
  async function idbPut(value) {
    const db = await idb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE, "readwrite");
      tx.objectStore(STORE).put(value, KEY);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  }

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

  async function newDevice() {
    const g = await E.generateDevice(Date.now());
    const rec = { deviceId: g.deviceId, createdAt: g.createdAt, xPriv: g.xPriv, edPriv: g.edPriv, bundle: g.bundle };
    await idbPut(rec);
    return rec;
  }
  async function loadDevice() {
    const rec = await idbGet();
    if (rec && rec.bundle && rec.xPriv && rec.edPriv) return rec;
    return newDevice();
  }
  const emitAck = (ev, data) => new Promise((resolve) => {
    socket.timeout(8000).emit(ev, data, (err, res) => resolve(err ? { ok: false, error: "timeout" } : res));
  });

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
      D.device = Object.assign({}, rec, { xPub: rec.bundle.x25519_pub, edPub: rec.bundle.ed25519_pub });
      if (res.ok) { setStatus("ready"); watchAccount(); }
      else if (res.error === "too_many_devices") { D.max = res.max || 5; setStatus("too_many"); }
      else if (D.status === "loading" || res.error !== "timeout") setStatus("error");
    } catch (_e) {
      setStatus("error");
    }
  }
  socket.on("hello", () => {
    if (!registering) registering = register().finally(() => { registering = null; });
  });

  // ---------- key directory ----------
  // conv -> Promise<{ me: [bundle], other: [bundle] } | null>; bundles whose
  // own signature doesn't verify are dropped here, on top of the server's check.
  const keyCache = new Map();
  D.invalidate = (conv) => { if (conv) keyCache.delete(conv); else keyCache.clear(); };
  D.keysFor = (conv) => {
    if (!keyCache.has(conv)) {
      const p = (async () => {
        const res = await emitAck("keys_for", { conv });
        if (!res || !res.ok) return null;
        const meUid = T.state.me && T.state.me.uid;
        const out = { me: [], other: [] };
        for (const b of res.devices) {
          if (!(await E.verifyBundle(b))) continue;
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
        const members = res.members.filter((u) => typeof u === "string");
        const byUid = new Map(members.map((u) => [u, []]));
        for (const b of res.devices) {
          if (!byUid.has(b.uid) || !(await E.verifyBundle(b))) continue;
          byUid.get(b.uid).push(b);
        }
        return { members, byUid };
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
      if (D.status === "too_many") showMsg("This device can't use encrypted chats yet: you already have " + D.max + " devices. Remove one you no longer use, then reopen Orbit.");
      else if (D.status === "error") showMsg("Encryption keys couldn't be set up on this device. Reopen Orbit to try again.");
      else showMsg("");
      ui.list.replaceChildren(...res.devices.map((d) => {
        const li = el("li", "device-row");
        const txt = el("span", "device-text");
        const isThis = d.device_id === mine;
        txt.append(el("span", "device-name", isThis ? "This device" : "Device " + d.device_id.slice(0, 6)),
          el("span", "device-sub", "Added " + fmtDate(d.created_at) + (isThis ? "" : " · last used " + fmtDate(d.last_seen))));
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
