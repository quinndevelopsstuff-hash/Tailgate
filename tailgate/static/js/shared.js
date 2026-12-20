// Orbit Phase E4: stories and Files-tab files, end-to-end encrypted, shared
// with a chosen audience. Used by stories.js and files.js.
//
// Posting: the audience picker (the poster MUST pick at least one person;
// the last audience is remembered on this device, uids only, and
// preselected), then the phone prepares the media exactly as for chat
// attachments (attach.js: photos redrawn as EXIF-free JPEG, videos stripped
// with mp4strip, other files as they are), encrypts it in chunks and uploads
// only ciphertext (scope "story" / "file"). The key and the details (type,
// size, name, thumbnail...) go in a v3 envelope addressed to every current
// device of every audience member plus the poster's own devices. If any step
// can't be done safely, nothing is posted.
//
// Viewing: the envelope is opened with this device's daily key and checked
// against the poster's signature; the ciphertext is fetched from
// /stories/<id>/ct or /files/<id>/ct (404 for anyone outside the audience)
// and decrypted by attach.js (memory for small items, OPFS for big ones).
// A Files-tab file is previewed only when its decrypted bytes really are
// JPEG/PNG/GIF/WebP; everything else is a download. Decrypted copies are
// released when the item expires or is deleted.
// User text only ever reaches the page through textContent.
(() => {
  "use strict";
  const T = window.Tailgate, E = window.OrbitE2EE, A = window.OrbitAttach, C = window.OrbitSharedCore;
  const D = T && T.e2ee;
  if (!T || !E || !A || !C || !D) return;
  const { socket, el } = T;
  const $ = (id) => document.getElementById(id);
  const RETRY = new Set(["devices_changed", "unknown_device", "prekeys_changed", "no_keys"]);
  const store = (() => { try { return window.localStorage; } catch (_e) { return { getItem: () => null, setItem: () => {} }; } })();

  const ack = (ev, data, ms) => new Promise((resolve) => {
    socket.timeout(ms || 10000).emit(ev, data, (err, res) => resolve(err ? { ok: false, error: "network" } : res || { ok: false }));
  });

  // ---------- the audience picker ----------
  const ui = {
    sheet: $("aud-sheet"), title: $("aud-title"), lead: $("aud-lead"), list: $("aud-list"), empty: $("aud-empty"),
    all: $("aud-all"), count: $("aud-count"), error: $("aud-error"), cancel: $("aud-cancel"), post: $("aud-post"),
  };
  let pick = null;   // { candidates, selection: Set, max, resolve }

  function renderPicker() {
    const p = pick;
    ui.list.replaceChildren(...p.candidates.map((c) => {
      const li = el("li");
      const row = el("label", "contact");
      const av = el("span", "avatar big", T.initials(c.name));
      av.style.setProperty("background", T.colorFor(c.uid));
      const txt = el("span", "contact-text");
      txt.append(el("span", "contact-name", c.name));
      const box = document.createElement("input");
      box.type = "checkbox";
      box.value = c.uid;
      box.checked = p.selection.has(c.uid);
      box.setAttribute("aria-label", "Share with " + c.name);
      box.addEventListener("change", () => {
        if (box.checked) p.selection.add(c.uid); else p.selection.delete(c.uid);
        renderState();
      });
      row.append(av, txt, box);
      li.appendChild(row);
      return li;
    }));
    ui.empty.hidden = p.candidates.length > 0;
    ui.all.disabled = p.candidates.length === 0;
    renderState();
  }
  function renderState() {
    const p = pick;
    const why = C.whyNot(p.selection, p.max);
    ui.post.disabled = why !== null;
    ui.count.textContent = p.selection.size === 0 ? "Nobody picked yet"
      : p.selection.size === 1 ? "1 person" : p.selection.size + " people";
    ui.error.textContent = why === "too_many" ? "You can share with at most " + p.max + " people." : "";
    ui.error.hidden = why !== "too_many";
  }
  function finishPick(val) {
    const p = pick;
    if (!p) return;
    pick = null;
    if (ui.sheet.open) ui.sheet.close();
    p.resolve(val);
  }
  ui.all.addEventListener("click", () => {
    if (!pick) return;
    pick.selection = C.everyone(pick.candidates);
    for (const b of ui.list.querySelectorAll("input")) b.checked = pick.selection.has(b.value);
    renderState();
  });
  ui.cancel.addEventListener("click", () => finishPick(null));
  ui.sheet.addEventListener("close", () => finishPick(null));
  ui.post.addEventListener("click", () => {
    if (!pick || C.whyNot(pick.selection, pick.max) !== null) return;
    // keep the candidates' order; remember on this device (uids only)
    const uids = pick.candidates.map((c) => c.uid).filter((u) => pick.selection.has(u));
    C.remember(store, uids);
    finishPick(uids);
  });

  // what: "story" | "file". -> Promise<[uid] | null> (null: cancelled)
  function pickAudience(what) {
    if (pick) finishPick(null);
    return new Promise((resolve) => {
      pick = { candidates: [], selection: new Set(), max: 50, resolve };
      ui.title.textContent = what === "story" ? "Who sees this story?" : "Who gets this file?";
      ui.lead.textContent = "Only the people you pick can see it. It's end-to-end encrypted: the server can't.";
      ui.list.replaceChildren(el("li", "muted small", "Loading\u2026"));
      ui.empty.hidden = true;
      ui.error.hidden = true;
      ui.post.disabled = true;
      ui.post.textContent = what === "story" ? "Post" : "Share";
      T.openSheet(ui.sheet);
      const mine = pick;
      ack("audience_candidates", {}).then((res) => {
        if (pick !== mine) return;
        if (!res.ok) { ui.list.replaceChildren(el("li", "muted small", "Couldn't load who's on Orbit.")); return; }
        mine.candidates = res.people.filter((c) => c && typeof c.uid === "string" && typeof c.name === "string");
        mine.max = Number.isInteger(res.max) ? res.max : 50;
        mine.selection = C.initialSelection(mine.candidates, C.recall(store));
        renderPicker();
      });
    });
  }

  // ---------- keys ----------
  // The audience's and my own devices, each checked: the bundle's own
  // signature, then its daily key against the device key and the server's
  // time. -> { recipients, stale: [uid] (people who won't get it) } | error
  async function recipientsFor(audience) {
    await D.whenSettled();
    if (!D.ready()) return { error: "no_device" };
    const res = await ack("audience_keys_for", { audience });
    if (!res.ok) return { error: res.error || "no_keys" };
    if (res.server_time) D.noteServerTime && D.noteServerTime(res.server_time);
    const ok = [];
    for (const b of res.devices || []) {
      if (!(await E.verifyBundle(b))) continue;
      if (b.prekey && !(await E.verifyPrekey(b.prekey, b.device_id, b.ed25519_pub))) b.prekey = null;
      ok.push(b);
    }
    const r = await E.recipientsV3(ok, D.serverNow());
    const reached = new Set(ok.filter((b) => r.recipients.some((x) => x.device_id === b.device_id)).map((b) => b.uid));
    const meUid = T.state.me && T.state.me.uid;
    if (!r.recipients.some((x) => x.device_id === D.device.deviceId)) return { error: "no_device" };
    return { recipients: r.recipients, stale: audience.filter((u) => u !== meUid && !reached.has(u)) };
  }

  // Bundles of the poster of ONE item I can see (removed devices included:
  // older items were signed by them). Cached per poster.
  const senderCache = new Map();
  function senderKeys(kind, item) {
    const key = item.owner;
    if (!senderCache.has(key)) {
      const p = ack("shared_sender_keys", { kind, id: item.id }).then(async (res) => {
        if (!res.ok || res.owner !== item.owner) return null;
        const m = new Map();
        for (const b of res.devices || []) if (await E.verifyBundle(b)) m.set(b.device_id, b.ed25519_pub);
        return m;
      });
      p.then((v) => { if (!v) senderCache.delete(key); }, () => senderCache.delete(key));
      senderCache.set(key, p);
    }
    return senderCache.get(key);
  }
  document.addEventListener("orbit:keys", () => senderCache.clear());
  socket.on("devices_changed", () => senderCache.clear());

  // ---------- posting ----------
  const ERR = {
    audience_required: "Pick at least one person.",
    audience_too_big: "You can share with at most 50 people.",
    bad_audience: "Someone you picked can't get this any more. Pick again.",
    no_device: "This can't be shared yet: nobody you picked has a device ready for encryption.",
    video_limit: "You've posted as many videos as you can for now. Try again later.",
    uploads_disabled: "Uploads are off on the server.",
    rate_limited: "Slow down a little and try again.",
    rules: "Agree to the house rules first.",
    network: "Couldn't post it. Check your connection.",
  };
  const errText = (code, fallback) => ERR[code] || fallback;

  // scope: "story" | "file". prep: attach.js prepare() result. row: an
  // upload row (progress/fail). limits: the server's limits.
  // -> { ok, item, limits, stale } | { ok:false, message }
  async function post(scope, prep, audience, row, limits) {
    const f = prep.fields;
    const max = scope === "story" ? limits.story_max : limits.max_file;
    const type = scope === "story" ? f.type : "file";
    let up;
    try {
      up = await A.upload({ scope }, type, prep.blob, (frac) => row.progress(frac * 0.95, "Encrypting\u2026 " + Math.floor(frac * 100) + "%"),
        () => row.cancelled, max);
    } catch (e) {
      if (e && e.message === "cancelled") return { ok: false, cancelled: true };
      return { ok: false, message: (e && e.userMessage) || "Couldn't upload it, so nothing was posted." };
    }
    const size = prep.blob.size;
    const plain = scope === "story"
      ? { kind: "story", type: f.type, att_id: up.att, key: up.secret.key, nonce: up.secret.nonce, chunks: E.chunkCount(size), size,
        mime: f.mime, width: f.width, height: f.height, duration_ms: f.type === "video" ? f.duration_ms : null, thumb: f.thumb }
      : { kind: "file", att_id: up.att, key: up.secret.key, nonce: up.secret.nonce, chunks: E.chunkCount(size), size,
        mime: f.mime, name: f.name };
    const opts = { limits: { storyMax: limits.story_max, fileMax: limits.max_file, storyVideoMs: limits.video_max_seconds * 1000 } };
    row.progress(0.97, "Sealing\u2026");
    let last = null;
    for (let attempt = 0; attempt < 2; attempt++) {
      const keys = await recipientsFor(audience);
      if (keys.error) return { ok: false, message: errText(keys.error, "Couldn't get everyone's encryption keys, so nothing was posted.") };
      let envelope;
      try { envelope = await E.encryptV3(scope, { att: up.att }, D.device, keys.recipients, plain, opts); }
      catch (_e) { return { ok: false, message: "Couldn't encrypt it, so nothing was posted." }; }
      const res = await ack(scope === "story" ? "story_post" : "file_post", { att: up.att, audience, envelope }, 15000);
      if (res.ok) return { ok: true, item: res.story || res.file, limits: res.limits, stale: keys.stale };
      last = res;
      if (!RETRY.has(res.error)) break;
    }
    return { ok: false, message: (last && last.message) || errText(last && last.error, "Couldn't post it.") };
  }

  // ---------- opening ----------
  // kind: "story" | "file". -> Promise<{ ok, plain } | { ok:false, reason }>
  const opened = new Map();   // "<kind>:<id>" -> Promise
  const seen = { story: new Map(), file: new Map() };   // client_id -> item id (one envelope, one item)
  const seenFor = (kind) => seen[kind];
  function openItem(kind, item, limits) {
    const k = kind + ":" + item.id;
    if (!opened.has(k)) {
      const p = (async () => {
        await D.whenSettled();
        if (!D.ready()) return { ok: false, reason: "no_device" };
        if (!item.envelope || !Array.isArray(item.envelope.recipients)
            || !item.envelope.recipients.some((r) => r && r.device_id === D.device.deviceId)) {
          return { ok: false, reason: "not_for_device" };   // posted before this device existed, or it was stale
        }
        const keys = await senderKeys(kind, item);
        if (!keys) return { ok: false, reason: "unknown_sender" };
        const L = limits || {};
        const expect = { scope: kind, att: item.att, limits: { storyMax: L.story_max, fileMax: L.max_file,
          storyVideoMs: (L.video_max_seconds || 15) * 1000 } };
        const r = await E.openEnvelope(item.envelope, expect, D.device, keys, seenFor(kind), item.id);
        if (!r.ok) return { ok: false, reason: r.reason };
        // the server's record must match what the poster signed
        if (r.plain.att_id !== item.att || r.plain.chunks !== item.chunks || E.ciphertextSize(r.plain.size) !== item.ct_size) {
          return { ok: false, reason: "mismatch" };
        }
        if (kind === "story" && item.kind && item.kind !== r.plain.type) return { ok: false, reason: "mismatch" };
        return { ok: true, plain: r.plain };
      })().catch(() => ({ ok: false, reason: "error" }));
      opened.set(k, p);
      p.then((v) => { if (!v.ok && v.reason !== "not_for_device") opened.delete(k); });
    }
    return opened.get(k);
  }

  // Decrypt the bytes (attach.js: memory or OPFS) -> { url, blob, mime, inline }
  function fetchItem(kind, item, plain, onProgress) {
    return A.get({ att_id: plain.att_id, key: plain.key, nonce: plain.nonce, chunks: plain.chunks, size: plain.size,
      ct_size: item.ct_size, mime: plain.mime, type: kind === "story" ? plain.type : "file",
      name: plain.name || null, url: (kind === "story" ? "/stories/" : "/files/") + item.id + "/ct" }, onProgress);
  }

  // A Files-tab preview: only if the envelope says image, it's small enough,
  // and the decrypted bytes are JPEG/PNG/GIF/WebP. -> blob URL | null
  const previews = new Map();   // att -> Promise<url|null>
  function previewUrl(item, plain) {
    if (!C.mayPreview(plain)) return Promise.resolve(null);
    if (!previews.has(plain.att_id)) {
      previews.set(plain.att_id, fetchItem("file", item, plain).then(async (r) => {
        const head = new Uint8Array(await r.blob.slice(0, 16).arrayBuffer());
        const mime = C.previewMime(head);
        return mime ? URL.createObjectURL(r.blob.slice(0, r.blob.size, mime)) : null;
      }).catch(() => null));
    }
    return previews.get(plain.att_id);
  }

  // The item is gone (expired, deleted, removed): forget its decrypted copy.
  function release(kind, item) {
    const k = kind + ":" + item.id;
    const p = opened.get(k);
    opened.delete(k);
    if (!p) return;
    p.then((v) => {
      if (!v.ok) return;
      const pv = previews.get(v.plain.att_id);
      if (pv) { previews.delete(v.plain.att_id); pv.then((u) => { if (u) URL.revokeObjectURL(u); }); }
      A.release(v.plain.att_id);
    });
  }

  const CANT_OPEN = {
    not_for_device: "Not shared with this device",
    prekey_deleted: "Can't be decrypted on this device any more",
    old_format: "Can't be decrypted on this device any more",
  };
  const failText = (reason) => CANT_OPEN[reason] || "Couldn't decrypt this";

  window.OrbitShared = { pickAudience, post, openItem, fetchItem, previewUrl, release, failText, errText };
})();
