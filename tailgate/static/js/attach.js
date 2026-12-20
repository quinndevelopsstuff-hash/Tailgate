// Orbit end-to-end encrypted attachments, the phone's side (Phase E3).
//
// Sending: the phone prepares the file (photos redrawn as JPEG with no EXIF,
// videos stripped of location/device metadata, voice length checked, other
// files sent as they are with a type taken from their bytes), encrypts it in
// 1 MiB chunks with a fresh key (e2ee.js) and uploads only ciphertext:
// POST /api/attach/start, PUT /api/attach/<id>/<i> per chunk, POST
// .../finish. The key travels inside the message envelope (secure.js). If a
// step can't be done safely, nothing is sent.
//
// Opening: chunks are fetched with Range, decrypted and checked; any failure
// shows "Couldn't decrypt this attachment" and nothing partial. Up to 50 MB
// (and every photo, doodle and voice message) stays in memory as a blob: URL.
// Bigger ones are decrypted by a Worker straight into the Origin Private File
// System; without OPFS they can't be opened on this device. Only bytes that
// really are JPEG/PNG/GIF/WebP, MP4/QuickTime or Orbit's recorded audio are
// shown inline; everything else is a download. View-once photos never touch
// OPFS. Blob URLs are revoked and OPFS files deleted when the message goes;
// leftovers are swept on start.
(() => {
  "use strict";
  const E = window.OrbitE2EE, M = window.OrbitMedia, V = window.OrbitMp4;
  if (!E || !M || !V) return;
  const MB = 1024 * 1024;
  const MEM_MAX = 50 * MB;
  const VOICE_MAX_MS = 120 * 1000;
  const FAIL = "Couldn't decrypt this attachment";
  const TOO_LARGE = "Too large to open on this device";

  class AttachError extends Error {
    constructor(userMessage, reason) { super(reason || userMessage); this.userMessage = userMessage; }
  }

  // ---------- the worker ----------
  const docScript = document.currentScript;   // only set while this file first runs
  let worker = null, workerBroken = false, seq = 0;
  const calls = new Map();
  function getWorker() {
    if (worker || workerBroken) return worker;
    try {
      worker = new Worker(docScript && docScript.src ? new URL("attach-worker.js", docScript.src) : "/static/js/attach-worker.js");
      worker.onmessage = (ev) => {
        const d = ev.data || {};
        const c = calls.get(d.id);
        if (!c) return;
        if (d.progress != null) { if (c.onProgress) c.onProgress(d.progress); return; }
        calls.delete(d.id);
        if (d.ok) c.resolve(d.result);
        else c.reject(Object.assign(new Error(d.error.reason), { userMessage: d.error.message, reason: d.error.reason }));
      };
      worker.onerror = () => {
        workerBroken = true;
        for (const c of calls.values()) c.reject(new Error("worker"));
        calls.clear();
        worker = null;
      };
    } catch (_e) { workerBroken = true; worker = null; }
    return worker;
  }
  function call(op, args, onProgress) {
    const w = getWorker();
    if (!w) return Promise.reject(new Error("no worker"));
    const id = ++seq;
    return new Promise((resolve, reject) => {
      calls.set(id, { resolve, reject, onProgress });
      w.postMessage({ id, op, args });
    });
  }

  // ---------- preparing what's sent ----------
  const head = async (blob, n) => new Uint8Array(await blob.slice(0, n || 64).arrayBuffer());
  const b64 = (bytes) => (bytes ? E.b64e(bytes) : null);
  function cleanName(name, fallback) {
    const n = String(name || "").replace(/[\u0000-\u001f\u007f/\\]/g, "").replace(/\s+/g, " ").trim().slice(-180);
    return n || fallback;
  }

  // What kind of thing a picked file is, from its BYTES.
  async function classify(file) {
    const mime = M.sniff(await head(file, 64));
    if (mime && /^image\/(jpeg|png|gif|webp|heic)$/.test(mime)) return "photo";
    if (mime === "video/mp4" || mime === "video/quicktime") return "video";
    return "file";
  }

  const PHOTO_FAIL = (code) => "This photo can't be sent: Orbit couldn't open it on this phone (" + code + ").";
  const VIDEO_FAIL = (code) => "This video can't be sent: Orbit couldn't safely remove its location and device details (" + code + ").";
  async function preparePhoto(file) {
    try {
      return await call("photo", { file });
    } catch (e) {
      const crashed = e && (e.message === "no worker" || e.message === "worker");
      // the worker couldn't decode it (HEIC on some phones) or isn't there:
      // the page's decoder can, else it's refused (never sent unprocessed)
      if (crashed || (e && e.reason === "decode")) return M.preparePhoto(file, { allowImg: true });
      // a known failure (encode/verify/...) keeps its message; anything
      // unexpected inside the worker says "(worker)"
      throw new AttachError((e && e.userMessage) || PHOTO_FAIL("worker"), e && e.reason);
    }
  }

  async function stripVideo(file) {
    try { return await call("video", { file }); }
    catch (e) {
      if (e && (e.message === "no worker" || e.message === "worker")) {
        try { return await V.stripVideo(file); }
        catch (e2) { throw new AttachError((e2 && e2.userMessage) || VIDEO_FAIL("page"), e2 && e2.reason); }
      }
      throw new AttachError((e && e.userMessage) || VIDEO_FAIL("worker"), e && e.reason);
    }
  }

  // A small thumbnail from the stripped video's first frame (main thread:
  // a <video> element). Optional: no thumbnail if it can't be made.
  function videoThumb(blob) {
    return new Promise((resolve) => {
      const url = URL.createObjectURL(blob);
      const vid = document.createElement("video");
      let done = false;
      const finish = (val) => { if (done) return; done = true; clearTimeout(t); vid.removeAttribute("src"); vid.load(); URL.revokeObjectURL(url); resolve(val); };
      const t = setTimeout(() => finish(null), 8000);
      vid.muted = true; vid.playsInline = true; vid.preload = "auto";
      vid.addEventListener("error", () => finish(null));
      vid.addEventListener("loadeddata", () => { try { vid.currentTime = Math.min(0.1, (vid.duration || 1) / 2); } catch (_e) { finish(null); } });
      vid.addEventListener("seeked", async () => {
        try { finish(vid.videoWidth ? await M.thumbOf(vid, vid.videoWidth, vid.videoHeight) : null); } catch (_e) { finish(null); }
      });
      vid.src = url;
    });
  }

  // -> { blob, fields: {type, mime, name, width, height, duration_ms, thumb} }
  // kind: "auto" (camera / attach), "viewonce", "voice", "doodle".
  // Throws AttachError with a message for the person if it can't be sent.
  async function prepare(kind, file, extra) {
    extra = extra || {};
    let type = kind === "auto" ? await classify(file) : kind;
    if (type === "photo" || type === "viewonce") {
      if (kind === "viewonce" && (await classify(file)) !== "photo") throw new AttachError("View once is for photos only.");
      let p;
      try { p = await preparePhoto(file); }
      catch (e) { throw new AttachError((e && e.userMessage) || PHOTO_FAIL("page"), "photo"); }
      return { blob: p.blob, fields: { type, mime: "image/jpeg", name: "photo.jpg",
        width: p.width, height: p.height, duration_ms: null, thumb: type === "photo" ? b64(p.thumb) : null } };
    }
    if (type === "video") {
      const r = await stripVideo(file);
      const thumb = await videoThumb(r.blob);
      return { blob: r.blob, fields: { type, mime: r.mime, name: r.mime === "video/quicktime" ? "video.mov" : "video.mp4",
        width: r.width || null, height: r.width ? r.height : null, duration_ms: r.duration_ms, thumb: b64(thumb) } };
    }
    if (type === "voice") {
      const ms = Math.round(extra.duration_ms || 0);
      if (ms > VOICE_MAX_MS + 1000) throw new AttachError("Voice messages can be at most 2 minutes.");
      const mime = M.sniff(await head(file));
      const audio = mime === "audio/mp4" || mime === "video/mp4" ? "audio/mp4" : mime === "video/webm" ? "audio/webm" : null;
      if (!audio) throw new AttachError("Couldn't record that voice message.");
      return { blob: file, fields: { type, mime: audio, name: audio === "audio/webm" ? "voice.webm" : "voice.m4a",
        width: null, height: null, duration_ms: ms, thumb: null } };
    }
    if (type === "doodle") {
      if (M.sniff(await head(file)) !== "image/png") throw new AttachError("Couldn't save the doodle.");
      return { blob: file, fields: { type, mime: "image/png", name: "doodle.png", width: extra.width, height: extra.height,
        duration_ms: null, thumb: null } };
    }
    // any other file: as it is, typed by its bytes (never by its name)
    const mime = M.sniff(await head(file)) || "application/octet-stream";
    return { blob: file, fields: { type: "file", mime, name: cleanName(file.name, "file"), width: null, height: null,
      duration_ms: null, thumb: null } };
  }

  // ---------- uploading ciphertext ----------
  async function api(method, url, body, json) {
    const headers = { "X-Tailgate": "1" };
    if (json) headers["Content-Type"] = "application/json";
    else if (body) headers["Content-Type"] = "application/octet-stream";
    let r;
    try {
      r = await fetch(url, { method, headers, body: json ? JSON.stringify(body) : body, credentials: "same-origin", cache: "no-store" });
    } catch (_e) { return { ok: false, network: true, message: "Upload failed. Check your connection." }; }
    let data = {};
    try { data = await r.json(); } catch (_e) { /* not JSON */ }
    if (r.ok && data.ok) return Object.assign({ ok: true }, data);
    return { ok: false, status: r.status, error: data.error, message: data.message || "Upload failed (" + r.status + ")." };
  }
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

  // where: {group} or {conv}, or {scope: "story"|"file"} (Phase E4, with
  // that scope's own size limit in maxOverride). Returns { att, secret } or
  // throws AttachError.
  async function upload(where, type, blob, onProgress, cancelled, maxOverride) {
    const size = blob.size;
    const max = maxOverride || E.ATT_MAX[type];
    if (size > max) throw new AttachError("Too big to send (max " + Math.round(max / MB) + " MB).");
    const start = await api("POST", "/api/attach/start", Object.assign({ kind: type, total_ciphertext_size: E.ciphertextSize(size) }, where), true);
    if (!start.ok) throw new AttachError(start.message);
    const att = start.att;
    const secret = E.newAttachmentSecret();
    try {
      await E.encryptBlob(blob, att, secret, async (i, ct) => {
        for (let attempt = 0; ; attempt++) {
          if (cancelled && cancelled()) throw new AttachError(null, "cancelled");
          const r = await api("PUT", "/api/attach/" + att + "/" + i, ct, false);
          if (r.ok) return;
          if (attempt >= 3 || !(r.network || r.status >= 500)) throw new AttachError(r.message);
          await sleep(500 * (attempt + 1));   // retry the same chunk
        }
      }, onProgress);
    } catch (e) {
      if (e instanceof AttachError) throw e;
      throw new AttachError("Couldn't encrypt this attachment, so it wasn't sent.", "encrypt");
    }
    const fin = await api("POST", "/api/attach/" + att + "/finish", null, false);
    if (!fin.ok) throw new AttachError(fin.message);
    return { att, secret: { key: E.b64e(secret.key), nonce: E.b64e(secret.nonce) } };
  }

  // ---------- opening ----------
  // secret: { att_id, key, nonce, chunks, size, ct_size, mime, type, name }
  const open = new Map();   // att -> Promise<{ url, blob, mime, inline, opfs }>
  let opfsOk = null;
  function opfsAvailable() {
    if (opfsOk === null) opfsOk = call("opfs-check", {}).then((v) => !!v, () => false);
    return opfsOk;
  }
  const INLINE_AS = { photo: "image", viewonce: "image", doodle: "image", video: "video", voice: "audio" };

  async function fetchRange(url, a, z) {
    let r;
    try { r = await fetch(url, { headers: { Range: "bytes=" + a + "-" + (z - 1) }, credentials: "same-origin", cache: "no-store" }); }
    catch (_e) { throw new AttachError("Couldn't load this attachment. Check your connection.", "network"); }
    if (r.status === 404) throw new AttachError("This attachment isn't available any more.", "gone");
    if (!(r.status === 206 || r.status === 200)) throw new AttachError(FAIL, "status");
    const b = new Uint8Array(await r.arrayBuffer());
    if (b.length !== z - a) throw new AttachError(FAIL, "length");
    return b;
  }

  // Decrypt to memory: getChunk(i) gives ciphertext chunk i.
  async function decryptToBlob(s, getChunk, onProgress) {
    const parts = [];
    try {
      await E.decryptChunks({ att_id: s.att_id, key: s.key, nonce: s.nonce, chunks: s.chunks, size: s.size }, getChunk,
        (i, pt) => { parts.push(pt); if (onProgress) onProgress((i + 1) / s.chunks); });
    } catch (e) {
      if (e instanceof AttachError) throw e;
      throw new AttachError(FAIL, "decrypt");
    }
    return new Blob(parts, { type: "application/octet-stream" });
  }

  // What may be shown inline: only bytes that really are what the kind says.
  async function typed(blob, s) {
    const as = INLINE_AS[s.type];
    const sniffed = M.sniff(await head(blob));
    const inline = !!as && M.inlineAs(sniffed, as);
    if (as && !inline) throw new AttachError(FAIL, "type");   // a "photo" that isn't one: never shown
    return { mime: inline ? sniffed : "application/octet-stream", inline };
  }

  function load(s, onProgress) {
    // s.url: a story's or shared file's own ciphertext route (Phase E4)
    const url = s.url || "/a/" + encodeURIComponent(s.att_id);
    const getChunk = (i) => { const [a, z] = E.ctRange(i, s.ct_size); return fetchRange(url, a, z); };
    const memOnly = s.type === "photo" || s.type === "doodle" || s.type === "voice";
    if (memOnly || s.size <= MEM_MAX) {
      return decryptToBlob(s, getChunk, onProgress).then(async (blob) => {
        const t = await typed(blob, s);
        const b = new Blob([blob], { type: t.mime });
        return { url: URL.createObjectURL(b), blob: b, mime: t.mime, inline: t.inline, opfs: null };
      });
    }
    return opfsAvailable().then(async (ok) => {
      if (!ok) throw new AttachError(TOO_LARGE, "no_opfs");
      const name = "a" + s.att_id;
      try {
        await call("opfs", { meta: { att_id: s.att_id, key: s.key, nonce: s.nonce, chunks: s.chunks, size: s.size },
          url, ctSize: s.ct_size, name }, onProgress);
      } catch (e) {
        throw new AttachError(/^fetch 404/.test(e && e.message) ? "This attachment isn't available any more." : FAIL, "opfs");
      }
      const root = await navigator.storage.getDirectory();
      const file = await (await (await root.getDirectoryHandle("orbit-att")).getFileHandle(name)).getFile();   // on disk, not in memory
      const t = await typed(file, s);
      const b = file.slice(0, file.size, t.mime);
      return { url: URL.createObjectURL(b), blob: b, mime: t.mime, inline: t.inline, opfs: name };
    });
  }

  // One decrypted copy per attachment, shared by re-renders.
  function get(s, onProgress) {
    if (!open.has(s.att_id)) {
      const p = load(s, onProgress);
      open.set(s.att_id, p);
      p.catch(() => { if (open.get(s.att_id) === p) open.delete(s.att_id); });   // can be tried again
    }
    return open.get(s.att_id);
  }
  const peek = (att) => open.get(att) || null;

  // The message is gone (expired, deleted, removed, chat closed): revoke its
  // blob URL and delete its OPFS file.
  function release(att) {
    const p = open.get(att);
    if (!p) return;
    open.delete(att);
    p.then((r) => {
      URL.revokeObjectURL(r.url);
      if (r.opfs) deleteOpfs(r.opfs);
    }, () => {});
  }
  async function deleteOpfs(name) {
    try { await (await (await navigator.storage.getDirectory()).getDirectoryHandle("orbit-att")).removeEntry(name); }
    catch (_e) { /* already gone */ }
  }

  // View once: the single-use link gives the whole ciphertext; decrypted in
  // memory only, never OPFS. The caller revokes the URL when the viewer closes.
  async function viewOnce(tokenUrl, s) {
    let r;
    try { r = await fetch(tokenUrl, { credentials: "same-origin", cache: "no-store" }); }
    catch (_e) { throw new AttachError("Couldn't open it. Check your connection.", "network"); }
    if (!r.ok) throw new AttachError("That photo isn't available any more.", "gone");
    const all = new Uint8Array(await r.arrayBuffer());
    if (all.length !== s.ct_size) throw new AttachError(FAIL, "length");
    const blob = await decryptToBlob(s, async (i) => { const [a, z] = E.ctRange(i, s.ct_size); return all.slice(a, z); });
    all.fill(0);
    const t = await typed(blob, s);
    return URL.createObjectURL(new Blob([blob], { type: t.mime }));
  }

  // Save a decrypted file (a download, never opened in the page).
  function download(r, name) {
    const a = document.createElement("a");
    a.href = r.url;
    a.download = cleanName(name, "file");
    a.rel = "noopener";
    document.body.appendChild(a);
    a.click();
    a.remove();
  }

  // Leftovers from an earlier run (the app was closed with a big video open).
  if (navigator.storage && navigator.storage.getDirectory) call("opfs-sweep", {}).catch(() => {});

  window.OrbitAttach = { prepare, upload, get, peek, release, viewOnce, download, AttachError, FAIL, TOO_LARGE, MEM_MAX };
})();
