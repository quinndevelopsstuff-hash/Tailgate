// Orbit attachment worker (Phase E3). Heavy work off the main thread:
//   photo  - decode, redraw and re-encode a photo (media-prep.js)
//   video  - strip an MP4/MOV's metadata (mp4strip.js)
//   opfs   - fetch an encrypted attachment chunk by chunk (Range), decrypt it
//            and write the plaintext straight to a file in the Origin
//            Private File System (sync access handle), so a big video never
//            sits in memory. Any failure deletes the partial file.
//   opfs-check / opfs-sweep - is OPFS usable here; remove old files.
// The same crypto as the page (e2ee.js); no other code is loaded.
"use strict";
importScripts("e2ee.js", "media-prep.js", "mp4strip.js");
const E = self.OrbitE2EE, M = self.OrbitMedia, V = self.OrbitMp4;
const DIR = "orbit-att";

async function attDir(create) {
  const root = await navigator.storage.getDirectory();
  return root.getDirectoryHandle(DIR, { create: !!create });
}

async function fetchChunk(url, i, ctSize) {
  const [a, z] = E.ctRange(i, ctSize);
  const r = await fetch(url, { headers: { Range: "bytes=" + a + "-" + (z - 1) }, credentials: "same-origin", cache: "no-store" });
  if (!(r.status === 206 || (r.status === 200 && a === 0 && z === ctSize))) throw new Error("fetch " + r.status);
  const b = new Uint8Array(await r.arrayBuffer());
  if (b.length !== z - a) throw new Error("length");
  return b;
}

async function decryptToOpfs(id, { meta, url, ctSize, name }) {
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(name)) throw new Error("name");
  const dir = await attDir(true);
  const fh = await dir.getFileHandle(name, { create: true });
  const ah = await fh.createSyncAccessHandle();
  let ok = false;
  try {
    ah.truncate(0);
    let at = 0;
    await E.decryptChunks(meta, (i) => fetchChunk(url, i, ctSize), (i, pt) => {
      const n = ah.write(pt, { at });
      if (n !== pt.length) throw new Error("write");
      at += pt.length;
      pt.fill(0);
      self.postMessage({ id, progress: (i + 1) / meta.chunks });
    });
    ah.flush();
    ok = true;
  } finally {
    ah.close();
    if (!ok) { try { await dir.removeEntry(name); } catch (_e) { /* already gone */ } }   // nothing partial
  }
  return { name };
}

async function opfsCheck() {
  try {
    if (!navigator.storage || !navigator.storage.getDirectory) return false;
    const dir = await attDir(true);
    const fh = await dir.getFileHandle("probe", { create: true });
    if (typeof fh.createSyncAccessHandle !== "function") return false;
    const ah = await fh.createSyncAccessHandle();
    ah.close();
    await dir.removeEntry("probe");
    return true;
  } catch (_e) { return false; }
}

async function opfsSweep(keep) {
  try {
    const dir = await attDir(false);
    const names = [];
    for await (const [n] of dir.entries()) if (!(keep || []).includes(n)) names.push(n);
    for (const n of names) { try { await dir.removeEntry(n); } catch (_e) { /* in use */ } }
    return names.length;
  } catch (_e) { return 0; }
}

self.onmessage = async (ev) => {
  const { id, op, args } = ev.data || {};
  try {
    let result;
    if (op === "photo") result = await M.preparePhoto(args.file, { maxEdge: args.maxEdge });
    else if (op === "video") {
      const r = await V.stripVideo(args.file);
      result = { blob: r.blob, mime: r.mime, duration_ms: r.duration_ms, width: r.width, height: r.height };
    } else if (op === "opfs") result = await decryptToOpfs(id, args);
    else if (op === "opfs-check") result = await opfsCheck();
    else if (op === "opfs-sweep") result = await opfsSweep(args && args.keep);
    else throw new Error("op");
    self.postMessage({ id, ok: true, result });
  } catch (e) {
    self.postMessage({ id, ok: false, error: { message: (e && e.userMessage) || null, reason: String((e && (e.reason || e.message)) || e) } });
  }
};
