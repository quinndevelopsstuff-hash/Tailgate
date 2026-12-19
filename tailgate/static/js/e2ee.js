// Orbit end-to-end encryption core (Phase E1). WebCrypto primitives ONLY
// (X25519, Ed25519, HKDF-SHA-256, AES-256-GCM, SHA-256): no custom crypto,
// no crypto library. Pure functions over CryptoKeys and bytes, so the same
// file runs in the app (window.OrbitE2EE) and in Node's tests (require).
//
// Device bundle: Ed25519 signature over
//   device_id (16 raw bytes) || x25519_pub (32) || ed25519_pub (32) || created_at (8-byte big-endian ms)
//
// Envelope v1, for one DM message:
//   msg_key = 32 random bytes, nonce = 12 random bytes
//   aad = UTF-8 JSON {v:1, scope:"dm", conv, sender_device, client_id, ts}
//   ciphertext = AES-256-GCM(msg_key, nonce, JSON plaintext, aad)
//   per recipient device (both people's devices, the sending one included,
//   so it can read its own message after a reload):
//     eph = fresh X25519 pair; shared = X25519(eph.priv, recipient.x25519_pub)
//     kek = HKDF-SHA-256(shared, salt = eph_pub || recipient.x25519_pub, info = "orbit/v1/wrap", 256 bits)
//     wrapped = AES-256-GCM(kek, fresh 12-byte nonce, msg_key, aad = UTF-8 recipient device_id)
//   sig = Ed25519(sender device) over SHA-256(canonical encoding), where the
//   canonical encoding is length-prefixed (4-byte big-endian length, then
//   the bytes) fields: "orbit/v1/sig", aad, nonce, ciphertext, then the
//   recipient count (4-byte big-endian) and, sorted by device_id, each
//   recipient's device_id (UTF-8), eph_pub, wrap_nonce, wrapped.
//   {v, aad, nonce, ciphertext, recipients:[{device_id, eph_pub, wrap_nonce, wrapped}], sig}
//   with every binary field base64url (no padding).
//
// Receiving: the signature is checked (against the sender device's Ed25519
// key from the directory, which must belong to the message's author) BEFORE
// anything else is used; then aad.conv must be the conversation the message
// arrived in, and a client_id already seen on another message is dropped.
(function (root) {
  "use strict";
  const subtle = (root.crypto || globalThis.crypto).subtle;
  const getRandom = (n) => (root.crypto || globalThis.crypto).getRandomValues(new Uint8Array(n));
  const enc = new TextEncoder();
  const dec = new TextDecoder("utf-8", { fatal: true });
  const WRAP_INFO = enc.encode("orbit/v1/wrap");
  const SIG_TAG = enc.encode("orbit/v1/sig");

  // ---------- encoding ----------
  function b64e(bytes) {
    bytes = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    let s = "";
    for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function b64d(str, len) {
    if (typeof str !== "string" || !/^[A-Za-z0-9_-]*$/.test(str) || str.length % 4 === 1) throw new Error("b64");
    const bin = atob(str.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((str.length + 3) % 4));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    if (len !== undefined && out.length !== len) throw new Error("length");
    return out;
  }
  function concat(...parts) {
    let n = 0;
    for (const p of parts) n += p.length;
    const out = new Uint8Array(n);
    let o = 0;
    for (const p of parts) { out.set(p, o); o += p.length; }
    return out;
  }
  function u32(n) { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n); return b; }
  function u64(n) { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(n)); return b; }
  const lp = (bytes) => concat(u32(bytes.length), bytes);
  const raw = async (key) => new Uint8Array(await subtle.exportKey("raw", key));
  function compareBytes(a, b) {
    for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i] - b[i];
    return a.length - b.length;
  }

  // ---------- feature detection: never fall back to weaker crypto ----------
  async function supported() {
    try {
      if (!subtle) return false;
      const x = await subtle.generateKey({ name: "X25519" }, false, ["deriveBits"]);
      const e = await subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
      const sig = await subtle.sign({ name: "Ed25519" }, e.privateKey, new Uint8Array(1));
      const other = await subtle.generateKey({ name: "X25519" }, false, ["deriveBits"]);
      await subtle.deriveBits({ name: "X25519", public: other.publicKey }, x.privateKey, 256);
      return await subtle.verify({ name: "Ed25519" }, e.publicKey, sig, new Uint8Array(1));
    } catch (_e) {
      return false;
    }
  }

  // ---------- device keys ----------
  const bundleBytes = (deviceId, xPub, edPub, createdAt) => concat(b64d(deviceId, 16), xPub, edPub, u64(createdAt));

  // Private keys are generated NON-EXTRACTABLE: the page can use them but
  // never read them out. (Public keys are always exportable.)
  async function generateDevice(now) {
    const x = await subtle.generateKey({ name: "X25519" }, false, ["deriveBits"]);
    const ed = await subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
    const deviceId = b64e(getRandom(16));
    const createdAt = now || Date.now();
    const xPub = await raw(x.publicKey), edPub = await raw(ed.publicKey);
    const sig = new Uint8Array(await subtle.sign({ name: "Ed25519" }, ed.privateKey, bundleBytes(deviceId, xPub, edPub, createdAt)));
    return {
      deviceId, createdAt, xPriv: x.privateKey, edPriv: ed.privateKey,
      bundle: { device_id: deviceId, x25519_pub: b64e(xPub), ed25519_pub: b64e(edPub), created_at: createdAt, bundle_sig: b64e(sig) },
    };
  }

  async function verifyBundle(b) {
    try {
      const xPub = b64d(b.x25519_pub, 32), edPub = b64d(b.ed25519_pub, 32);
      const key = await subtle.importKey("raw", edPub, { name: "Ed25519" }, false, ["verify"]);
      return await subtle.verify({ name: "Ed25519" }, key, b64d(b.bundle_sig, 64), bundleBytes(b.device_id, xPub, edPub, b.created_at));
    } catch (_e) {
      return false;
    }
  }

  // ---------- envelope ----------
  async function sigDigest(aadB, nonce, ct, recipients) {
    const sorted = recipients.slice().sort((a, b) => (a.device_id < b.device_id ? -1 : a.device_id > b.device_id ? 1 : 0));
    const parts = [lp(SIG_TAG), lp(aadB), lp(nonce), lp(ct), u32(sorted.length)];
    for (const r of sorted) {
      parts.push(lp(enc.encode(r.device_id)), lp(b64d(r.eph_pub, 32)), lp(b64d(r.wrap_nonce, 12)), lp(b64d(r.wrapped, 48)));
    }
    return new Uint8Array(await subtle.digest("SHA-256", concat(...parts)));
  }

  async function kekFor(shared, ephPub, recipientPub, usage) {
    const ikm = await subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
    return subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: concat(ephPub, recipientPub), info: WRAP_INFO },
      ikm, { name: "AES-GCM", length: 256 }, false, [usage]);
  }

  // sender: { deviceId, edPriv }. recipients: [{device_id, x25519_pub}] (b64url).
  // plain: an object, e.g. {kind:"text", body, reply_to, fuse}.
  async function encryptDM(conv, sender, recipients, plain, opts) {
    opts = opts || {};
    const aadB = enc.encode(JSON.stringify({
      v: 1, scope: "dm", conv, sender_device: sender.deviceId,
      client_id: opts.clientId || b64e(getRandom(16)), ts: opts.ts || Date.now(),
    }));
    const msgKeyBytes = getRandom(32);
    const nonce = getRandom(12);
    const msgKey = await subtle.importKey("raw", msgKeyBytes, { name: "AES-GCM" }, false, ["encrypt"]);
    const ct = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aadB }, msgKey, enc.encode(JSON.stringify(plain))));
    const out = [];
    for (const r of recipients) {
      const rPub = b64d(r.x25519_pub, 32);
      const rKey = await subtle.importKey("raw", rPub, { name: "X25519" }, false, []);
      const eph = await subtle.generateKey({ name: "X25519" }, false, ["deriveBits"]);
      const ephPub = await raw(eph.publicKey);
      const shared = new Uint8Array(await subtle.deriveBits({ name: "X25519", public: rKey }, eph.privateKey, 256));
      const kek = await kekFor(shared, ephPub, rPub, "encrypt");
      const wrapNonce = getRandom(12);
      const wrapped = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv: wrapNonce, additionalData: enc.encode(r.device_id) }, kek, msgKeyBytes));
      out.push({ device_id: r.device_id, eph_pub: b64e(ephPub), wrap_nonce: b64e(wrapNonce), wrapped: b64e(wrapped) });
    }
    msgKeyBytes.fill(0);
    const digest = await sigDigest(aadB, nonce, ct, out);
    const sig = new Uint8Array(await subtle.sign({ name: "Ed25519" }, sender.edPriv, digest));
    return { v: 1, aad: b64e(aadB), nonce: b64e(nonce), ciphertext: b64e(ct), recipients: out, sig: b64e(sig) };
  }

  // me: { deviceId, xPriv, xPub (b64url) }. senderKeys: Map device_id ->
  // ed25519_pub (b64url) of the message AUTHOR's devices only. seen: Map
  // client_id -> message id (replay check), updated on success. msgId: the
  // server's id for this message.
  // Returns {ok:true, plain, aad} or {ok:false, reason}. Never throws.
  async function decryptDM(env, conv, me, senderKeys, seen, msgId) {
    try {
      if (!env || env.v !== 1 || !Array.isArray(env.recipients)) return { ok: false, reason: "shape" };
      const aadB = b64d(env.aad);
      const aad = JSON.parse(dec.decode(aadB));
      if (!aad || aad.v !== 1 || aad.scope !== "dm" || typeof aad.client_id !== "string") return { ok: false, reason: "shape" };
      const edPub = senderKeys.get(aad.sender_device);
      if (!edPub) return { ok: false, reason: "unknown_sender" };
      const nonce = b64d(env.nonce, 12), ct = b64d(env.ciphertext);
      // 1. the signature, before anything is used
      const vKey = await subtle.importKey("raw", b64d(edPub, 32), { name: "Ed25519" }, false, ["verify"]);
      const digest = await sigDigest(aadB, nonce, ct, env.recipients);
      if (!(await subtle.verify({ name: "Ed25519" }, vKey, b64d(env.sig, 64), digest))) return { ok: false, reason: "bad_signature" };
      // 2. it was written for THIS conversation (the server can't move it)
      if (aad.conv !== conv) return { ok: false, reason: "wrong_conversation" };
      // 3. no replays: one client_id, one message
      const prev = seen.get(aad.client_id);
      if (prev !== undefined && prev !== msgId) return { ok: false, reason: "duplicate" };
      // 4. unwrap our copy of the message key, then the message
      const mine = env.recipients.find((r) => r.device_id === me.deviceId);
      if (!mine) return { ok: false, reason: "not_for_this_device" };
      const ephPub = b64d(mine.eph_pub, 32), myPub = b64d(me.xPub, 32);
      const ephKey = await subtle.importKey("raw", ephPub, { name: "X25519" }, false, []);
      const shared = new Uint8Array(await subtle.deriveBits({ name: "X25519", public: ephKey }, me.xPriv, 256));
      const kek = await kekFor(shared, ephPub, myPub, "decrypt");
      const msgKeyBytes = new Uint8Array(await subtle.decrypt(
        { name: "AES-GCM", iv: b64d(mine.wrap_nonce, 12), additionalData: enc.encode(me.deviceId) }, kek, b64d(mine.wrapped, 48)));
      const msgKey = await subtle.importKey("raw", msgKeyBytes, { name: "AES-GCM" }, false, ["decrypt"]);
      msgKeyBytes.fill(0);
      const pt = await subtle.decrypt({ name: "AES-GCM", iv: nonce, additionalData: aadB }, msgKey, ct);
      const plain = JSON.parse(dec.decode(pt));
      if (!plain || typeof plain !== "object" || plain.kind !== "text" || typeof plain.body !== "string") return { ok: false, reason: "shape" };
      seen.set(aad.client_id, msgId);
      return { ok: true, plain, aad };
    } catch (_e) {
      return { ok: false, reason: "failed" };
    }
  }

  // ---------- safety code ----------
  // SHA-256 over BOTH people's device Ed25519 public keys (32 bytes each),
  // sorted bytewise and concatenated. The first 30 bytes (240 bits) become
  // 12 groups of 20 bits, each shown as 5 digits (value mod 100000).
  async function safetyCode(edPubs) {
    const keys = edPubs.map((k) => b64d(k, 32)).sort(compareBytes);
    const h = new Uint8Array(await subtle.digest("SHA-256", concat(...keys)));
    const groups = [];
    for (let i = 0; i < 12; i++) {
      const bit = i * 20, byte = bit >> 3, shift = bit & 7;
      const v = ((h[byte] << 16) | (h[byte + 1] << 8) | h[byte + 2]) >> (4 - shift);   // 24 bits starting at `bit`, top 20 kept
      groups.push(String((v & 0xFFFFF) % 100000).padStart(5, "0"));
    }
    return groups;
  }

  const api = { supported, generateDevice, verifyBundle, encryptDM, decryptDM, safetyCode, b64e, b64d, bundleBytes };
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.OrbitE2EE = api;
})(typeof self !== "undefined" ? self : globalThis);
