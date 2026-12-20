// Orbit end-to-end encryption core (Phases E1-E3). WebCrypto primitives ONLY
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
//
// Daily keys (Phase E3.5, forward secrecy): each device publishes signed,
// short-lived X25519 keys, one per 24-hour window, a week ahead:
//   {device_id, prekey_id (16 random bytes), x25519_pub, not_before,
//    not_after = not_before + 24h, sig}
//   sig = Ed25519(device identity key) over "orbit/v1/prekey" ||
//         device_id (16 raw) || prekey_id (16 raw) || x25519_pub (32) ||
//         not_before (8 BE) || not_after (8 BE)
// Envelope v3 = v2 with each recipient wrapped to that device's CURRENT
// daily key (checked against the device's identity key and the server's
// time first; a key that fails is treated as missing, never replaced by the
// permanent key):
//   shared = X25519(eph_priv, prekey_pub)
//   kek = HKDF-SHA-256(shared, salt = eph_pub || prekey_pub, info = "orbit/v3/wrap")
//   wrapped = AES-256-GCM(kek, wrap_nonce, msg_key, aad = UTF-8 device_id || prekey_id)
//   recipient entry {device_id, prekey_id, eph_pub, wrap_nonce, wrapped};
//   the signature (tag "orbit/v3/sig") covers each recipient's prekey_id
//   right after its device_id. The aad is v2's with v:3.
// Phones delete a daily key's private half 26 hours after its window ends
// (prekeystore.js), so a stolen phone can't unwrap older messages: those
// say "can't be decrypted on this device any more" (reason prekey_deleted).
(function (root) {
  "use strict";
  const subtle = (root.crypto || globalThis.crypto).subtle;
  const getRandom = (n) => (root.crypto || globalThis.crypto).getRandomValues(new Uint8Array(n));
  const enc = new TextEncoder();
  const dec = new TextDecoder("utf-8", { fatal: true });
  const WRAP_INFO = enc.encode("orbit/v1/wrap");
  const SIG_TAG = enc.encode("orbit/v1/sig");
  const WRAP_INFO_V2 = enc.encode("orbit/v2/wrap");
  const SIG_TAG_V2 = enc.encode("orbit/v2/sig");
  const WRAP_INFO_V3 = enc.encode("orbit/v3/wrap");
  const SIG_TAG_V3 = enc.encode("orbit/v3/sig");
  const PREKEY_TAG = enc.encode("orbit/v1/prekey");
  const PREKEY_WINDOW = 24 * 60 * 60 * 1000;
  const ID16 = /^[A-Za-z0-9_-]{22}$/;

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

  // Storage format v2 (devicestore.js): the pairs are generated EXTRACTABLE
  // only so their private keys can be exported once as PKCS#8 bytes for
  // IndexedDB; the page then uses non-extractable copies re-imported from
  // those bytes (importDeviceKeys). The extractable CryptoKeys never leave
  // this function. (iPhone home-screen apps can lose CryptoKey objects
  // stored in IndexedDB across a relaunch; plain bytes survive.)
  async function generateDeviceForStorage(now) {
    const x = await subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
    const ed = await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
    const deviceId = b64e(getRandom(16));
    const createdAt = now || Date.now();
    const xPub = await raw(x.publicKey), edPub = await raw(ed.publicKey);
    const sig = new Uint8Array(await subtle.sign({ name: "Ed25519" }, ed.privateKey, bundleBytes(deviceId, xPub, edPub, createdAt)));
    return {
      deviceId, createdAt,
      xPkcs8: new Uint8Array(await subtle.exportKey("pkcs8", x.privateKey)),
      edPkcs8: new Uint8Array(await subtle.exportKey("pkcs8", ed.privateKey)),
      bundle: { device_id: deviceId, x25519_pub: b64e(xPub), ed25519_pub: b64e(edPub), created_at: createdAt, bundle_sig: b64e(sig) },
    };
  }
  // PKCS#8 bytes -> NON-extractable private keys, as generateDevice makes them.
  async function importDeviceKeys(xPkcs8, edPkcs8) {
    return {
      xPriv: await subtle.importKey("pkcs8", xPkcs8, { name: "X25519" }, false, ["deriveBits"]),
      edPriv: await subtle.importKey("pkcs8", edPkcs8, { name: "Ed25519" }, false, ["sign"]),
    };
  }
  // Proves the private keys work AND belong to the public bundle: an Ed25519
  // signature that verifies under bundle.ed25519_pub, and an X25519 secret
  // derived with xPriv that matches the one a fresh pair derives against
  // bundle.x25519_pub. -> true | false, never throws.
  async function checkDeviceKeys(dev) {
    try {
      const b = dev.bundle;
      const probe = getRandom(32);
      const sig = await subtle.sign({ name: "Ed25519" }, dev.edPriv, probe);
      const edPub = await subtle.importKey("raw", b64d(b.ed25519_pub, 32), { name: "Ed25519" }, false, ["verify"]);
      if (!(await subtle.verify({ name: "Ed25519" }, edPub, sig, probe))) return false;
      const eph = await subtle.generateKey({ name: "X25519" }, false, ["deriveBits"]);
      const xPub = await subtle.importKey("raw", b64d(b.x25519_pub, 32), { name: "X25519" }, false, []);
      const a = new Uint8Array(await subtle.deriveBits({ name: "X25519", public: eph.publicKey }, dev.xPriv, 256));
      const c = new Uint8Array(await subtle.deriveBits({ name: "X25519", public: xPub }, eph.privateKey, 256));
      return a.length === 32 && compareBytes(a, c) === 0;
    } catch (_e) {
      return false;
    }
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

  // ---------- daily keys (Phase E3.5) ----------
  const prekeyBytes = (deviceId, prekeyId, xPub, nb, na) => concat(PREKEY_TAG, b64d(deviceId, 16), b64d(prekeyId, 16), xPub, u64(nb), u64(na));
  // A new daily key for device {deviceId, edPriv} whose window starts at
  // notBefore. -> { prekey (public, as uploaded), pkcs8 (the private half,
  // for prekeystore.js only) }. The pair is extractable only so its private
  // key can be exported once; it never leaves this function as a CryptoKey.
  async function generatePrekey(device, notBefore) {
    const x = await subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
    const prekeyId = b64e(getRandom(16));
    const xPub = await raw(x.publicKey);
    const nb = notBefore, na = notBefore + PREKEY_WINDOW;
    const sig = new Uint8Array(await subtle.sign({ name: "Ed25519" }, device.edPriv, prekeyBytes(device.deviceId, prekeyId, xPub, nb, na)));
    return {
      prekey: { device_id: device.deviceId, prekey_id: prekeyId, x25519_pub: b64e(xPub), not_before: nb, not_after: na, sig: b64e(sig) },
      pkcs8: new Uint8Array(await subtle.exportKey("pkcs8", x.privateKey)),
    };
  }
  // Is this a well-formed daily key of deviceId, signed by that device's
  // identity key edPub (b64url, from the directory), with a 24-hour window?
  async function verifyPrekey(pk, deviceId, edPub) {
    try {
      if (!pk || typeof pk !== "object" || pk.device_id !== deviceId || !ID16.test(pk.prekey_id)) return false;
      if (!Number.isSafeInteger(pk.not_before) || pk.not_after !== pk.not_before + PREKEY_WINDOW) return false;
      const key = await subtle.importKey("raw", b64d(edPub, 32), { name: "Ed25519" }, false, ["verify"]);
      return await subtle.verify({ name: "Ed25519" }, key, b64d(pk.sig, 64),
        prekeyBytes(deviceId, pk.prekey_id, b64d(pk.x25519_pub, 32), pk.not_before, pk.not_after));
    } catch (_e) {
      return false;
    }
  }
  const inWindow = (pk, serverNow) => !!pk && pk.not_before <= serverNow && serverNow < pk.not_after;
  // A directory bundle's daily key if it may be used now: the device is
  // active, its key verifies against the device's identity key, and its
  // window contains serverNow (the SERVER's time, never this phone's clock).
  // -> the prekey, or null (the device is treated as having none).
  async function usablePrekey(bundle, serverNow) {
    if (!bundle || bundle.removed || !inWindow(bundle.prekey, serverNow)) return null;
    return (await verifyPrekey(bundle.prekey, bundle.device_id, bundle.ed25519_pub)) ? bundle.prekey : null;
  }
  // Directory bundles -> { recipients: [{device_id, prekey}], stale: [bundle] }
  async function recipientsV3(bundles, serverNow) {
    const out = { recipients: [], stale: [] };
    for (const b of bundles) {
      if (b.removed) continue;
      const pk = await usablePrekey(b, serverNow);
      if (pk) out.recipients.push({ device_id: b.device_id, prekey: pk });
      else out.stale.push(b);
    }
    return out;
  }
  // PKCS#8 bytes -> the NON-extractable private half of a daily key.
  const importPrekey = (pkcs8) => subtle.importKey("pkcs8", pkcs8, { name: "X25519" }, false, ["deriveBits"]);
  // Does this private key belong to the public key xPub (b64url)? Never throws.
  async function checkPrekeyPair(priv, xPub) {
    try {
      const eph = await subtle.generateKey({ name: "X25519" }, false, ["deriveBits"]);
      const pub = await subtle.importKey("raw", b64d(xPub, 32), { name: "X25519" }, false, []);
      const a = new Uint8Array(await subtle.deriveBits({ name: "X25519", public: eph.publicKey }, priv, 256));
      const c = new Uint8Array(await subtle.deriveBits({ name: "X25519", public: pub }, eph.privateKey, 256));
      return a.length === 32 && compareBytes(a, c) === 0;
    } catch (_e) {
      return false;
    }
  }

  // ---------- envelope ----------
  async function sigDigest(aadB, nonce, ct, recipients, tag) {
    const sorted = recipients.slice().sort((a, b) => (a.device_id < b.device_id ? -1 : a.device_id > b.device_id ? 1 : 0));
    const v3 = tag === SIG_TAG_V3;
    const parts = [lp(tag || SIG_TAG), lp(aadB), lp(nonce), lp(ct), u32(sorted.length)];
    for (const r of sorted) {
      parts.push(lp(enc.encode(r.device_id)));
      if (v3) parts.push(lp(enc.encode(r.prekey_id)));
      parts.push(lp(b64d(r.eph_pub, 32)), lp(b64d(r.wrap_nonce, 12)), lp(b64d(r.wrapped, 48)));
    }
    return new Uint8Array(await subtle.digest("SHA-256", concat(...parts)));
  }

  async function kekFor(shared, ephPub, recipientPub, usage, info) {
    const ikm = await subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
    return subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: concat(ephPub, recipientPub), info: info || WRAP_INFO },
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
    return seal(1, aadB, sender, recipients, plain);
  }

  const WRAP_INFOS = { 1: WRAP_INFO, 2: WRAP_INFO_V2, 3: WRAP_INFO_V3 };
  const SIG_TAGS = { 1: SIG_TAG, 2: SIG_TAG_V2, 3: SIG_TAG_V3 };
  // v1/v2 recipients: [{device_id, x25519_pub}] (the permanent key).
  // v3 recipients: [{device_id, prekey: {prekey_id, x25519_pub}}] (the
  // current daily key; recipientsV3 picks and checks them).
  async function seal(v, aadB, sender, recipients, plain) {
    const wrapInfo = WRAP_INFOS[v], sigTag = SIG_TAGS[v];
    const msgKeyBytes = getRandom(32);
    const nonce = getRandom(12);
    const msgKey = await subtle.importKey("raw", msgKeyBytes, { name: "AES-GCM" }, false, ["encrypt"]);
    const ct = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aadB }, msgKey, enc.encode(JSON.stringify(plain))));
    const out = [];
    for (const r of recipients) {
      if (v === 3 && !(r.prekey && ID16.test(r.prekey.prekey_id))) throw new Error("no daily key for a recipient");
      const rPub = b64d(v === 3 ? r.prekey.x25519_pub : r.x25519_pub, 32);
      const rKey = await subtle.importKey("raw", rPub, { name: "X25519" }, false, []);
      const eph = await subtle.generateKey({ name: "X25519" }, false, ["deriveBits"]);
      const ephPub = await raw(eph.publicKey);
      const shared = new Uint8Array(await subtle.deriveBits({ name: "X25519", public: rKey }, eph.privateKey, 256));
      const kek = await kekFor(shared, ephPub, rPub, "encrypt", wrapInfo);
      const wrapNonce = getRandom(12);
      const wrapAad = enc.encode(v === 3 ? r.device_id + r.prekey.prekey_id : r.device_id);
      const wrapped = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv: wrapNonce, additionalData: wrapAad }, kek, msgKeyBytes));
      if (v === 3) out.push({ device_id: r.device_id, prekey_id: r.prekey.prekey_id, eph_pub: b64e(ephPub), wrap_nonce: b64e(wrapNonce), wrapped: b64e(wrapped) });
      else out.push({ device_id: r.device_id, eph_pub: b64e(ephPub), wrap_nonce: b64e(wrapNonce), wrapped: b64e(wrapped) });
    }
    msgKeyBytes.fill(0);
    const digest = await sigDigest(aadB, nonce, ct, out, sigTag);
    const sig = new Uint8Array(await subtle.sign({ name: "Ed25519" }, sender.edPriv, digest));
    return { v, aad: b64e(aadB), nonce: b64e(nonce), ciphertext: b64e(ct), recipients: out, sig: b64e(sig) };
  }

  // ---------- envelope v2 (Phase E2) ----------
  // v1's structure with a wider aad:
  //   {v:2, scope, conv | group, sender_device, client_id, ts, target?}
  //   scope "dm" | "group" for messages, "vote" | "react" for votes and
  //   reactions; exactly one of conv (a DM) / group; target = the server
  //   message id a vote or reaction belongs to (only for those).
  // Domain-separated from v1: HKDF info "orbit/v2/wrap", signature tag
  // "orbit/v2/sig". The plaintext is strict JSON by kind (validatePlain).
  // chat: { conv } or { group }. opts: { target, clientId, ts }.
  async function encryptV2(scope, chat, sender, recipients, plain, opts) {
    return encryptWith(2, scope, chat, sender, recipients, plain, opts);
  }
  // ---------- envelope v3 (Phase E3.5): everything new is sent this way ----------
  // recipients: recipientsV3(...).recipients.
  async function encryptV3(scope, chat, sender, recipients, plain, opts) {
    return encryptWith(3, scope, chat, sender, recipients, plain, opts);
  }
  async function encryptWith(v, scope, chat, sender, recipients, plain, opts) {
    opts = opts || {};
    const aad = { v, scope };
    if (chat.group) aad.group = chat.group; else aad.conv = chat.conv;
    aad.sender_device = sender.deviceId;
    aad.client_id = opts.clientId || b64e(getRandom(16));
    aad.ts = opts.ts || Date.now();
    if (scope === "vote" || scope === "react") aad.target = opts.target;
    const err = validatePlain(plain, scope, opts.limits);
    if (err) throw new Error("invalid plaintext: " + err);
    return seal(v, enc.encode(JSON.stringify(aad)), sender, recipients, plain);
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

  // Decrypt v1 (DM text, E1), v2 or v3. For v3, me.prekey(prekey_id) must
  // return this device's private daily key { priv, pub (b64url) }, or null
  // once it's deleted (-> reason "prekey_deleted": forward secrecy working).
  // expect: { scope: "dm"|"group"|"vote"|"react",
  // conv | group: where it arrived, target: the message a vote/reaction is
  // attached to, kind: the type the server says it is (messages only),
  // limits }. seenKey: the identity the replay check binds a client_id to
  // (the server message id, or "vote:<target>:<author>").
  // Returns {ok:true, plain, aad} or {ok:false, reason}. Never throws.
  async function openEnvelope(env, expect, me, senderKeys, seen, seenKey) {
    try {
      if (!env || ![1, 2, 3].includes(env.v) || !Array.isArray(env.recipients)) return { ok: false, reason: "shape" };
      const v = env.v;
      const aadB = b64d(env.aad);
      const aad = JSON.parse(dec.decode(aadB));
      if (!aad || aad.v !== v || typeof aad.client_id !== "string" || typeof aad.sender_device !== "string") return { ok: false, reason: "shape" };
      const edPub = senderKeys.get(aad.sender_device);
      if (!edPub) return { ok: false, reason: "unknown_sender" };
      const nonce = b64d(env.nonce, 12), ct = b64d(env.ciphertext);
      // 1. the signature, before anything is used
      const vKey = await subtle.importKey("raw", b64d(edPub, 32), { name: "Ed25519" }, false, ["verify"]);
      const digest = await sigDigest(aadB, nonce, ct, env.recipients, SIG_TAGS[v]);
      if (!(await subtle.verify({ name: "Ed25519" }, vKey, b64d(env.sig, 64), digest))) return { ok: false, reason: "bad_signature" };
      // 2. it was written for THIS place: scope, chat, target
      const keys = Object.keys(aad).sort().join(",");
      if (v === 1) {
        if (expect.scope !== "dm" || aad.scope !== "dm" || keys !== "client_id,conv,scope,sender_device,ts,v") return { ok: false, reason: "wrong_scope" };
      } else {
        const chatKey = expect.group ? "group" : "conv";
        const targeted = expect.scope === "vote" || expect.scope === "react";
        const want = ["client_id", chatKey, "scope", "sender_device", "ts", "v"].concat(targeted ? ["target"] : []).sort().join(",");
        if (aad.scope !== expect.scope || keys !== want) return { ok: false, reason: "wrong_scope" };
        if (targeted && aad.target !== expect.target) return { ok: false, reason: "wrong_target" };
      }
      const chatKey = expect.group ? "group" : "conv";
      if (aad[chatKey] !== (expect.group || expect.conv)) return { ok: false, reason: "wrong_conversation" };
      if (typeof aad.ts !== "number" || !Number.isInteger(aad.ts)) return { ok: false, reason: "shape" };
      // 3. no replays: one client_id, one message (or one vote slot)
      const prev = seen.get(aad.client_id);
      if (prev !== undefined && prev !== seenKey) return { ok: false, reason: "duplicate" };
      // 4. unwrap our copy of the message key, then the message
      const mine = env.recipients.find((r) => r.device_id === me.deviceId);
      if (!mine) return { ok: false, reason: "not_for_this_device" };
      let myPriv = me.xPriv, myPub = b64d(me.xPub, 32), wrapAad = enc.encode(me.deviceId);
      if (v === 3) {
        // the private half of the daily key it was wrapped to; NEVER the
        // permanent key
        if (typeof mine.prekey_id !== "string" || !ID16.test(mine.prekey_id)) return { ok: false, reason: "shape" };
        const pk = me.prekey ? await me.prekey(mine.prekey_id) : null;
        if (!pk) return { ok: false, reason: "prekey_deleted" };
        myPriv = pk.priv; myPub = b64d(pk.pub, 32); wrapAad = enc.encode(me.deviceId + mine.prekey_id);
      }
      const ephPub = b64d(mine.eph_pub, 32);
      const ephKey = await subtle.importKey("raw", ephPub, { name: "X25519" }, false, []);
      const shared = new Uint8Array(await subtle.deriveBits({ name: "X25519", public: ephKey }, myPriv, 256));
      const kek = await kekFor(shared, ephPub, myPub, "decrypt", WRAP_INFOS[v]);
      const msgKeyBytes = new Uint8Array(await subtle.decrypt(
        { name: "AES-GCM", iv: b64d(mine.wrap_nonce, 12), additionalData: wrapAad }, kek, b64d(mine.wrapped, 48)));
      const msgKey = await subtle.importKey("raw", msgKeyBytes, { name: "AES-GCM" }, false, ["decrypt"]);
      msgKeyBytes.fill(0);
      const pt = await subtle.decrypt({ name: "AES-GCM", iv: nonce, additionalData: aadB }, msgKey, ct);
      let plain = JSON.parse(dec.decode(pt));
      if (v === 1) {
        // E1 DM text: {kind:"text", body, reply_to, fuse}
        if (!plain || typeof plain !== "object" || plain.kind !== "text" || typeof plain.body !== "string") return { ok: false, reason: "shape" };
        plain = { kind: "text", body: plain.body, reply_to: typeof plain.reply_to === "string" ? plain.reply_to : null };
      } else if (validatePlain(plain, expect.scope, expect.limits)) {
        return { ok: false, reason: "shape" };
      }
      if (expect.kind && plain.kind !== expect.kind) return { ok: false, reason: "wrong_kind" };
      seen.set(aad.client_id, seenKey);
      return { ok: true, plain, aad };
    } catch (_e) {
      return { ok: false, reason: "failed" };
    }
  }

  // ---------- strict plaintexts (v2) ----------
  // The same limits extras.py applies (lengths in code points, like Python).
  const LIMITS = {
    text: 2000, pollQuestion: 200, pollOption: 80, pollMin: 2, pollMax: 6, planTitle: 120, planPlace: 120,
    // the app's fixed set (app.py REACTIONS): fire, joy, wow, heart, thumbs up, thumbs down
    reactions: ["\uD83D\uDD25", "\uD83D\uDE02", "\uD83D\uDE2E", "\u2764\uFE0F", "\uD83D\uDC4D", "\uD83D\uDC4E"],
  };
  const PLAN_CHOICES = ["in", "maybe", "out"];
  const WHEN = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/;
  const CTRL = /[\u0000-\u001f\u007f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/;
  const cps = (s) => [...s].length;
  const exactKeys = (o, keys) => !!o && typeof o === "object" && !Array.isArray(o) && Object.keys(o).sort().join(",") === keys.slice().sort().join(",");
  // one line of text: a string, no control characters, trimmed, within the limit
  function line(s, max, required) {
    if (typeof s !== "string" || CTRL.test(s) || s !== s.trim() || /\s{2,}/.test(s)) return false;
    return (!required || s.length > 0) && cps(s) <= max;
  }
  function validWhen(w) {
    if (w === null) return true;
    if (typeof w !== "string" || !WHEN.test(w)) return false;
    const [d, t] = w.split("T"), [y, mo, da] = d.split("-").map(Number), [hh, mm] = t.split(":").map(Number);
    const dt = new Date(Date.UTC(y, mo - 1, da, hh, mm));
    return dt.getUTCFullYear() === y && dt.getUTCMonth() === mo - 1 && dt.getUTCDate() === da && dt.getUTCHours() === hh && dt.getUTCMinutes() === mm;
  }
  // Returns null if valid, else a short reason. scope: "dm"|"group" (text,
  // poll, plan), "vote" or "react".
  function validatePlain(p, scope, limits) {
    const L = Object.assign({}, LIMITS, limits || {});
    if (!p || typeof p !== "object" || Array.isArray(p)) return "not_object";
    if (scope === "vote") {
      if (!exactKeys(p, ["kind", "choice"]) || p.kind !== "vote") return "keys";
      const c = p.choice;
      if (c === null || PLAN_CHOICES.includes(c)) return null;
      if (!Array.isArray(c) || c.length > L.pollMax || !c.every((i) => Number.isInteger(i) && i >= 0 && i < L.pollMax)) return "choice";
      return new Set(c).size === c.length ? null : "choice";
    }
    if (scope === "react") {
      if (!exactKeys(p, ["kind", "emoji"]) || p.kind !== "react") return "keys";
      return p.emoji === null || L.reactions.includes(p.emoji) ? null : "emoji";
    }
    if (scope !== "dm" && scope !== "group") return "scope";
    if (p.kind === "text") {
      if (!exactKeys(p, ["kind", "body", "reply_to"])) return "keys";
      if (typeof p.body !== "string" || !p.body.trim() || cps(p.body) > L.text) return "body";
      return p.reply_to === null || (typeof p.reply_to === "string" && /^[A-Za-z0-9_-]{1,64}$/.test(p.reply_to)) ? null : "reply_to";
    }
    if (p.kind === "poll") {
      if (!exactKeys(p, ["kind", "question", "options", "multi"])) return "keys";
      if (!line(p.question, L.pollQuestion, true) || typeof p.multi !== "boolean") return "question";
      const o = p.options;
      if (!Array.isArray(o) || o.length < L.pollMin || o.length > L.pollMax || !o.every((x) => line(x, L.pollOption, true))) return "options";
      return new Set(o.map((x) => x.toLowerCase())).size === o.length ? null : "duplicate_options";
    }
    if (p.kind === "plan") {
      if (!exactKeys(p, ["kind", "title", "place", "when"])) return "keys";
      if (!line(p.title, L.planTitle, true)) return "title";
      if (p.place !== null && !line(p.place, L.planPlace, true)) return "place";
      return validWhen(p.when) ? null : "when";
    }
    if (p.kind === "attachment") return validAttachment(p, L);
    return "kind";
  }
  // Sending side: tidy free text the way extras.one_line does, then validate.
  function oneLine(s) { return String(s == null ? "" : s).replace(new RegExp(CTRL.source, "g"), "").replace(/\s+/g, " ").trim(); }

  // ---------- client-side tallies (Phase E2) ----------
  // votes: [{author, ts, choice}] from envelopes that verified (signature by
  // a device OF THAT AUTHOR, right chat, right target). Only the newest vote
  // per author counts; a choice that doesn't fit the poll is ignored.
  // poll: {kind:"poll", options, multi} or {kind:"plan"}.
  // Returns {String(choice): [uids]}, the shape the chat view renders.
  function tallyVotes(votes, poll) {
    const newest = new Map();
    for (const vt of votes) {
      const prev = newest.get(vt.author);
      if (!prev || vt.ts > prev.ts) newest.set(vt.author, vt);
    }
    const out = {};
    const add = (c, uid) => { (out[String(c)] = out[String(c)] || []).push(uid); };
    for (const [uid, vt] of newest) {
      const c = vt.choice;
      if (poll.kind === "plan") {
        if (PLAN_CHOICES.includes(c)) add(c, uid);
        continue;
      }
      if (!Array.isArray(c) || (!poll.multi && c.length > 1)) continue;
      if (!c.every((i) => Number.isInteger(i) && i >= 0 && i < poll.options.length) || new Set(c).size !== c.length) continue;
      for (const i of c) add(i, uid);
    }
    return out;
  }
  // reactions: [{author, ts, emoji}]; newest per author; null = removed.
  // Returns {emoji: [uids]} in order of when each was set.
  function tallyReactions(list, allowed) {
    const ok = allowed || LIMITS.reactions;
    const newest = new Map();
    for (const r of list) {
      const prev = newest.get(r.author);
      if (!prev || r.ts > prev.ts) newest.set(r.author, r);
    }
    const out = {};
    for (const r of [...newest.values()].sort((a, b) => a.ts - b.ts)) {
      if (r.emoji === null || !ok.includes(r.emoji)) continue;
      (out[r.emoji] = out[r.emoji] || []).push(r.author);
    }
    return out;
  }

  // ---------- attachments (Phase E3) ----------
  // Chat attachments (photos, videos, files, voice, doodles, view once) are
  // encrypted in 1 MiB chunks, so a 1 GB file never has to sit in memory:
  //   file_key = 32 random bytes, base_nonce = 12 random bytes, fresh for
  //   every attachment (never reused)
  //   chunk i (0-based) of the plaintext, 1 MiB each, the last one shorter
  //   (an empty file is ONE empty chunk):
  //     nonce_i = base_nonce XOR i, i as a 96-bit big-endian counter
  //     aad_i   = "orbit/v1/att" || att_id (UTF-8, always 22 characters)
  //               || i (8-byte big-endian) || final (1 byte: 1 on the last chunk, else 0)
  //     ct_i    = AES-256-GCM(file_key, nonce_i, chunk_i, aad_i)   (chunk + 16-byte tag)
  //   The ciphertext is ct_0 || ct_1 || ... (plaintext size + 16 bytes per
  //   chunk). Binding i and att_id into the aad makes a reordered, swapped or
  //   moved chunk fail; the final flag makes a truncated file fail.
  // file_key, base_nonce, the chunk count, the exact size, the mime type, the
  // name and the kind's details travel INSIDE a v2 message envelope
  // (plaintext kind "attachment", validated by validatePlain).
  const ATT_CHUNK = 1024 * 1024;
  const ATT_TAG = enc.encode("orbit/v1/att");
  const ATT_ID = /^[A-Za-z0-9_-]{22}$/;
  const chunkCount = (size) => Math.max(1, Math.ceil(size / ATT_CHUNK));
  const ciphertextSize = (size) => size + 16 * chunkCount(size);
  // byte range [start, end) of ciphertext chunk i
  const ctRange = (i, ctSize) => [i * (ATT_CHUNK + 16), Math.min(ctSize, (i + 1) * (ATT_CHUNK + 16))];
  function attNonce(base, i) {
    const n = new Uint8Array(base);
    const c = u64(i);
    for (let k = 0; k < 8; k++) n[4 + k] ^= c[k];
    return n;
  }
  function attAad(attId, i, final) {
    if (typeof attId !== "string" || !ATT_ID.test(attId)) throw new Error("att_id");
    return concat(ATT_TAG, enc.encode(attId), u64(i), new Uint8Array([final ? 1 : 0]));
  }
  function newAttachmentSecret() {
    return { key: getRandom(32), nonce: getRandom(12) };
  }
  const importAttKey = (keyBytes) => subtle.importKey("raw", keyBytes, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
  async function encryptChunk(key, base, attId, i, final, data) {
    return new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv: attNonce(base, i), additionalData: attAad(attId, i, final) }, key, data));
  }
  // Throws on ANY failure (tampering, wrong position, wrong file, wrong final flag).
  async function decryptChunk(key, base, attId, i, final, data) {
    return new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv: attNonce(base, i), additionalData: attAad(attId, i, final) }, key, data));
  }
  // Read a Blob/File ONE chunk at a time (File.slice), encrypt it and hand it
  // to sink(i, ciphertext) (an upload), awaiting it before reading the next.
  async function encryptBlob(blob, attId, secret, sink, onProgress) {
    const n = chunkCount(blob.size);
    const key = await importAttKey(secret.key);
    for (let i = 0; i < n; i++) {
      const part = new Uint8Array(await blob.slice(i * ATT_CHUNK, Math.min(blob.size, (i + 1) * ATT_CHUNK)).arrayBuffer());
      const ct = await encryptChunk(key, secret.nonce, attId, i, i === n - 1, part);
      part.fill(0);
      await sink(i, ct);
      if (onProgress) onProgress((i + 1) / n);
    }
    return n;
  }
  // getChunk(i) -> Promise<Uint8Array ciphertext of chunk i>; sink(i, plain)
  // receives each decrypted chunk in order. Throws if anything fails, so a
  // caller shows nothing partial. meta: { att_id, key, nonce, chunks, size }
  // (key/nonce as base64url, as in the envelope).
  async function decryptChunks(meta, getChunk, sink) {
    const key = await importAttKey(b64d(meta.key, 32));
    const base = b64d(meta.nonce, 12);
    let total = 0;
    for (let i = 0; i < meta.chunks; i++) {
      const ct = await getChunk(i);
      const final = i === meta.chunks - 1;
      const pt = await decryptChunk(key, base, meta.att_id, i, final, ct);
      if (!final && pt.length !== ATT_CHUNK) throw new Error("chunk size");
      total += pt.length;
      await sink(i, pt);
    }
    if (total !== meta.size) throw new Error("size");
    return total;
  }

  const ATT_TYPES = ["photo", "video", "file", "voice", "doodle", "viewonce"];
  const ATT_MAX = {   // plaintext bytes; the server checks the ciphertext size too
    photo: 25 * 1024 * 1024, viewonce: 25 * 1024 * 1024, doodle: 4 * 1024 * 1024,
    voice: 10 * 1024 * 1024, video: 1024 * 1024 * 1024, file: 1024 * 1024 * 1024,
  };
  const ATT_MIMES = {
    photo: ["image/jpeg"], viewonce: ["image/jpeg"], doodle: ["image/png"],
    video: ["video/mp4", "video/quicktime"], voice: ["audio/mp4", "audio/webm"],
  };
  const VOICE_MAX_MS = 120 * 1000;
  const VIDEO_MAX_MS = 24 * 3600 * 1000;
  const THUMB_MAX = 4096;
  const ATT_KEYS = ["kind", "type", "att_id", "key", "nonce", "chunks", "size", "mime", "name", "width", "height", "duration_ms", "thumb", "reply_to"];
  const dim = (n) => Number.isInteger(n) && n >= 1 && n <= 16384;
  function validAttachment(p, L) {
    if (!exactKeys(p, ATT_KEYS)) return "keys";
    const t = p.type;
    if (!ATT_TYPES.includes(t)) return "type";
    if (typeof p.att_id !== "string" || !ATT_ID.test(p.att_id)) return "att_id";
    try { b64d(p.key, 32); b64d(p.nonce, 12); } catch (_e) { return "key"; }
    const max = (L.attMax && L.attMax[t]) || ATT_MAX[t];
    if (!Number.isInteger(p.size) || p.size < 0 || p.size > max) return "size";
    if (p.size === 0 && t !== "file") return "size";
    if (p.chunks !== chunkCount(p.size)) return "chunks";
    if (typeof p.mime !== "string") return "mime";
    if (ATT_MIMES[t] ? !ATT_MIMES[t].includes(p.mime) : !/^[a-z]+\/[a-z0-9][a-z0-9.+-]{0,80}$/.test(p.mime)) return "mime";
    if (!line(p.name, 180, true) || /[/\\]/.test(p.name)) return "name";
    const imageLike = t === "photo" || t === "viewonce" || t === "doodle";
    if (imageLike) { if (!dim(p.width) || !dim(p.height)) return "size_px"; }
    else if (t === "video") { if (!((p.width === null && p.height === null) || (dim(p.width) && dim(p.height)))) return "size_px"; }
    else if (p.width !== null || p.height !== null) return "size_px";
    if (t === "voice") { if (!Number.isInteger(p.duration_ms) || p.duration_ms < 0 || p.duration_ms > VOICE_MAX_MS + 1000) return "duration"; }
    else if (t === "video") { if (!Number.isInteger(p.duration_ms) || p.duration_ms < 0 || p.duration_ms > VIDEO_MAX_MS) return "duration"; }
    else if (p.duration_ms !== null) return "duration";
    if (p.thumb !== null) {
      if (t !== "photo" && t !== "video") return "thumb";   // never for view once
      let b;
      try { b = b64d(p.thumb); } catch (_e) { return "thumb"; }
      if (b.length > THUMB_MAX || b.length < 4 || b[0] !== 0xFF || b[1] !== 0xD8 || b[2] !== 0xFF) return "thumb";
    }
    return p.reply_to === null || (typeof p.reply_to === "string" && /^[A-Za-z0-9_-]{1,64}$/.test(p.reply_to)) ? null : "reply_to";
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

  const api = {
    supported, generateDevice, generateDeviceForStorage, importDeviceKeys, checkDeviceKeys, verifyBundle, encryptDM, decryptDM, safetyCode, b64e, b64d, bundleBytes,
    encryptV2, encryptV3, openEnvelope, generatePrekey, verifyPrekey, usablePrekey, recipientsV3, importPrekey, checkPrekeyPair,
    prekeyBytes, PREKEY_WINDOW, validatePlain, oneLine, tallyVotes, tallyReactions, LIMITS,
    ATT_CHUNK, ATT_MAX, ATT_TYPES, ATT_ID, chunkCount, ciphertextSize, ctRange, newAttachmentSecret, importAttKey,
    encryptChunk, decryptChunk, encryptBlob, decryptChunks,
  };
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.OrbitE2EE = api;
})(typeof self !== "undefined" ? self : globalThis);
