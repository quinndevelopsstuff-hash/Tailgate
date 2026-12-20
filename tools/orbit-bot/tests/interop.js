// Interop harness: runs the app's REAL e2ee.js under Node, so the Python
// port can be checked against it in both directions. One JSON request on
// stdin, one JSON answer on stdout. Used by tests/test_orbit_bot_interop.py.
"use strict";
const path = require("path");
const E = require(path.join(__dirname, "..", "..", "..", "tailgate", "static", "js", "e2ee.js"));
const subtle = globalThis.crypto.subtle;

async function deviceFrom(d) {
  // d: { bundle, x_pkcs8, ed_pkcs8 } (b64url)
  const k = await E.importDeviceKeys(E.b64d(d.x_pkcs8), E.b64d(d.ed_pkcs8));
  return { deviceId: d.bundle.device_id, xPriv: k.xPriv, edPriv: k.edPriv, bundle: d.bundle };
}

const ops = {
  async gen_device(q) {
    const d = await E.generateDeviceForStorage(q.now);
    return { bundle: d.bundle, x_pkcs8: E.b64e(d.xPkcs8), ed_pkcs8: E.b64e(d.edPkcs8) };
  },
  async verify_bundle(q) { return { ok: await E.verifyBundle(q.bundle) }; },
  async gen_prekey(q) {
    const g = await E.generatePrekey(await deviceFrom(q.device), q.not_before);
    return { prekey: g.prekey, pkcs8: E.b64e(g.pkcs8) };
  },
  async verify_prekey(q) { return { ok: await E.verifyPrekey(q.prekey, q.device_id, q.ed25519_pub) }; },
  async check_prekey_pair(q) {
    return { ok: await E.checkPrekeyPair(await E.importPrekey(E.b64d(q.pkcs8)), q.x25519_pub) };
  },
  async recipients(q) {
    const r = await E.recipientsV3(q.bundles, q.server_now);
    return { recipients: r.recipients.map((x) => x.device_id), stale: r.stale.map((x) => x.device_id) };
  },
  async encrypt(q) {
    const sender = await deviceFrom(q.sender);
    const env = await E.encryptV3(q.scope, q.chat, sender, q.recipients, q.plain,
      { target: q.target, clientId: q.client_id, ts: q.ts, limits: q.limits });
    return { envelope: env };
  },
  async open(q) {
    // q.me: { device_id, prekeys: { prekey_id: { pkcs8, pub } } }
    const me = {
      deviceId: q.me.device_id,
      prekey: async (id) => {
        const p = q.me.prekeys[id];
        return p ? { priv: await E.importPrekey(E.b64d(p.pkcs8)), pub: p.pub } : null;
      },
    };
    const seen = new Map(Object.entries(q.seen || {}));
    const r = await E.openEnvelope(q.envelope, q.expect, me, new Map(Object.entries(q.sender_keys)), seen, q.seen_key);
    return r.ok ? { ok: true, plain: r.plain, aad: r.aad } : { ok: false, reason: r.reason };
  },
  async att_encrypt(q) {
    const data = E.b64d(q.data);
    const secret = { key: E.b64d(q.key), nonce: E.b64d(q.nonce) };
    const parts = [];
    await E.encryptBlob(new Blob([data]), q.att_id, secret, async (_i, ct) => { parts.push(ct); });
    return { ciphertext: E.b64e(Buffer.concat(parts.map((p) => Buffer.from(p)))) };
  },
  async att_decrypt(q) {
    const ct = E.b64d(q.ciphertext);
    const size = q.meta.size;
    const ctSize = E.ciphertextSize(size);
    if (ct.length !== ctSize) return { ok: false, reason: "ct_size" };
    const out = [];
    try {
      await E.decryptChunks(q.meta, async (i) => { const [a, z] = E.ctRange(i, ctSize); return ct.slice(a, z); },
        async (_i, pt) => { out.push(Buffer.from(pt)); });
    } catch (e) {
      return { ok: false, reason: String(e && e.message || e) };
    }
    return { ok: true, data: E.b64e(Buffer.concat(out)) };
  },
  async safety_code(q) { return { code: await E.safetyCode(q.keys) }; },
  async validate(q) { return { err: E.validatePlain(q.plain, q.scope, q.limits) }; },
};

let input = "";
process.stdin.on("data", (c) => { input += c; });
process.stdin.on("end", async () => {
  try {
    const q = JSON.parse(input);
    const out = await ops[q.op](q);
    process.stdout.write(JSON.stringify(out));
  } catch (e) {
    process.stdout.write(JSON.stringify({ error: String(e && e.stack || e) }));
    process.exitCode = 1;
  }
});
void subtle;
