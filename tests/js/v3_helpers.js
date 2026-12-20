// Test helpers: devices with one current daily key, for envelope v3 (the
// only envelope phones open since Phase E4). Dev-only.
"use strict";
const E = require("../../tailgate/static/js/e2ee.js");

// A device (E.generateDevice) plus one daily key whose window covers `now`.
// d.me: what openEnvelope needs ({deviceId, prekey(id)}); d.rcpt: what
// encryptV3 needs ({device_id, prekey}); d.sender: {deviceId, edPriv}.
async function withPrekey(d, now) {
  const t = now === undefined ? Date.now() : now;
  const g = await E.generatePrekey(d, t - 60 * 1000);
  const priv = await E.importPrekey(g.pkcs8);
  const pk = g.prekey;
  return Object.assign(d, {
    pk,
    me: { deviceId: d.deviceId, prekey: async (id) => (id === pk.prekey_id ? { priv, pub: pk.x25519_pub } : null) },
    rcpt: { device_id: d.deviceId, prekey: pk },
    sender: { deviceId: d.deviceId, edPriv: d.edPriv },
  });
}
async function v3Device(now) { return withPrekey(await E.generateDevice(), now); }
const keysOf = (...ds) => new Map(ds.map((d) => [d.deviceId, d.bundle.ed25519_pub]));
// Turn a v3 envelope into what an E1/E2 envelope looked like on the outside
// (phones refuse those before touching anything else).
function asOldVersion(env, v) {
  const aad = JSON.parse(new TextDecoder().decode(E.b64d(env.aad)));
  aad.v = v;
  return Object.assign({}, env, { v, aad: E.b64e(new TextEncoder().encode(JSON.stringify(aad))),
    recipients: env.recipients.map(({ prekey_id, ...r }) => r) });
}

module.exports = { withPrekey, v3Device, keysOf, asOldVersion };
