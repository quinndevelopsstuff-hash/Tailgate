"""Test helpers for Phase E1: real device bundles (signed with the
`cryptography` package that pywebpush already brings in) and envelopes
that are valid in SHAPE. The server never decrypts or verifies an
envelope's signature (the phones do), so random bytes in the right sizes
are all a server test needs. Real end-to-end crypto is covered by the
Node tests in tests/js/e2ee.test.js.
"""

from __future__ import annotations

import base64
import json
import os
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def rand_id() -> str:
    return b64(os.urandom(16))


# Phase E3.5: the identity key of every device made here (to sign daily
# keys), and each device's daily keys as uploaded, newest last.
SIGNING_KEYS: dict[str, Ed25519PrivateKey] = {}
PREKEYS: dict[str, list[dict]] = {}
DAY_MS = 24 * 60 * 60 * 1000


def make_device(created_at: int | None = None) -> dict:
    """A device bundle exactly as the app sends it to device_register."""
    dev_raw = os.urandom(16)
    ed = Ed25519PrivateKey.generate()
    SIGNING_KEYS[b64(dev_raw)] = ed
    x_pub = X25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ed_pub = ed.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    created = created_at if created_at is not None else int(time.time() * 1000)
    sig = ed.sign(dev_raw + x_pub + ed_pub + created.to_bytes(8, "big"))
    return {"device_id": b64(dev_raw), "x25519_pub": b64(x_pub), "ed25519_pub": b64(ed_pub),
            "created_at": created, "bundle_sig": b64(sig)}


def make_prekey(device_id: str, not_before: int | None = None, *, window: int = DAY_MS,
                key: Ed25519PrivateKey | None = None, prekey_id: str | None = None) -> dict:
    """A daily key signed by the device's identity key, as the app uploads it.
    By default its window started a minute ago (so it's current)."""
    nb = not_before if not_before is not None else int(time.time() * 1000) - 60_000
    pid = prekey_id or rand_id()
    x_pub = X25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    msg = (b"orbit/v1/prekey" + base64.urlsafe_b64decode(device_id + "==") + base64.urlsafe_b64decode(pid + "==")
           + x_pub + nb.to_bytes(8, "big") + (nb + window).to_bytes(8, "big"))
    sig = (key or SIGNING_KEYS[device_id]).sign(msg)
    return {"device_id": device_id, "prekey_id": pid, "x25519_pub": b64(x_pub), "not_before": nb,
            "not_after": nb + window, "sig": b64(sig)}


def upload_prekeys(client, prekeys: list[dict]) -> dict:
    r = client.emit("prekeys_upload", {"prekeys": prekeys}, callback=True)
    if r.get("ok"):
        for p in prekeys:
            PREKEYS.setdefault(p["device_id"], []).append(p)
    return r


def current_prekey_id(device_id: str) -> str:
    """The prekey_id a phone would wrap to now: this device's newest uploaded
    daily key whose window contains now (a random id for unknown devices)."""
    now = int(time.time() * 1000)
    mine = [p for p in PREKEYS.get(device_id, []) if p["not_before"] <= now < p["not_after"]]
    return max(mine, key=lambda p: p["not_before"])["prekey_id"] if mine else rand_id()


def envelope(conv: str, sender_device: str, recipient_ids, *, ciphertext: bytes | None = None,
             client_id: str | None = None, aad: dict | None = None, v: int = 3,
             prekeys: dict | None = None) -> dict:
    """A shape-valid envelope (random bytes where the crypto would go): v3
    (Phase E3.5, each recipient named with its current daily key, or the
    prekey_id given in `prekeys`) unless v says otherwise."""
    a = aad if aad is not None else {"v": v, "scope": "dm", "conv": conv, "sender_device": sender_device,
                                      "client_id": client_id or rand_id(), "ts": int(time.time() * 1000)}
    recips = []
    for d in recipient_ids:
        r = {"device_id": d, "eph_pub": b64(os.urandom(32)), "wrap_nonce": b64(os.urandom(12)), "wrapped": b64(os.urandom(48))}
        if v >= 3:
            r = {"device_id": d, "prekey_id": (prekeys or {}).get(d) or current_prekey_id(d), **{k: r[k] for k in ("eph_pub", "wrap_nonce", "wrapped")}}
        recips.append(r)
    return {
        "v": v,
        "aad": b64(json.dumps(a, separators=(",", ":")).encode()),
        "nonce": b64(os.urandom(12)),
        "ciphertext": b64(ciphertext if ciphertext is not None else os.urandom(64)),
        "recipients": recips,
        "sig": b64(os.urandom(64)),
    }


def register(client, device: dict | None = None, *, prekeys: bool = True) -> dict:
    """Register a fresh (or the given) device for this socket's user, and
    (unless prekeys=False: a stale device) upload a current daily key."""
    device = device or make_device()
    r = client.emit("device_register", device, callback=True)
    assert r["ok"], r
    if prekeys:
        r = upload_prekeys(client, [make_prekey(device["device_id"])])
        assert r["ok"], r
    return device


def send_dm(client, conv: str, devices_of_both, sender_device: str, **extra):
    """dm_send an encrypted message addressed to the given device ids."""
    env = envelope(conv, sender_device, devices_of_both)
    return client.emit("dm_send", {"conv": conv, "envelope": env, **extra}, callback=True), env


# ---- Phase E2: envelope v2 (groups; DM polls, plans, votes, reactions) --------

def envelope_v2(scope: str, chat: str, sender_device: str, recipient_ids, *, group: bool = False,
                target: str | None = None, ciphertext: bytes | None = None, client_id: str | None = None,
                aad: dict | None = None, v: int = 3, prekeys: dict | None = None) -> dict:
    """A shape-valid envelope with v2's aad (scope, conv | group, target): v3
    since Phase E3.5 unless v=2. scope: "dm" | "group" | "vote" | "react";
    chat: the conversation or group id (group=True names it "group")."""
    if aad is None:
        aad = {"v": v, "scope": scope, ("group" if group or scope == "group" else "conv"): chat,
               "sender_device": sender_device, "client_id": client_id or rand_id(), "ts": int(time.time() * 1000)}
        if scope in ("vote", "react"):
            aad["target"] = target
    return envelope("", sender_device, recipient_ids, ciphertext=ciphertext, aad=aad, v=v, prekeys=prekeys)


def device_of(client) -> dict:
    """This test client's device (registered on first use)."""
    if getattr(client, "e2ee_dev", None) is None:
        client.e2ee_dev = register(client)
    return client.e2ee_dev


def group_devices(client, gid: str) -> list[str]:
    """The devices a phone would encrypt to: active and with a current daily key."""
    r = client.emit("g_keys_for", {"group": gid}, callback=True)
    assert r["ok"], r
    return [d["device_id"] for d in r["devices"] if not d["removed"] and d["prekey"]]


def dm_devices(client, conv: str) -> list[str]:
    r = client.emit("keys_for", {"conv": conv}, callback=True)
    assert r["ok"], r
    return [d["device_id"] for d in r["devices"] if not d["removed"] and d["prekey"]]


def g_send(client, gid: str, *, event: str = "g_send", scope: str = "group", target: str | None = None,
           recipients=None, ciphertext: bytes | None = None, **extra):
    """Send an encrypted group message (or vote/react with scope+target, or a
    poll/plan with event="g_post", type=...). Returns the server's answer."""
    dev = device_of(client)
    ids = recipients if recipients is not None else group_devices(client, gid)
    env = envelope_v2(scope, gid, dev["device_id"], ids, group=True, target=target, ciphertext=ciphertext)
    payload = {"group": gid, "envelope": env, **extra}
    if target is not None:
        payload["target"] = target
    return client.emit(event, payload, callback=True)


def g_post(client, gid: str, kind: str, **extra):
    return g_send(client, gid, event="g_post", type=kind, **extra)


def g_vote(client, gid: str, target: str, **extra):
    return g_send(client, gid, event="g_vote", scope="vote", target=target, **extra)


def g_react(client, gid: str, target: str, **extra):
    return g_send(client, gid, event="g_react", scope="react", target=target, **extra)


def dm_enc(client, conv: str, *, event: str = "dm_send", scope: str = "dm", target: str | None = None,
           recipients=None, **extra):
    """An encrypted DM text (v2), poll/plan (event="dm_post", type=...), vote or reaction."""
    dev = device_of(client)
    ids = recipients if recipients is not None else dm_devices(client, conv)
    env = envelope_v2(scope, conv, dev["device_id"], ids, target=target)
    payload = {"conv": conv, "envelope": env, **extra}
    if target is not None:
        payload["target"] = target
    return client.emit(event, payload, callback=True)


# ---- Phase E3: encrypted attachments -----------------------------------------
# The server only ever sees ciphertext, so random bytes of the right length
# are all a server test needs. The real chunk format is tested in
# tests/js/e3_attach.test.js.

ATT_CHUNK = 1024 * 1024
ATT_CT_CHUNK = ATT_CHUNK + 16
XH = {"X-Tailgate": "1"}


def ct_size(plain: int) -> int:
    return plain + 16 * max(1, -(-plain // ATT_CHUNK))


def ct_chunks(ct: bytes) -> list[bytes]:
    return [ct[i:i + ATT_CT_CHUNK] for i in range(0, len(ct), ATT_CT_CHUNK)] or [b""]


def att_headers(login: str, origin: str, **extra) -> dict:
    return {"Tailscale-User-Login": login, "Origin": origin, **XH, **extra}


def att_start(http, login: str, origin: str, where: dict, kind: str, size: int):
    return http.post("/api/attach/start", json={**where, "kind": kind, "total_ciphertext_size": size},
                     headers=att_headers(login, origin))


def att_put(http, login: str, origin: str, att: str, idx: int, body: bytes):
    return http.put(f"/api/attach/{att}/{idx}", data=body, headers=att_headers(login, origin))


def att_finish(http, login: str, origin: str, att: str):
    return http.post(f"/api/attach/{att}/finish", headers=att_headers(login, origin))


def upload(http, login: str, origin: str, where: dict, kind: str = "file", plain: int = 100,
           ct: bytes | None = None) -> tuple[str, bytes]:
    """start + every chunk + finish. Returns (att_id, the ciphertext stored)."""
    ct = ct if ct is not None else os.urandom(ct_size(plain))
    r = att_start(http, login, origin, where, kind, len(ct))
    assert r.status_code == 200, r.get_data(as_text=True)
    att = r.get_json()["att"]
    for i, part in enumerate(ct_chunks(ct)):
        r = att_put(http, login, origin, att, i, part)
        assert r.status_code == 200, r.get_data(as_text=True)
    r = att_finish(http, login, origin, att)
    assert r.status_code == 200, r.get_data(as_text=True)
    return att, ct


def g_attach(http, client, login: str, origin: str, gid: str, kind: str = "file", plain: int = 100, **extra):
    """Upload and send an encrypted attachment to a group: (answer, att_id, ciphertext)."""
    att, ct = upload(http, login, origin, {"group": gid}, kind, plain)
    return g_send(client, gid, att=att, **extra), att, ct


def dm_attach(http, client, login: str, origin: str, conv: str, kind: str = "file", plain: int = 100, **extra):
    att, ct = upload(http, login, origin, {"conv": conv}, kind, plain)
    return dm_enc(client, conv, att=att, **extra), att, ct


def encrypt_attachment(plain: bytes, att_id: str) -> tuple[bytes, str, str, int]:
    """The real E3 chunk format (as e2ee.js), for the tests where the admin
    page decrypts a reported attachment: (ciphertext, key, base nonce, chunks)."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    key, base = os.urandom(32), os.urandom(12)
    n = max(1, -(-len(plain) // ATT_CHUNK))
    aes, out = AESGCM(key), b""
    for i in range(n):
        nonce = base[:4] + bytes(a ^ b for a, b in zip(base[4:], i.to_bytes(8, "big")))
        aad = b"orbit/v1/att" + att_id.encode() + i.to_bytes(8, "big") + bytes([1 if i == n - 1 else 0])
        out += aes.encrypt(nonce, plain[i * ATT_CHUNK:(i + 1) * ATT_CHUNK], aad)
    return out, b64(key), b64(base), n


# ---- Phase E5: call signals ----------------------------------------------------

def call_envelope(call_id: str, conv: str, sender_device: str, recipient_ids, sig_type: str, seq: int = 1, *,
                  ciphertext: bytes | None = None, aad: dict | None = None, over: dict | None = None) -> dict:
    """A shape-valid scope "call" envelope (random bytes for the crypto). Keys
    in `over` replace or add aad fields (None removes one)."""
    if aad is None:
        aad = {"v": 3, "scope": "call", "conv": conv, "call": call_id, "sig_type": sig_type, "seq": seq,
               "sender_device": sender_device, "client_id": rand_id(), "ts": int(time.time() * 1000)}
        for k, val in (over or {}).items():
            if val is None:
                aad.pop(k, None)
            else:
                aad[k] = val
    return envelope("", sender_device, recipient_ids, ciphertext=ciphertext, aad=aad)
