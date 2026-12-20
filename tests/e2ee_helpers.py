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


def make_device(created_at: int | None = None) -> dict:
    """A device bundle exactly as the app sends it to device_register."""
    dev_raw = os.urandom(16)
    ed = Ed25519PrivateKey.generate()
    x_pub = X25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ed_pub = ed.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    created = created_at if created_at is not None else int(time.time() * 1000)
    sig = ed.sign(dev_raw + x_pub + ed_pub + created.to_bytes(8, "big"))
    return {"device_id": b64(dev_raw), "x25519_pub": b64(x_pub), "ed25519_pub": b64(ed_pub),
            "created_at": created, "bundle_sig": b64(sig)}


def envelope(conv: str, sender_device: str, recipient_ids, *, ciphertext: bytes | None = None,
             client_id: str | None = None, aad: dict | None = None) -> dict:
    """A shape-valid envelope v1 (random bytes where the crypto would go)."""
    a = aad if aad is not None else {"v": 1, "scope": "dm", "conv": conv, "sender_device": sender_device,
                                      "client_id": client_id or rand_id(), "ts": int(time.time() * 1000)}
    return {
        "v": 1,
        "aad": b64(json.dumps(a, separators=(",", ":")).encode()),
        "nonce": b64(os.urandom(12)),
        "ciphertext": b64(ciphertext if ciphertext is not None else os.urandom(64)),
        "recipients": [{"device_id": d, "eph_pub": b64(os.urandom(32)), "wrap_nonce": b64(os.urandom(12)),
                        "wrapped": b64(os.urandom(48))} for d in recipient_ids],
        "sig": b64(os.urandom(64)),
    }


def register(client, device: dict | None = None) -> dict:
    """Register a fresh (or the given) device for this socket's user."""
    device = device or make_device()
    r = client.emit("device_register", device, callback=True)
    assert r["ok"], r
    return device


def send_dm(client, conv: str, devices_of_both, sender_device: str, **extra):
    """dm_send an encrypted message addressed to the given device ids."""
    env = envelope(conv, sender_device, devices_of_both)
    return client.emit("dm_send", {"conv": conv, "envelope": env, **extra}, callback=True), env


# ---- Phase E2: envelope v2 (groups; DM polls, plans, votes, reactions) --------

def envelope_v2(scope: str, chat: str, sender_device: str, recipient_ids, *, group: bool = False,
                target: str | None = None, ciphertext: bytes | None = None, client_id: str | None = None,
                aad: dict | None = None) -> dict:
    """A shape-valid envelope v2. scope: "dm" | "group" | "vote" | "react";
    chat: the conversation or group id (group=True names it "group")."""
    if aad is None:
        aad = {"v": 2, "scope": scope, ("group" if group or scope == "group" else "conv"): chat,
               "sender_device": sender_device, "client_id": client_id or rand_id(), "ts": int(time.time() * 1000)}
        if scope in ("vote", "react"):
            aad["target"] = target
    env = envelope("", sender_device, recipient_ids, ciphertext=ciphertext, aad=aad)
    env["v"] = 2
    return env


def device_of(client) -> dict:
    """This test client's device (registered on first use)."""
    if getattr(client, "e2ee_dev", None) is None:
        client.e2ee_dev = register(client)
    return client.e2ee_dev


def group_devices(client, gid: str) -> list[str]:
    r = client.emit("g_keys_for", {"group": gid}, callback=True)
    assert r["ok"], r
    return [d["device_id"] for d in r["devices"] if not d["removed"]]


def dm_devices(client, conv: str) -> list[str]:
    r = client.emit("keys_for", {"conv": conv}, callback=True)
    assert r["ok"], r
    return [d["device_id"] for d in r["devices"] if not d["removed"]]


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
