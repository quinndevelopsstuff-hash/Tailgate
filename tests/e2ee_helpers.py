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
