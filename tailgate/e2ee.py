"""End-to-end encryption, server side (Phase E1): the key directory and the
SHAPE check for encrypted DM envelopes.

The server never has a private key and never decrypts anything. It stores
each device's PUBLIC keys (X25519 for key agreement, Ed25519 for signing)
and hands them only to people who share a DM with that device's owner.

Device bundle signature (checked here and on every phone):
    Ed25519(ed25519 key) over  device_id (16 raw bytes)
                            || x25519_pub (32) || ed25519_pub (32)
                            || created_at (8-byte big-endian ms)

Envelope v1 (see static/js/e2ee.js for how it's built and checked):
    {v: 1, aad, nonce, ciphertext, recipients: [{device_id, eph_pub,
     wrap_nonce, wrapped}], sig}       binary fields base64url, no padding
The aad is authenticated, not secret: {v, scope:"dm", conv, sender_device,
client_id, ts}. The server reads it only to check that the message names
this conversation and one of the sender's own devices. It checks that the
recipients are exactly the two people's current devices, and field types
and lengths. It never sees msg_key or plaintext, and nothing here is logged.
"""

from __future__ import annotations

import base64
import json
import logging
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

log = logging.getLogger("tailgate")

MAX_DEVICES = 5
MAX_ENVELOPE_BYTES = 64 * 1024        # the whole envelope, as JSON
MAX_CIPHERTEXT_BYTES = 48 * 1024
MAX_AAD_BYTES = 512
B64URL = re.compile(r"^[A-Za-z0-9_-]*$")
DEVICE_ID = re.compile(r"^[A-Za-z0-9_-]{22}$")     # 16 random bytes
CLIENT_ID = DEVICE_ID                               # 16 random bytes too
MIN_CREATED_AT = 1_700_000_000_000                  # Nov 2023, ms


def b64d(value, length: int | None = None, max_len: int | None = None) -> bytes | None:
    """Strict unpadded base64url -> bytes, or None."""
    if not isinstance(value, str) or not B64URL.fullmatch(value) or len(value) % 4 == 1:
        return None
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, TypeError):
        return None
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode() != value:
        return None   # non-canonical encoding
    if length is not None and len(raw) != length:
        return None
    if max_len is not None and len(raw) > max_len:
        return None
    return raw


def bundle_bytes(device_id: str, x_pub: bytes, ed_pub: bytes, created_at: int) -> bytes:
    return b64d(device_id, 16) + x_pub + ed_pub + created_at.to_bytes(8, "big")


def check_bundle(b, now_ms: int):
    """Returns (row values dict, None) or (None, error)."""
    if not isinstance(b, dict):
        return None, "bad_request"
    dev, x, ed, ca, sig = b.get("device_id"), b.get("x25519_pub"), b.get("ed25519_pub"), b.get("created_at"), b.get("bundle_sig")
    if not isinstance(dev, str) or not DEVICE_ID.fullmatch(dev) or b64d(dev, 16) is None:
        return None, "bad_request"
    x_raw, ed_raw, sig_raw = b64d(x, 32), b64d(ed, 32), b64d(sig, 64)
    if x_raw is None or ed_raw is None or sig_raw is None:
        return None, "bad_request"
    if not isinstance(ca, int) or isinstance(ca, bool) or not MIN_CREATED_AT <= ca <= now_ms + 10 * 60 * 1000:
        return None, "bad_request"
    try:
        Ed25519PublicKey.from_public_bytes(ed_raw).verify(sig_raw, bundle_bytes(dev, x_raw, ed_raw, ca))
    except (InvalidSignature, ValueError):
        return None, "bad_signature"
    return {"device_id": dev, "x25519_pub": x, "ed25519_pub": ed, "created_at": ca, "bundle_sig": sig}, None


GROUP_MAX_RECIPIENTS = 250             # 50 members x 5 devices
# A group recipient entry is ~204 bytes of JSON, so 250 of them are ~51 KB;
# with the largest text (2000 characters -> ~11 KB of base64 ciphertext) a
# group envelope is ~63 KB. 76 KB leaves ~20% headroom. DMs keep 64 KB.
MAX_GROUP_ENVELOPE_BYTES = 76 * 1024


def check_envelope(env, chat_id: str, sender_devices: set[str], recipient_devices: set[str], *,
                   scope: str = "dm", target: str | None = None, group: bool = False, allow_v1: bool = True):
    """Shape only, for envelope v1 (DM text, E1) and v2 (E2).

    scope: what is being sent ("dm" or "group" message, "vote", "react").
    The aad must say exactly that, name chat_id (as "conv" in a DM, "group"
    in a group; `group` says which), and for vote/react name `target`, the
    message id. sender_devices: the sender's ACTIVE device ids.
    recipient_devices: the devices it must be addressed to, exactly. v1 is
    accepted only for DM text (allow_v1). Returns (stored JSON text, None)
    or (None, error code). Never looks at what the message says."""
    group = group or scope == "group"
    if not isinstance(env, dict) or set(env) != {"v", "aad", "nonce", "ciphertext", "recipients", "sig"}:
        return None, "bad_envelope"
    try:
        text = json.dumps(env, separators=(",", ":"), ensure_ascii=True)
    except (TypeError, ValueError):
        return None, "bad_envelope"
    if len(text) > (MAX_GROUP_ENVELOPE_BYTES if group else MAX_ENVELOPE_BYTES):
        return None, "too_long"
    v = env["v"]
    if isinstance(v, bool) or v not in (1, 2) or (v == 1 and not (allow_v1 and scope == "dm")):
        return None, "bad_envelope"
    aad_raw = b64d(env["aad"])
    ct = b64d(env["ciphertext"])
    if aad_raw is None or ct is None or b64d(env["nonce"], 12) is None or b64d(env["sig"], 64) is None:
        return None, "bad_envelope"
    if len(aad_raw) > MAX_AAD_BYTES or len(ct) > MAX_CIPHERTEXT_BYTES:
        return None, "too_long"
    if len(ct) < 17:   # at least the 16-byte GCM tag and one byte
        return None, "bad_envelope"
    try:
        aad = json.loads(aad_raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None, "bad_envelope"
    chat_key = "group" if group else "conv"
    want = {"v", "scope", chat_key, "sender_device", "client_id", "ts"}
    if scope in ("vote", "react"):
        want.add("target")
    if not isinstance(aad, dict) or set(aad) != want:
        return None, "bad_envelope"
    if aad["v"] != v or isinstance(aad["v"], bool) or not isinstance(aad["ts"], int) or isinstance(aad["ts"], bool):
        return None, "bad_envelope"
    if aad["scope"] != scope:
        return None, "bad_envelope"
    if not isinstance(aad["client_id"], str) or not CLIENT_ID.fullmatch(aad["client_id"]):
        return None, "bad_envelope"
    if aad[chat_key] != chat_id:
        return None, "wrong_conversation"
    if scope in ("vote", "react") and aad["target"] != target:
        return None, "wrong_target"
    if aad["sender_device"] not in sender_devices:
        return None, "unknown_device"
    recips = env["recipients"]
    if not isinstance(recips, list) or not recips:
        return None, "bad_envelope"
    if len(recips) > (GROUP_MAX_RECIPIENTS if group else 2 * MAX_DEVICES):
        return None, "too_long"
    seen = set()
    for r in recips:
        if not isinstance(r, dict) or set(r) != {"device_id", "eph_pub", "wrap_nonce", "wrapped"}:
            return None, "bad_envelope"
        if not isinstance(r["device_id"], str) or not DEVICE_ID.fullmatch(r["device_id"]) or r["device_id"] in seen:
            return None, "bad_envelope"
        if b64d(r["eph_pub"], 32) is None or b64d(r["wrap_nonce"], 12) is None or b64d(r["wrapped"], 48) is None:
            return None, "bad_envelope"
        seen.add(r["device_id"])
    if not seen <= recipient_devices:
        return None, "unknown_device"
    if seen != recipient_devices:
        return None, "devices_changed"   # a device was added or removed: refetch keys and re-encrypt
    return text, None


def addressed_to(env) -> set[str]:
    """The device ids an envelope names (empty if it's malformed; the full
    shape check runs after)."""
    recips = env.get("recipients") if isinstance(env, dict) else None
    if not isinstance(recips, list):
        return set()
    return {r["device_id"] for r in recips if isinstance(r, dict) and isinstance(r.get("device_id"), str)}


def trim(text: str, device_ids: set[str] | None) -> dict:
    """A stored envelope with only the recipient entries of these devices
    (None: all of them). The signature doesn't cover the recipient list (each
    entry is bound to its device by its own AES-GCM tag), so a reader's copy
    stays verifiable, and a 250-device group history stays small."""
    env = json.loads(text)
    if device_ids is not None:
        env["recipients"] = [r for r in env["recipients"] if r["device_id"] in device_ids]
    return env


def install(socketio, cfg, db, allow, h):
    """h: current_login, uid, now_ms, dm (check_participant, room_of),
    conversations_of(login) -> conv ids."""

    def bundle_out(row) -> dict:
        return {"uid": h.uid(row["login"]), "device_id": row["device_id"], "x25519_pub": row["x25519_pub"],
                "ed25519_pub": row["ed25519_pub"], "created_at": row["created_at"], "bundle_sig": row["bundle_sig"],
                "removed": row["removed_at"] is not None}

    def tell_partners(login: str) -> None:
        """A content-free nudge to this person's DM and group rooms (and their
        own sockets): someone's device set changed, refetch keys."""
        for conv_id in h.conversations_of(login):
            socketio.emit("keys_changed", {"conv": conv_id}, to=h.dm.room_of(conv_id))
        for gid in db.g_groups_of(login):
            socketio.emit("keys_changed", {"group": gid}, to="g:" + gid)
        for sid in h.presence.sids_for(login):
            socketio.emit("devices_changed", {}, to=sid)

    @socketio.on("device_register")
    def on_device_register(data):
        login = h.current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        vals, err = check_bundle(data, h.now_ms())
        if err:
            return {"ok": False, "error": err}
        err, created = db.dev_register(login, vals["device_id"], vals["x25519_pub"], vals["ed25519_pub"],
                                       vals["created_at"], vals["bundle_sig"], MAX_DEVICES)
        if err:
            return {"ok": False, "error": err, "max": MAX_DEVICES}
        if created:
            log.info("A device was added to the key directory")
            tell_partners(login)
        return {"ok": True}

    @socketio.on("device_list")
    def on_device_list(*_args):
        login = h.current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        return {"ok": True, "max": MAX_DEVICES, "devices": [
            {"device_id": r["device_id"], "created_at": r["created_at"], "last_seen": r["last_seen"],
             "ed25519_pub": r["ed25519_pub"]} for r in db.dev_list(login)]}

    @socketio.on("device_remove")
    def on_device_remove(data):
        login = h.current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        dev = data.get("device_id") if isinstance(data, dict) else None
        if not isinstance(dev, str) or not DEVICE_ID.fullmatch(dev) or not db.dev_remove(login, dev):
            return {"ok": False, "error": "not_found"}
        log.info("A device was removed from the key directory")
        tell_partners(login)
        return {"ok": True}

    @socketio.on("keys_for")
    def on_keys_for(data):
        """Public bundles of the two people in ONE DM, only for a participant
        of that DM (the same check as every DM event)."""
        login = h.current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        conv_id = data.get("conv") if isinstance(data, dict) else None
        login, conv, other, err = h.dm.check_participant(login, conv_id)
        if err:
            return {"ok": False, "error": err}
        people = [login] + ([other] if allow.is_allowed(other) else [])
        return {"ok": True, "conv": conv["id"], "devices": [bundle_out(r) for r in db.dev_for(people)]}

    @socketio.on("g_keys_for")
    def on_g_keys_for(data):
        """Public bundles of every current member of ONE group, only for a
        member of that group (the same member() check as every group event)."""
        login, g, err = h.group_member(data)
        if err:
            return {"ok": False, "error": err}
        people = [lg for lg in db.g_member_logins(g["id"]) if allow.is_allowed(lg)]
        return {"ok": True, "group": g["id"], "devices": [bundle_out(r) for r in db.dev_for(people)]}

    def check_dm_envelope(env, conv, sender: str, other: str, *, scope: str = "dm", target: str | None = None,
                          allow_v1: bool = True):
        sender_devs = {r["device_id"] for r in db.dev_list(sender)}
        other_devs = {r["device_id"] for r in db.dev_list(other)}
        if not sender_devs:
            return None, "no_device"
        if not other_devs:
            return None, "no_keys"
        return check_envelope(env, conv["id"], sender_devs, sender_devs | other_devs, scope=scope,
                              target=target, allow_v1=allow_v1)

    def check_group_envelope(env, gid: str, sender: str, *, scope: str = "group", target: str | None = None):
        """Recipients must be every ACTIVE device of every CURRENT member
        (the sender's own devices included), no more, no less."""
        sender_devs = {r["device_id"] for r in db.dev_list(sender)}
        if not sender_devs:
            return None, "no_device"
        members = {lg for lg in db.g_member_logins(gid) if allow.is_allowed(lg)}
        rows = db.dev_for(sorted(members))
        active = {r["device_id"] for r in rows if r["removed_at"] is None}
        with_keys = {r["login"] for r in rows if r["removed_at"] is None}
        if members - with_keys:
            return None, "no_keys"   # someone hasn't set up encryption yet: nothing can be sent
        named = addressed_to(env)
        if named:
            # a device of someone who is no longer (or not yet) a member, or a
            # member none of whose devices is addressed: the member list moved
            owners = db.dev_owners(sorted(named - active))
            covered = {r["login"] for r in rows if r["device_id"] in named}
            if any(lg not in members for lg in owners.values()) or members - covered:
                return None, "members_changed"
        return check_envelope(env, gid, sender_devs, active, scope=scope, target=target, group=True,
                              allow_v1=False)

    def on_user_removed(login: str) -> None:
        if db.dev_delete_login(login):
            log.info("Deleted the devices of a removed user")

    def sweep() -> None:
        db.dev_purge_removed(h.now_ms() - cfg.message_lifetime_seconds * 1000)
        for login in db.dev_logins():
            if not allow.is_allowed(login):
                on_user_removed(login)

    return type("E2EE", (), {
        "check_dm_envelope": staticmethod(check_dm_envelope), "check_group_envelope": staticmethod(check_group_envelope),
        "on_user_removed": staticmethod(on_user_removed), "tell_partners": staticmethod(tell_partners),
        "sweep": staticmethod(sweep),
    })()
