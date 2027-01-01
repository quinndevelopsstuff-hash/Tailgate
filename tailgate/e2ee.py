"""End-to-end encryption, server side (Phases E1-E3.5): the key directory,
the daily keys, and the SHAPE check for encrypted envelopes.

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

Daily keys (Phase E3.5, forward secrecy). Each device publishes signed,
short-lived X25519 public keys, one per 24-hour window, a week ahead:
    {device_id, prekey_id (16 random bytes), x25519_pub, not_before,
     not_after = not_before + 24h, sig}
    sig = Ed25519(device's identity key) over  "orbit/v1/prekey"
          || device_id (16 raw bytes) || prekey_id (16 raw bytes)
          || x25519_pub (32) || not_before (8 BE) || not_after (8 BE)
The server checks the signature against the device's registered key, the
window, and at most 8 unexpired keys per device; keys_for hands out each
device's CURRENT one (its window contains the server's time) and the
server's time. Phones delete the private halves 26 hours after a window
ends, so a stolen phone can't unwrap older messages.

Envelope v3 (the only version accepted for new messages since E3.5): v2
plus a prekey_id in each recipient entry; the message key is wrapped to
that daily key instead of the device's permanent X25519 key. Recipients
must be exactly the active devices of the people involved that HAVE a
current daily key (a device without one is "stale": it gets nothing until
it comes back and uploads new keys), each named with that current key.
Stored v1/v2 messages stay readable on phones until they expire.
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
PREKEY_ID = DEVICE_ID                               # 16 random bytes
PREKEY_TAG = b"orbit/v1/prekey"
PREKEY_WINDOW_MS = 24 * 60 * 60 * 1000              # exactly 24 hours
PREKEY_MAX_UNEXPIRED = 8                            # 7 days ahead + the current one
PREKEY_MAX_OVERLAP_MS = 5 * 60 * 1000
# A window may have started at most one window length (+5 min) ago, as long
# as it hasn't ended: a phone may have made today's key days ago (while the
# E3.5 top-up bug was live) and only now get to upload it. Backdating is
# harmless: the key is still signed by the device and only usable until
# not_after.
PREKEY_EARLIEST_MS = PREKEY_WINDOW_MS + 5 * 60 * 1000
PREKEY_LATEST_MS = 8 * 24 * 60 * 60 * 1000          # and at most 8 days ahead
ENVELOPE_VERSION = 3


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


def prekey_bytes(device_id: str, prekey_id: str, x_pub: bytes, not_before: int, not_after: int) -> bytes:
    return (PREKEY_TAG + b64d(device_id, 16) + b64d(prekey_id, 16) + x_pub
            + not_before.to_bytes(8, "big") + not_after.to_bytes(8, "big"))


def check_prekey(p, ed25519_pub: str, device_id: str, now_ms: int):
    """One uploaded daily key for device_id (whose registered Ed25519 key is
    ed25519_pub). Returns (row values, None) or (None, error)."""
    if not isinstance(p, dict) or set(p) != {"device_id", "prekey_id", "x25519_pub", "not_before", "not_after", "sig"}:
        return None, "bad_request"
    pid, nb, na = p["prekey_id"], p["not_before"], p["not_after"]
    if p["device_id"] != device_id:
        return None, "bad_request"
    if not isinstance(pid, str) or not PREKEY_ID.fullmatch(pid) or b64d(pid, 16) is None:
        return None, "bad_request"
    x_raw, sig_raw = b64d(p["x25519_pub"], 32), b64d(p["sig"], 64)
    if x_raw is None or sig_raw is None:
        return None, "bad_request"
    if any(not isinstance(t, int) or isinstance(t, bool) for t in (nb, na)):
        return None, "bad_request"
    if na - nb != PREKEY_WINDOW_MS:
        return None, "bad_window"
    if na <= now_ms or not now_ms - PREKEY_EARLIEST_MS <= nb <= now_ms + PREKEY_LATEST_MS:
        return None, "bad_window"   # already ended, or too far back or ahead
    try:
        Ed25519PublicKey.from_public_bytes(b64d(ed25519_pub, 32)).verify(sig_raw, prekey_bytes(device_id, pid, x_raw, nb, na))
    except (InvalidSignature, ValueError, TypeError):
        return None, "bad_signature"
    return {"prekey_id": pid, "device_id": device_id, "x25519_pub": p["x25519_pub"], "not_before": nb,
            "not_after": na, "sig": p["sig"]}, None


PREKEY_FIELDS = ("device_id", "prekey_id", "x25519_pub", "not_before", "not_after", "sig")


def same_prekey(p: dict, row, device_id: str) -> bool:
    """p (as uploaded) is exactly the stored row, for this device: same keys,
    same values, same types (an int window is never matched by a bool)."""
    if set(p) != set(PREKEY_FIELDS) or row["device_id"] != device_id:
        return False
    return all(type(p[k]) is type(row[k]) and p[k] == row[k] for k in PREKEY_FIELDS)


def prekey_out(row) -> dict:
    return {"device_id": row["device_id"], "prekey_id": row["prekey_id"], "x25519_pub": row["x25519_pub"],
            "not_before": row["not_before"], "not_after": row["not_after"], "sig": row["sig"]}


GROUP_MAX_RECIPIENTS = 250             # 50 members x 5 devices
# A group recipient entry is ~204 bytes of JSON (v3 adds a 22-character
# prekey_id: ~242), so 250 of them are ~61 KB; with the largest text (2000
# characters -> ~11 KB of base64 ciphertext) a group envelope is ~72 KB.
# 88 KB leaves ~20% headroom. DMs keep 64 KB.
MAX_GROUP_ENVELOPE_BYTES = 88 * 1024
# Phase E4: a story or a Files-tab file goes to its audience (at most 50
# people) and the poster: up to 51 x 5 devices. Its plaintext (the file key,
# type, size, name, dimensions and a <= 4 KB thumbnail) is at most ~6 KB, so
# the envelope stays under the same 88 KB cap.
AUDIENCE_MAX = 50
AUDIENCE_MAX_RECIPIENTS = (AUDIENCE_MAX + 1) * MAX_DEVICES
AUDIENCE_SCOPES = ("story", "file")
# Phase E5: call setup (SDP and ICE candidates) travels as a v3 envelope
# with scope "call". Its aad also names the call id, the signal type and a
# per-call, per-sender sequence number (the phone drops replays).
CALL_SIG_TYPES = ("offer", "answer", "candidate", "restart")
MAX_CALL_ENVELOPE_BYTES = 32 * 1024    # a 16 KB SDP is ~22 KB of base64, plus up to 10 recipients
MAX_CALL_SEQ = 2 ** 31 - 1


def check_envelope(env, chat_id: str, sender_devices: set[str], recipients: dict[str, str], *,
                   scope: str = "dm", target: str | None = None, group: bool = False, known: set[str] | None = None):
    """Shape only, for envelope v3 (Phase E3.5; v1 and v2 are no longer
    accepted for anything new).

    scope: what is being sent ("dm" or "group" message, "vote", "react",
    Phase E4's "story" / "file", or Phase E5's "call"). The aad must say exactly that, name
    chat_id (as "conv" in a DM, "group" in a group; `group` says which; for a
    story or file "att", the encrypted upload's id, so the key can't be moved
    to other ciphertext), and for vote/react name `target`, the message id;
    for "call", `target` is the call id, and the aad also carries sig_type
    and seq. sender_devices: the sender's ACTIVE device ids.
    recipients: {device_id: its current prekey_id}, the devices it must be
    addressed to, exactly, each with exactly that daily key. Returns (stored
    JSON text, None) or (None, error code). Never looks at what the message
    says. known: every active device of the people involved (stale ones
    included); naming one that isn't is "unknown_device"."""
    audience = scope in AUDIENCE_SCOPES
    group = group or scope == "group" or audience
    if not isinstance(env, dict) or set(env) != {"v", "aad", "nonce", "ciphertext", "recipients", "sig"}:
        return None, "bad_envelope"
    try:
        text = json.dumps(env, separators=(",", ":"), ensure_ascii=True)
    except (TypeError, ValueError):
        return None, "bad_envelope"
    if len(text) > (MAX_GROUP_ENVELOPE_BYTES if group else MAX_CALL_ENVELOPE_BYTES if scope == "call"
                    else MAX_ENVELOPE_BYTES):
        return None, "too_long"
    v = env["v"]
    if isinstance(v, bool) or v != ENVELOPE_VERSION:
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
    chat_key = "att" if audience else "group" if group else "conv"
    want = {"v", "scope", chat_key, "sender_device", "client_id", "ts"}
    if scope in ("vote", "react"):
        want.add("target")
    if scope == "call":
        want |= {"call", "sig_type", "seq"}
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
    if scope == "call":
        if aad["call"] != target:
            return None, "wrong_call"
        seq = aad["seq"]
        if aad["sig_type"] not in CALL_SIG_TYPES or isinstance(seq, bool) or not isinstance(seq, int) \
                or not 1 <= seq <= MAX_CALL_SEQ:
            return None, "bad_envelope"
    if aad["sender_device"] not in sender_devices:
        return None, "unknown_device"
    recips = env["recipients"]
    if not isinstance(recips, list) or not recips:
        return None, "bad_envelope"
    if len(recips) > (AUDIENCE_MAX_RECIPIENTS if audience else GROUP_MAX_RECIPIENTS if group else 2 * MAX_DEVICES):
        return None, "too_long"
    named = {}
    for r in recips:
        if not isinstance(r, dict) or set(r) != {"device_id", "prekey_id", "eph_pub", "wrap_nonce", "wrapped"}:
            return None, "bad_envelope"
        if not isinstance(r["device_id"], str) or not DEVICE_ID.fullmatch(r["device_id"]) or r["device_id"] in named:
            return None, "bad_envelope"
        if not isinstance(r["prekey_id"], str) or not PREKEY_ID.fullmatch(r["prekey_id"]):
            return None, "bad_envelope"
        if b64d(r["eph_pub"], 32) is None or b64d(r["wrap_nonce"], 12) is None or b64d(r["wrapped"], 48) is None:
            return None, "bad_envelope"
        named[r["device_id"]] = r["prekey_id"]
    if set(named) != set(recipients):
        # a device was added or removed, or one went stale or came back:
        # refetch keys and re-encrypt (unknown ids are reported as such)
        return None, "unknown_device" if not set(named) <= (known if known is not None else set(recipients)) else "devices_changed"
    if any(named[d] != recipients[d] for d in named):
        return None, "prekeys_changed"   # a daily key rotated since the keys were fetched
    return text, None


def addressed_to(env) -> set[str]:
    """The device ids an envelope names (empty if it's malformed; the full
    shape check runs after)."""
    recips = env.get("recipients") if isinstance(env, dict) else None
    if not isinstance(recips, list):
        return set()
    return {r["device_id"] for r in recips if isinstance(r, dict) and isinstance(r.get("device_id"), str)}


def install(socketio, cfg, db, allow, h):
    """h: current_login, uid, now_ms, dm (check_participant, room_of),
    conversations_of(login) -> conv ids."""

    def bundles_out(rows) -> list[dict]:
        """Public bundles, each active one with its CURRENT daily key (or
        None: a stale device)."""
        current = db.pk_current([r["device_id"] for r in rows if r["removed_at"] is None], h.now_ms())
        out = []
        for row in rows:
            pk = current.get(row["device_id"])
            out.append({"uid": h.uid(row["login"]), "device_id": row["device_id"], "x25519_pub": row["x25519_pub"],
                        "ed25519_pub": row["ed25519_pub"], "created_at": row["created_at"],
                        "bundle_sig": row["bundle_sig"], "removed": row["removed_at"] is not None,
                        "prekey": prekey_out(pk) if pk is not None else None})
        return out

    def required_recipients(rows) -> dict[str, str]:
        """{device_id: current prekey_id} for the active, non-stale devices."""
        active = [r["device_id"] for r in rows if r["removed_at"] is None]
        return {d: pk["prekey_id"] for d, pk in db.pk_current(active, h.now_ms()).items()}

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
        return {"ok": True, "server_time": h.now_ms()}

    @socketio.on("prekeys_upload")
    def on_prekeys_upload(data):
        """A batch of daily keys for one of the caller's ACTIVE devices.
        An empty batch just returns the server's time (and, given device_id,
        that device's stored unexpired prekey ids)."""
        login = h.current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        pks = data.get("prekeys") if isinstance(data, dict) else None
        if not isinstance(pks, list) or len(pks) > PREKEY_MAX_UNEXPIRED:
            return {"ok": False, "error": "bad_request"}
        now = h.now_ms()
        if not pks:
            out = {"ok": True, "server_time": now}
            # with one of the caller's active devices named: the ids of its
            # unexpired daily keys stored here, so a phone re-sends any it
            # thinks were acknowledged but the server no longer has
            dev = data.get("device_id")
            if isinstance(dev, str) and any(r["device_id"] == dev for r in db.dev_list(login)):
                out["stored"] = [r["prekey_id"] for r in db.pk_list(dev) if r["not_after"] > now]
            return out
        dev_id = pks[0].get("device_id") if isinstance(pks[0], dict) else None
        mine = {r["device_id"]: r for r in db.dev_list(login)}
        if not isinstance(dev_id, str) or dev_id not in mine:
            return {"ok": False, "error": "unknown_device"}   # not the caller's, or removed
        def refused(err: str) -> dict:
            # the code and a device id prefix only, never key material
            log.info("Daily keys refused (%s) for device %s", err, dev_id[:6])
            return {"ok": False, "error": err}

        rows = []
        for p in pks:
            # A key this device already stored, re-sent unchanged: skipped
            # BEFORE the window check (its signature and window were checked
            # when it was first stored; today's key is over an hour old by
            # the next top-up). The same id with other fields is a conflict.
            # Only genuinely new keys get the window check (not ended, started
            # at most 24h + 5 min ago, starting at most 8 days ahead).
            old = db.pk_get(p["prekey_id"]) if isinstance(p, dict) and isinstance(p.get("prekey_id"), str) else None
            if old is not None:
                if same_prekey(p, old, dev_id):
                    continue
                return refused("conflict")
            vals, err = check_prekey(p, mine[dev_id]["ed25519_pub"], dev_id, now)
            if err:
                return refused(err)
            rows.append(vals)
        was_stale = dev_id not in db.pk_current([dev_id], now)
        err = db.pk_add(dev_id, rows, now, PREKEY_MAX_UNEXPIRED, PREKEY_MAX_OVERLAP_MS)
        if err:
            return refused(err)
        if was_stale and dev_id in db.pk_current([dev_id], now):
            tell_partners(login)   # it can receive messages again: senders refetch
        return {"ok": True, "server_time": now}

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
        return {"ok": True, "conv": conv["id"], "devices": bundles_out(db.dev_for(people)), "server_time": h.now_ms()}

    @socketio.on("g_keys_for")
    def on_g_keys_for(data):
        """Public bundles of every current member of ONE group, only for a
        member of that group (the same member() check as every group event)."""
        login, g, err = h.group_member(data)
        if err:
            return {"ok": False, "error": err}
        people = [lg for lg in db.g_member_logins(g["id"]) if allow.is_allowed(lg)]
        return {"ok": True, "group": g["id"], "members": [h.uid(lg) for lg in people],
                "devices": bundles_out(db.dev_for(people)), "server_time": h.now_ms()}

    def check_dm_envelope(env, conv, sender: str, other: str, *, scope: str = "dm", target: str | None = None):
        """Recipients: every active, non-stale device of both people. If all
        of the other person's devices are stale, the message still goes
        (to the sender's own devices); they just won't get it."""
        sender_rows, other_rows = db.dev_list(sender), db.dev_list(other)
        if not sender_rows:
            return None, "no_device"
        if not other_rows:
            return None, "no_keys"
        required = required_recipients(list(sender_rows) + list(other_rows))
        if not required:
            return None, "no_device"
        return check_envelope(env, conv["id"], {r["device_id"] for r in sender_rows}, required, scope=scope,
                              target=target, known={r["device_id"] for r in list(sender_rows) + list(other_rows)})

    def check_group_envelope(env, gid: str, sender: str, *, scope: str = "group", target: str | None = None):
        """Recipients must be every ACTIVE, non-stale device of every CURRENT
        member (the sender's own devices included), no more, no less, each
        with its current daily key."""
        sender_devs = {r["device_id"] for r in db.dev_list(sender)}
        if not sender_devs:
            return None, "no_device"
        members = {lg for lg in db.g_member_logins(gid) if allow.is_allowed(lg)}
        rows = db.dev_for(sorted(members))
        active = {r["device_id"] for r in rows if r["removed_at"] is None}
        with_keys = {r["login"] for r in rows if r["removed_at"] is None}
        if members - with_keys:
            return None, "no_keys"   # someone hasn't set up encryption yet: nothing can be sent
        required = required_recipients(rows)
        if not required:
            return None, "no_device"
        named = addressed_to(env)
        if named:
            # a device of someone who is no longer (or not yet) a member, or a
            # member with a fresh device none of whose devices is addressed:
            # the member list moved
            owners = db.dev_owners(sorted(named - active))
            fresh = {r["login"] for r in rows if r["device_id"] in required}
            covered = {r["login"] for r in rows if r["device_id"] in named}
            if any(lg not in members for lg in owners.values()) or fresh - covered:
                return None, "members_changed"
        return check_envelope(env, gid, sender_devs, required, scope=scope, target=target, group=True, known=active)

    @socketio.on("audience_keys_for")
    def on_audience_keys_for(data):
        """Phase E4: public bundles of the people a story or file is about to
        be shared with, and the caller's own. The audience is checked exactly
        as it will be when posting (allowed, not blocked, at most 50)."""
        login = h.current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        aud, err = h.audience(login, data.get("audience") if isinstance(data, dict) else None)
        if err:
            return {"ok": False, "error": err}
        return {"ok": True, "members": [h.uid(lg) for lg in [login] + aud],
                "devices": bundles_out(db.dev_for([login] + aud)), "server_time": h.now_ms()}

    @socketio.on("shared_sender_keys")
    def on_shared_sender_keys(data):
        """Phase E4: the poster's device bundles (removed ones included: older
        items were signed by them) for ONE story or file the caller may see,
        so the phone can check the poster's signature. Else not_found."""
        login = h.current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        d = data if isinstance(data, dict) else {}
        owner = h.shared_owner(login, d.get("kind"), d.get("id"))
        if owner is None:
            return {"ok": False, "error": "not_found"}
        return {"ok": True, "owner": h.uid(owner), "devices": bundles_out(db.dev_for([owner])), "server_time": h.now_ms()}

    def check_audience_envelope(env, att_id: str, sender: str, audience: list[str], scope: str):
        """Recipients: every active, non-stale device of every audience member
        and of the poster, no more, no less, each with its current daily key.
        Someone with no current daily key (or no device yet) is left out, as
        in E3.5: they won't see it."""
        sender_rows = db.dev_list(sender)
        if not sender_rows:
            return None, "no_device"
        rows = db.dev_for(sorted(set(audience) | {sender}))
        required = required_recipients(rows)
        if not required:
            return None, "no_device"
        return check_envelope(env, att_id, {r["device_id"] for r in sender_rows}, required, scope=scope,
                              known={r["device_id"] for r in rows if r["removed_at"] is None})

    def on_user_removed(login: str) -> None:
        if db.dev_delete_login(login):
            log.info("Deleted the devices of a removed user")

    def sweep() -> None:
        db.dev_purge_removed(h.now_ms() - cfg.message_lifetime_seconds * 1000)
        db.pk_purge_expired(h.now_ms())
        for login in db.dev_logins():
            if not allow.is_allowed(login):
                on_user_removed(login)

    return type("E2EE", (), {
        "check_dm_envelope": staticmethod(check_dm_envelope), "check_group_envelope": staticmethod(check_group_envelope),
        "check_audience_envelope": staticmethod(check_audience_envelope),
        "on_user_removed": staticmethod(on_user_removed), "tell_partners": staticmethod(tell_partners),
        "sweep": staticmethod(sweep),
    })()
