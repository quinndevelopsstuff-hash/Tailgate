"""Orbit's end-to-end encryption, in Python, byte for byte as the app does it.

This is a port of tailgate/static/js/e2ee.js (the format is documented at
the top of that file), using only standard primitives from the
`cryptography` package: X25519, Ed25519, HKDF-SHA-256, AES-256-GCM and
SHA-256. No custom crypto. tests/test_orbit_bot_interop.py runs the real
e2ee.js under Node against this file in both directions.

Everything here is a pure function over keys and bytes. Nothing is logged.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import re
import struct
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

WRAP_INFO_V3 = b"orbit/v3/wrap"
SIG_TAG_V3 = b"orbit/v3/sig"
PREKEY_TAG = b"orbit/v1/prekey"
PREKEY_WINDOW = 24 * 60 * 60 * 1000
ID16 = re.compile(r"[A-Za-z0-9_-]{22}")
ATT_CHUNK = 1024 * 1024
ATT_TAG = b"orbit/v1/att"
ATT_ID = re.compile(r"[A-Za-z0-9_-]{22}")
_B64 = re.compile(r"[A-Za-z0-9_-]*")


class CryptoError(Exception):
    pass


# ---------- encoding (base64url, no padding, strict like e2ee.js b64d) ----------

def b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(bytes(data)).rstrip(b"=").decode("ascii")


def b64d(text, length: int | None = None) -> bytes:
    if not isinstance(text, str) or not _B64.fullmatch(text) or len(text) % 4 == 1:
        raise CryptoError("b64")
    out = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if length is not None and len(out) != length:
        raise CryptoError("length")
    return out


def u32(n: int) -> bytes:
    return struct.pack(">I", n)


def u64(n: int) -> bytes:
    return struct.pack(">Q", n)


def lp(data: bytes) -> bytes:
    return u32(len(data)) + data


def jdump(obj) -> bytes:
    """JSON the way JSON.stringify writes it (no spaces, non-ASCII as is)."""
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def jload(data: bytes):
    """Strict UTF-8 (like TextDecoder fatal) and strict JSON (no NaN)."""
    def bad_const(_c):
        raise CryptoError("json")
    return json.loads(data.decode("utf-8"), parse_constant=bad_const)


def is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def js_int(v) -> bool:
    """Number.isInteger: JSON 5 and 5.0 are the same number in JavaScript."""
    return is_int(v) or (isinstance(v, float) and v.is_integer())


# ---------- keys ----------

def x_pub_raw(priv: X25519PrivateKey) -> bytes:
    return priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def ed_pub_raw(priv: Ed25519PrivateKey) -> bytes:
    return priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def pkcs8(priv) -> bytes:
    return priv.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption())


def load_x25519(der: bytes) -> X25519PrivateKey:
    k = serialization.load_der_private_key(der, password=None)
    if not isinstance(k, X25519PrivateKey):
        raise CryptoError("not an X25519 key")
    return k


def load_ed25519(der: bytes) -> Ed25519PrivateKey:
    k = serialization.load_der_private_key(der, password=None)
    if not isinstance(k, Ed25519PrivateKey):
        raise CryptoError("not an Ed25519 key")
    return k


def bundle_bytes(device_id: str, x_pub: bytes, ed_pub: bytes, created_at: int) -> bytes:
    return b64d(device_id, 16) + x_pub + ed_pub + u64(created_at)


@dataclass
class Device:
    device_id: str
    created_at: int
    x_priv: X25519PrivateKey
    ed_priv: Ed25519PrivateKey
    bundle: dict = field(default_factory=dict)


def generate_device(now_ms: int) -> Device:
    x, ed = X25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    device_id = b64e(os.urandom(16))
    xp, ep = x_pub_raw(x), ed_pub_raw(ed)
    sig = ed.sign(bundle_bytes(device_id, xp, ep, now_ms))
    return Device(device_id, now_ms, x, ed, {
        "device_id": device_id, "x25519_pub": b64e(xp), "ed25519_pub": b64e(ep),
        "created_at": now_ms, "bundle_sig": b64e(sig)})


def check_device_keys(dev: Device) -> bool:
    """The private keys work and belong to the public bundle (checkDeviceKeys)."""
    try:
        probe = os.urandom(32)
        Ed25519PublicKey.from_public_bytes(b64d(dev.bundle["ed25519_pub"], 32)).verify(dev.ed_priv.sign(probe), probe)
        eph = X25519PrivateKey.generate()
        a = dev.x_priv.exchange(eph.public_key())
        c = eph.exchange(X25519PublicKey.from_public_bytes(b64d(dev.bundle["x25519_pub"], 32)))
        return len(a) == 32 and a == c
    except Exception:
        return False


def verify_bundle(b: dict) -> bool:
    try:
        xp, ep = b64d(b["x25519_pub"], 32), b64d(b["ed25519_pub"], 32)
        if not js_int(b["created_at"]) or not 0 <= b["created_at"] < 2 ** 64:
            return False
        Ed25519PublicKey.from_public_bytes(ep).verify(b64d(b["bundle_sig"], 64),
                                                      bundle_bytes(b["device_id"], xp, ep, int(b["created_at"])))
        return True
    except Exception:
        return False


# ---------- daily keys (Phase E3.5) ----------

def prekey_bytes(device_id: str, prekey_id: str, x_pub: bytes, nb: int, na: int) -> bytes:
    return PREKEY_TAG + b64d(device_id, 16) + b64d(prekey_id, 16) + x_pub + u64(nb) + u64(na)


def generate_prekey(dev: Device, not_before: int) -> tuple[dict, bytes]:
    """-> (public prekey as uploaded, PKCS#8 bytes of its private half)."""
    x = X25519PrivateKey.generate()
    prekey_id = b64e(os.urandom(16))
    xp = x_pub_raw(x)
    nb, na = not_before, not_before + PREKEY_WINDOW
    sig = dev.ed_priv.sign(prekey_bytes(dev.device_id, prekey_id, xp, nb, na))
    return ({"device_id": dev.device_id, "prekey_id": prekey_id, "x25519_pub": b64e(xp),
             "not_before": nb, "not_after": na, "sig": b64e(sig)}, pkcs8(x))


def verify_prekey(pk, device_id: str, ed_pub: str) -> bool:
    try:
        if not isinstance(pk, dict) or pk.get("device_id") != device_id:
            return False
        if not isinstance(pk.get("prekey_id"), str) or not ID16.fullmatch(pk["prekey_id"]):
            return False
        nb, na = pk.get("not_before"), pk.get("not_after")
        if not js_int(nb) or not 0 <= nb <= 2 ** 53 - 1 or not js_int(na) or na != nb + PREKEY_WINDOW:
            return False
        Ed25519PublicKey.from_public_bytes(b64d(ed_pub, 32)).verify(
            b64d(pk["sig"], 64), prekey_bytes(device_id, pk["prekey_id"], b64d(pk["x25519_pub"], 32), int(nb), int(na)))
        return True
    except Exception:
        return False


def in_window(pk, server_now: int) -> bool:
    return bool(pk) and pk["not_before"] <= server_now < pk["not_after"]


def usable_prekey(bundle: dict, server_now: int):
    if not bundle or bundle.get("removed") or not in_window(bundle.get("prekey"), server_now):
        return None
    return bundle["prekey"] if verify_prekey(bundle["prekey"], bundle["device_id"], bundle["ed25519_pub"]) else None


def recipients_v3(bundles: list[dict], server_now: int) -> tuple[list[dict], list[dict]]:
    """-> (recipients [{device_id, prekey}], stale bundles). A device whose
    daily key is missing, out of its window (by SERVER time) or doesn't
    verify is stale: never replaced by the permanent key."""
    recips, stale = [], []
    for b in bundles:
        if b.get("removed"):
            continue
        pk = usable_prekey(b, server_now)
        if pk:
            recips.append({"device_id": b["device_id"], "prekey": pk})
        else:
            stale.append(b)
    return recips, stale


def check_prekey_pair(priv: X25519PrivateKey, x_pub: str) -> bool:
    try:
        eph = X25519PrivateKey.generate()
        a = priv.exchange(eph.public_key())
        c = eph.exchange(X25519PublicKey.from_public_bytes(b64d(x_pub, 32)))
        return len(a) == 32 and a == c
    except Exception:
        return False


# ---------- envelope v3 ----------

def sig_digest(aad_b: bytes, nonce: bytes, ct: bytes, recipients: list[dict], tag: bytes = SIG_TAG_V3) -> bytes:
    # JS sorts by UTF-16 code units; device ids are ASCII, so str order matches.
    srt = sorted(recipients, key=lambda r: r["device_id"])
    parts = [lp(tag), lp(aad_b), lp(nonce), lp(ct), u32(len(srt))]
    for r in srt:
        parts += [lp(r["device_id"].encode("utf-8")), lp(r["prekey_id"].encode("utf-8")),
                  lp(b64d(r["eph_pub"], 32)), lp(b64d(r["wrap_nonce"], 12)), lp(b64d(r["wrapped"], 48))]
    return hashlib.sha256(b"".join(parts)).digest()


def kek_for(shared: bytes, eph_pub: bytes, recipient_pub: bytes, info: bytes = WRAP_INFO_V3) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=eph_pub + recipient_pub, info=info).derive(shared)


def seal(aad_b: bytes, sender: Device, recipients: list[dict], plain) -> dict:
    msg_key = bytearray(os.urandom(32))
    nonce = os.urandom(12)
    ct = AESGCM(bytes(msg_key)).encrypt(nonce, jdump(plain), aad_b)
    out = []
    for r in recipients:
        pk = r.get("prekey")
        if not (pk and isinstance(pk.get("prekey_id"), str) and ID16.fullmatch(pk["prekey_id"])):
            raise CryptoError("no daily key for a recipient")
        r_pub = b64d(pk["x25519_pub"], 32)
        eph = X25519PrivateKey.generate()
        eph_pub = x_pub_raw(eph)
        shared = eph.exchange(X25519PublicKey.from_public_bytes(r_pub))
        kek = kek_for(shared, eph_pub, r_pub)
        wrap_nonce = os.urandom(12)
        wrapped = AESGCM(kek).encrypt(wrap_nonce, bytes(msg_key), (r["device_id"] + pk["prekey_id"]).encode("utf-8"))
        out.append({"device_id": r["device_id"], "prekey_id": pk["prekey_id"], "eph_pub": b64e(eph_pub),
                    "wrap_nonce": b64e(wrap_nonce), "wrapped": b64e(wrapped)})
    for i in range(len(msg_key)):
        msg_key[i] = 0
    sig = sender.ed_priv.sign(sig_digest(aad_b, nonce, ct, out))
    return {"v": 3, "aad": b64e(aad_b), "nonce": b64e(nonce), "ciphertext": b64e(ct), "recipients": out,
            "sig": b64e(sig)}


def encrypt_v3(scope: str, chat: dict, sender: Device, recipients: list[dict], plain, *,
               target=None, client_id: str | None = None, ts: int | None = None, limits: dict | None = None) -> dict:
    """chat: {"conv": id} or {"group": id} (the bot never posts stories/files)."""
    aad = {"v": 3, "scope": scope}
    if scope in ("story", "file"):
        if not chat.get("att") or plain.get("att_id") != chat["att"]:
            raise CryptoError("the envelope must name its upload")
        aad["att"] = chat["att"]
    elif chat.get("group"):
        aad["group"] = chat["group"]
    else:
        aad["conv"] = chat["conv"]
    aad["sender_device"] = sender.device_id
    aad["client_id"] = client_id or b64e(os.urandom(16))
    aad["ts"] = ts if ts is not None else _now_ms()
    if scope in ("vote", "react"):
        aad["target"] = target
    err = validate_plain(plain, scope, limits)
    if err:
        raise CryptoError("invalid plaintext: " + err)
    return seal(jdump(aad), sender, recipients, plain)


def _now_ms() -> int:
    import time
    return int(time.time() * 1000)


@dataclass
class Opened:
    ok: bool
    reason: str = ""
    plain: dict | None = None
    aad: dict | None = None
    prekey_id: str = ""      # the daily key our copy was wrapped to


def open_envelope(env, expect: dict, device_id: str, prekey_of, sender_keys: dict, seen: dict, seen_key) -> Opened:
    """openEnvelope from e2ee.js, step for step. prekey_of(prekey_id) ->
    (X25519PrivateKey, pub b64) or None. sender_keys: {device_id: ed25519_pub}
    of the AUTHOR's devices only. seen: {client_id: seen_key}. Never raises."""
    try:
        if isinstance(env, dict) and env.get("v") in (1, 2) and not isinstance(env.get("v"), bool):
            return Opened(False, "old_format")
        if not isinstance(env, dict) or env.get("v") != 3 or isinstance(env.get("v"), bool) \
                or not isinstance(env.get("recipients"), list):
            return Opened(False, "shape")
        aad_b = b64d(env["aad"])
        aad = jload(aad_b)
        if not isinstance(aad, dict) or aad.get("v") != 3 or isinstance(aad.get("v"), bool) \
                or not isinstance(aad.get("client_id"), str) or not isinstance(aad.get("sender_device"), str):
            return Opened(False, "shape")
        ed_pub = sender_keys.get(aad["sender_device"])
        if not ed_pub:
            return Opened(False, "unknown_sender")
        nonce, ct = b64d(env["nonce"], 12), b64d(env["ciphertext"])
        # 1. the signature, before anything is used
        digest = sig_digest(aad_b, nonce, ct, env["recipients"])
        try:
            Ed25519PublicKey.from_public_bytes(b64d(ed_pub, 32)).verify(b64d(env["sig"], 64), digest)
        except InvalidSignature:
            return Opened(False, "bad_signature")
        # 2. it was written for THIS place: scope, chat, target
        shared_item = expect["scope"] in ("story", "file")
        chat_key = "att" if shared_item else "group" if expect.get("group") else "conv"
        targeted = expect["scope"] in ("vote", "react")
        want = sorted(["client_id", chat_key, "scope", "sender_device", "ts", "v"] + (["target"] if targeted else []))
        if aad.get("scope") != expect["scope"] or sorted(aad) != want:
            return Opened(False, "wrong_scope")
        if targeted and aad.get("target") != expect.get("target"):
            return Opened(False, "wrong_target")
        where = expect.get("att") if shared_item else (expect.get("group") or expect.get("conv"))
        if aad[chat_key] != where:
            return Opened(False, "wrong_conversation")
        ts = aad.get("ts")
        if not js_int(ts):
            return Opened(False, "shape")
        # 3. no replays: one client_id, one message
        prev = seen.get(aad["client_id"], _MISSING)
        if prev is not _MISSING and prev != seen_key:
            return Opened(False, "duplicate")
        # 4. unwrap our copy of the message key with the daily key it was
        # wrapped to (NEVER the permanent key), then the message
        mine = next((r for r in env["recipients"] if isinstance(r, dict) and r.get("device_id") == device_id), None)
        if mine is None:
            return Opened(False, "not_for_this_device")
        if not isinstance(mine.get("prekey_id"), str) or not ID16.fullmatch(mine["prekey_id"]):
            return Opened(False, "shape")
        pk = prekey_of(mine["prekey_id"]) if prekey_of else None
        if not pk:
            return Opened(False, "prekey_deleted")
        priv, pub_b64 = pk
        my_pub = b64d(pub_b64, 32)
        eph_pub = b64d(mine["eph_pub"], 32)
        shared = priv.exchange(X25519PublicKey.from_public_bytes(eph_pub))
        kek = kek_for(shared, eph_pub, my_pub)
        msg_key = AESGCM(kek).decrypt(b64d(mine["wrap_nonce"], 12), b64d(mine["wrapped"], 48),
                                      (device_id + mine["prekey_id"]).encode("utf-8"))
        pt = AESGCM(msg_key).decrypt(nonce, ct, aad_b)
        plain = jload(pt)
        if validate_plain(plain, expect["scope"], expect.get("limits")):
            return Opened(False, "shape")
        if shared_item and plain.get("att_id") != aad["att"]:
            return Opened(False, "wrong_conversation")
        if expect.get("kind") and plain.get("kind") != expect["kind"]:
            return Opened(False, "wrong_kind")
        seen[aad["client_id"]] = seen_key
        return Opened(True, plain=plain, aad=aad, prekey_id=mine["prekey_id"])
    except (InvalidTag, CryptoError, ValueError, KeyError, TypeError, AttributeError, UnicodeDecodeError):
        return Opened(False, "failed")
    except Exception:
        return Opened(False, "failed")


_MISSING = object()


# ---------- strict plaintexts (validatePlain) ----------

LIMITS = {
    "text": 2000, "pollQuestion": 200, "pollOption": 80, "pollMin": 2, "pollMax": 6, "planTitle": 120,
    "planPlace": 120,
    "reactions": ["\U0001F525", "\U0001F602", "\U0001F62E", "\u2764\ufe0f", "\U0001F44D", "\U0001F44E"],
}
PLAN_CHOICES = ("in", "maybe", "out")
WHEN = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}")
CTRL = re.compile("[\u0000-\u001f\u007f\u200b-\u200f\u202a-\u202e\u2066-\u2069]")
# JavaScript's \s and String.prototype.trim() whitespace, exactly
_JS_WS = "\t\n\u000b\u000c\r \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a" \
         "\u2028\u2029\u202f\u205f\u3000\ufeff"
_JS_WS2 = re.compile("[" + re.escape(_JS_WS) + "]{2,}")
_REPLY = re.compile(r"[A-Za-z0-9_-]{1,64}")
_MIME = re.compile(r"[a-z]+/[a-z0-9][a-z0-9.+-]{0,80}")


def _cps(s: str) -> int:
    return len(s)   # Python strs are code points, like [...s].length


def _exact(o, keys) -> bool:
    return isinstance(o, dict) and sorted(o) == sorted(keys)


def _line(s, mx: int, required: bool) -> bool:
    if not isinstance(s, str) or CTRL.search(s) or s != s.strip(_JS_WS) or _JS_WS2.search(s):
        return False
    return (not required or len(s) > 0) and _cps(s) <= mx


def _valid_when(w) -> bool:
    if w is None:
        return True
    if not isinstance(w, str) or not WHEN.fullmatch(w):
        return False
    import datetime
    try:
        datetime.datetime.strptime(w, "%Y-%m-%dT%H:%M")
        return int(w[:4]) >= 100   # Date.UTC maps years 0-99 to 1900-1999
    except ValueError:
        return False


def chunk_count(size: int) -> int:
    return max(1, math.ceil(size / ATT_CHUNK))


def ciphertext_size(size: int) -> int:
    return size + 16 * chunk_count(size)


def ct_range(i: int, ct_size: int) -> tuple[int, int]:
    return i * (ATT_CHUNK + 16), min(ct_size, (i + 1) * (ATT_CHUNK + 16))


ATT_TYPES = ("photo", "video", "file", "voice", "doodle", "viewonce")
ATT_MAX = {"photo": 25 * 2 ** 20, "viewonce": 25 * 2 ** 20, "doodle": 4 * 2 ** 20, "voice": 10 * 2 ** 20,
           "video": 2 ** 30, "file": 2 ** 30}
ATT_MIMES = {"photo": ["image/jpeg"], "viewonce": ["image/jpeg"], "doodle": ["image/png"],
             "video": ["video/mp4", "video/quicktime"], "voice": ["audio/mp4", "audio/webm"]}
VOICE_MAX_MS = 120 * 1000
VIDEO_MAX_MS = 24 * 3600 * 1000
THUMB_MAX = 4096
ATT_KEYS = ["kind", "type", "att_id", "key", "nonce", "chunks", "size", "mime", "name", "width", "height",
            "duration_ms", "thumb", "reply_to"]


def _dim(n) -> bool:
    return js_int(n) and 1 <= n <= 16384


def _valid_attachment(p, L) -> str | None:
    if not _exact(p, ATT_KEYS):
        return "keys"
    t = p["type"]
    if t not in ATT_TYPES:
        return "type"
    if not isinstance(p["att_id"], str) or not ATT_ID.fullmatch(p["att_id"]):
        return "att_id"
    try:
        b64d(p["key"], 32)
        b64d(p["nonce"], 12)
    except CryptoError:
        return "key"
    mx = (L.get("attMax") or {}).get(t) or ATT_MAX[t]
    if not js_int(p["size"]) or p["size"] < 0 or p["size"] > mx:
        return "size"
    if p["size"] == 0 and t != "file":
        return "size"
    if p["chunks"] != chunk_count(p["size"]):
        return "chunks"
    if not isinstance(p["mime"], str):
        return "mime"
    if (p["mime"] not in ATT_MIMES[t]) if t in ATT_MIMES else not _MIME.fullmatch(p["mime"]):
        return "mime"
    if not _line(p["name"], 180, True) or "/" in p["name"] or "\\" in p["name"]:
        return "name"
    if t in ("photo", "viewonce", "doodle"):
        if not _dim(p["width"]) or not _dim(p["height"]):
            return "size_px"
    elif t == "video":
        if not ((p["width"] is None and p["height"] is None) or (_dim(p["width"]) and _dim(p["height"]))):
            return "size_px"
    elif p["width"] is not None or p["height"] is not None:
        return "size_px"
    d = p["duration_ms"]
    if t == "voice":
        if not js_int(d) or d < 0 or d > VOICE_MAX_MS + 1000:
            return "duration"
    elif t == "video":
        if not js_int(d) or d < 0 or d > VIDEO_MAX_MS:
            return "duration"
    elif d is not None:
        return "duration"
    if p["thumb"] is not None:
        if t not in ("photo", "video"):
            return "thumb"
        try:
            b = b64d(p["thumb"])
        except CryptoError:
            return "thumb"
        if len(b) > THUMB_MAX or len(b) < 4 or b[:3] != b"\xff\xd8\xff":
            return "thumb"
    r = p["reply_to"]
    return None if r is None or (isinstance(r, str) and _REPLY.fullmatch(r)) else "reply_to"


def validate_plain(p, scope: str, limits: dict | None = None) -> str | None:
    """None if valid, else a short reason (validatePlain in e2ee.js, for
    every scope the bot can receive in a chat)."""
    L = dict(LIMITS, **(limits or {}))
    if not isinstance(p, dict):
        return "not_object"
    if scope in ("story", "file"):
        return "scope"   # the bot is never in a story's or file's audience
    if scope == "vote":
        if not _exact(p, ["kind", "choice"]) or p["kind"] != "vote":
            return "keys"
        c = p["choice"]
        if c is None or c in PLAN_CHOICES:
            return None
        if not isinstance(c, list) or len(c) > L["pollMax"] or \
                not all(js_int(i) and 0 <= i < L["pollMax"] for i in c):
            return "choice"
        return None if len(set(c)) == len(c) else "choice"
    if scope == "react":
        if not _exact(p, ["kind", "emoji"]) or p["kind"] != "react":
            return "keys"
        return None if p["emoji"] is None or p["emoji"] in L["reactions"] else "emoji"
    if scope not in ("dm", "group"):
        return "scope"
    k = p.get("kind")
    if k == "text":
        if not _exact(p, ["kind", "body", "reply_to"]):
            return "keys"
        if not isinstance(p["body"], str) or not p["body"].strip(_JS_WS) or _cps(p["body"]) > L["text"]:
            return "body"
        r = p["reply_to"]
        return None if r is None or (isinstance(r, str) and _REPLY.fullmatch(r)) else "reply_to"
    if k == "poll":
        if not _exact(p, ["kind", "question", "options", "multi"]):
            return "keys"
        if not _line(p["question"], L["pollQuestion"], True) or not isinstance(p["multi"], bool):
            return "question"
        o = p["options"]
        if not isinstance(o, list) or not L["pollMin"] <= len(o) <= L["pollMax"] or \
                not all(_line(x, L["pollOption"], True) for x in o):
            return "options"
        return None if len({x.lower() for x in o}) == len(o) else "duplicate_options"
    if k == "plan":
        if not _exact(p, ["kind", "title", "place", "when"]):
            return "keys"
        if not _line(p["title"], L["planTitle"], True):
            return "title"
        if p["place"] is not None and not _line(p["place"], L["planPlace"], True):
            return "place"
        return None if _valid_when(p["when"]) else "when"
    if k == "attachment":
        return _valid_attachment(p, L)
    return "kind"


# ---------- attachments (Phase E3) ----------

def att_nonce(base: bytes, i: int) -> bytes:
    n = bytearray(base)
    c = u64(i)
    for k in range(8):
        n[4 + k] ^= c[k]
    return bytes(n)


def att_aad(att_id: str, i: int, final: bool) -> bytes:
    if not isinstance(att_id, str) or not ATT_ID.fullmatch(att_id):
        raise CryptoError("att_id")
    return ATT_TAG + att_id.encode("utf-8") + u64(i) + bytes([1 if final else 0])


def encrypt_chunk(key: bytes, base: bytes, att_id: str, i: int, final: bool, data: bytes) -> bytes:
    return AESGCM(key).encrypt(att_nonce(base, i), data, att_aad(att_id, i, final))


def decrypt_chunk(key: bytes, base: bytes, att_id: str, i: int, final: bool, data: bytes) -> bytes:
    """Raises on ANY failure: tampering, wrong position, wrong file, wrong final flag."""
    try:
        return AESGCM(key).decrypt(att_nonce(base, i), data, att_aad(att_id, i, final))
    except InvalidTag:
        raise CryptoError("chunk failed to decrypt") from None


def decrypt_chunks(meta: dict, get_chunk, sink) -> int:
    """decryptChunks: get_chunk(i) -> ciphertext bytes; sink(i, plain) gets
    each chunk in order. Raises if anything fails (the caller shows nothing
    partial). meta: {att_id, key, nonce, chunks, size} (key/nonce b64url)."""
    key, base = b64d(meta["key"], 32), b64d(meta["nonce"], 12)
    total = 0
    for i in range(meta["chunks"]):
        final = i == meta["chunks"] - 1
        pt = decrypt_chunk(key, base, meta["att_id"], i, final, get_chunk(i))
        if not final and len(pt) != ATT_CHUNK:
            raise CryptoError("chunk size")
        total += len(pt)
        sink(i, pt)
    if total != meta["size"]:
        raise CryptoError("size")
    return total


def encrypt_bytes(data: bytes, att_id: str, key: bytes, base: bytes) -> bytes:
    """For tests: the whole ciphertext of a small attachment."""
    n = chunk_count(len(data))
    return b"".join(encrypt_chunk(key, base, att_id, i, i == n - 1, data[i * ATT_CHUNK:(i + 1) * ATT_CHUNK])
                    for i in range(n))


# ---------- safety code ----------

def safety_code(ed_pubs: list[str]) -> list[str]:
    keys = sorted(b64d(k, 32) for k in ed_pubs)
    h = hashlib.sha256(b"".join(keys)).digest()
    groups = []
    for i in range(12):
        bit = i * 20
        byte, shift = bit >> 3, bit & 7
        v = ((h[byte] << 16) | (h[byte + 1] << 8) | h[byte + 2]) >> (4 - shift)
        groups.append(str((v & 0xFFFFF) % 100000).zfill(5))
    return groups


def fingerprint(bundles: list[dict]) -> str:
    """keywatch.js: the sorted Ed25519 keys of a person's ACTIVE devices."""
    return ".".join(sorted(b["ed25519_pub"] for b in bundles if not b.get("removed")))
