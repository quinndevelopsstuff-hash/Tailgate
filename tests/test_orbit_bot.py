"""Orbit Bot (tools/orbit-bot): its Python port of e2ee.js against the REAL
e2ee.js under Node, in both directions, with a tampered-byte case for each;
then its daily-key store and its attachment metadata checks.

The interop tests are skipped (with a message saying so) if node isn't installed.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BOT_DIR = ROOT / "tools" / "orbit-bot"
sys.path.insert(0, str(BOT_DIR))

from orbit_bot import crypto as C, media, store  # noqa: E402

NODE = shutil.which("node")
HARNESS = BOT_DIR / "tests" / "interop.js"
DAY = 24 * 3600 * 1000


def js(op: str, **q):
    p = subprocess.run([NODE, str(HARNESS)], input=json.dumps({"op": op, **q}), capture_output=True, text=True,
                       timeout=60)
    out = json.loads(p.stdout or "{}")
    if "error" in out:
        raise AssertionError("e2ee.js harness failed: " + out["error"])
    return out


def flip(b64: str, at: int = 5) -> str:
    raw = bytearray(C.b64d(b64))
    raw[at % len(raw)] ^= 0x01
    return C.b64e(bytes(raw))


def now_ms() -> int:
    return int(time.time() * 1000)


def py_device_json(dev: C.Device) -> dict:
    return {"bundle": dev.bundle, "x_pkcs8": C.b64e(C.pkcs8(dev.x_priv)), "ed_pkcs8": C.b64e(C.pkcs8(dev.ed_priv))}


def js_device(d: dict) -> C.Device:
    b = d["bundle"]
    return C.Device(b["device_id"], b["created_at"], C.load_x25519(C.b64d(d["x_pkcs8"])),
                    C.load_ed25519(C.b64d(d["ed_pkcs8"])), b)


@unittest.skipUnless(NODE, "node is not installed: skipping the Orbit Bot <-> e2ee.js interop tests")
class InteropTest(unittest.TestCase):
    """Python opens what e2ee.js makes, and e2ee.js opens what Python makes."""

    # ---- device bundles ----

    def test_js_device_bundle_verifies_in_python(self):
        d = js("gen_device", now=now_ms())
        self.assertTrue(C.verify_bundle(d["bundle"]))
        dev = js_device(d)   # e2ee.js's PKCS#8 export loads in Python
        self.assertTrue(C.check_device_keys(dev))
        self.assertFalse(C.verify_bundle(dict(d["bundle"], bundle_sig=flip(d["bundle"]["bundle_sig"]))))
        self.assertFalse(C.verify_bundle(dict(d["bundle"], created_at=d["bundle"]["created_at"] + 1)))
        self.assertFalse(C.verify_bundle(dict(d["bundle"], x25519_pub=flip(d["bundle"]["x25519_pub"]))))

    def test_python_device_bundle_verifies_in_js(self):
        dev = C.generate_device(now_ms())
        self.assertTrue(js("verify_bundle", bundle=dev.bundle)["ok"])
        bad = dict(dev.bundle, bundle_sig=flip(dev.bundle["bundle_sig"]))
        self.assertFalse(js("verify_bundle", bundle=bad)["ok"])
        # and its PKCS#8 keys load into WebCrypto and work there (a JS-made prekey signed with them)
        pk = js("gen_prekey", device=py_device_json(dev), not_before=now_ms())["prekey"]
        self.assertTrue(C.verify_prekey(pk, dev.device_id, dev.bundle["ed25519_pub"]))

    # ---- daily keys ----

    def test_js_prekey_verifies_in_python(self):
        d = js("gen_device", now=now_ms())
        nb = now_ms() - 1000
        g = js("gen_prekey", device=d, not_before=nb)
        pk = g["prekey"]
        self.assertEqual(pk["not_after"], nb + C.PREKEY_WINDOW)
        self.assertTrue(C.verify_prekey(pk, d["bundle"]["device_id"], d["bundle"]["ed25519_pub"]))
        self.assertTrue(C.check_prekey_pair(C.load_x25519(C.b64d(g["pkcs8"])), pk["x25519_pub"]))
        ed = d["bundle"]["ed25519_pub"]
        dev_id = d["bundle"]["device_id"]
        self.assertFalse(C.verify_prekey(dict(pk, sig=flip(pk["sig"])), dev_id, ed))
        self.assertFalse(C.verify_prekey(dict(pk, x25519_pub=flip(pk["x25519_pub"])), dev_id, ed))
        self.assertFalse(C.verify_prekey(dict(pk, not_before=nb + 1, not_after=nb + 1 + C.PREKEY_WINDOW), dev_id, ed))
        self.assertFalse(C.verify_prekey(pk, dev_id, C.generate_device(now_ms()).bundle["ed25519_pub"]))

    def test_python_prekey_verifies_in_js(self):
        dev = C.generate_device(now_ms())
        pk, der = C.generate_prekey(dev, now_ms())
        ed = dev.bundle["ed25519_pub"]
        self.assertTrue(js("verify_prekey", prekey=pk, device_id=dev.device_id, ed25519_pub=ed)["ok"])
        self.assertTrue(js("check_prekey_pair", pkcs8=C.b64e(der), x25519_pub=pk["x25519_pub"])["ok"])
        self.assertFalse(js("verify_prekey", prekey=dict(pk, sig=flip(pk["sig"])), device_id=dev.device_id,
                            ed25519_pub=ed)["ok"])
        self.assertFalse(js("verify_prekey", prekey=dict(pk, not_after=pk["not_after"] + 1), device_id=dev.device_id,
                            ed25519_pub=ed)["ok"])

    def test_recipient_selection_matches(self):
        """Same devices picked as recipients, same ones stale, by the server's time."""
        t = now_ms()
        bundles = []
        for nb, tamper in ((t - 1000, False), (t - 2 * DAY, False), (t - 1000, True), (t + DAY, False)):
            dev = C.generate_device(t)
            pk, _ = C.generate_prekey(dev, nb)
            if tamper:
                pk = dict(pk, sig=flip(pk["sig"]))
            bundles.append(dict(dev.bundle, uid="u", removed=False, prekey=pk))
        dev = C.generate_device(t)
        bundles.append(dict(dev.bundle, uid="u", removed=True, prekey=C.generate_prekey(dev, t - 1000)[0]))
        bundles.append(dict(C.generate_device(t).bundle, uid="u", removed=False, prekey=None))
        recips, stale = C.recipients_v3(bundles, t)
        theirs = js("recipients", bundles=bundles, server_now=t)
        self.assertEqual([r["device_id"] for r in recips], theirs["recipients"])
        self.assertEqual([b["device_id"] for b in stale], theirs["stale"])
        self.assertEqual(len(recips), 1)

    # ---- envelopes ----

    def _bot_with_prekey(self):
        dev = C.generate_device(now_ms())
        pk, der = C.generate_prekey(dev, now_ms() - 1000)
        return dev, pk, der

    def test_js_envelope_opens_in_python(self):
        sender = js("gen_device", now=now_ms())
        sg = js("gen_prekey", device=sender, not_before=now_ms() - 1000)
        bot, bpk, bder = self._bot_with_prekey()
        conv = "c_" + C.b64e(os.urandom(9))
        plain = {"kind": "text", "body": "héllo 👋 from e2ee.js", "reply_to": None}
        recips = [{"device_id": bot.device_id, "prekey": bpk},
                  {"device_id": sender["bundle"]["device_id"], "prekey": sg["prekey"]}]
        env = js("encrypt", scope="dm", chat={"conv": conv}, sender=sender, recipients=recips, plain=plain,
                 ts=now_ms())["envelope"]
        priv = C.load_x25519(bder)
        prekey_of = lambda i: (priv, bpk["x25519_pub"]) if i == bpk["prekey_id"] else None
        keys = {sender["bundle"]["device_id"]: sender["bundle"]["ed25519_pub"]}
        expect = {"scope": "dm", "conv": conv, "kind": "text"}

        r = C.open_envelope(env, expect, bot.device_id, prekey_of, keys, {}, 101)
        self.assertTrue(r.ok, r.reason)
        self.assertEqual(r.plain, plain)
        self.assertEqual(r.prekey_id, bpk["prekey_id"])
        self.assertEqual(r.aad["sender_device"], sender["bundle"]["device_id"])

        # tampered bytes: every signed part
        for field in ("ciphertext", "nonce", "aad", "sig"):
            bad = dict(env, **{field: flip(env[field], 30)})
            self.assertEqual(C.open_envelope(bad, expect, bot.device_id, prekey_of, keys, {}, 101).reason,
                             "bad_signature", field)
        rec = dict(env["recipients"][0], wrapped=flip(env["recipients"][0]["wrapped"]))
        bad = dict(env, recipients=[rec] + env["recipients"][1:])
        self.assertEqual(C.open_envelope(bad, expect, bot.device_id, prekey_of, keys, {}, 101).reason, "bad_signature")
        # checks after the signature
        self.assertEqual(C.open_envelope(env, dict(expect, conv="other"), bot.device_id, prekey_of, keys, {}, 1).reason,
                         "wrong_conversation")
        self.assertEqual(C.open_envelope(env, {"scope": "group", "group": conv}, bot.device_id, prekey_of, keys, {}, 1).reason,
                         "wrong_scope")
        self.assertEqual(C.open_envelope(env, dict(expect, kind="poll"), bot.device_id, prekey_of, keys, {}, 1).reason,
                         "wrong_kind")
        seen = {}
        self.assertTrue(C.open_envelope(env, expect, bot.device_id, prekey_of, keys, seen, 101).ok)
        self.assertTrue(C.open_envelope(env, expect, bot.device_id, prekey_of, keys, seen, 101).ok)   # same message again
        self.assertEqual(C.open_envelope(env, expect, bot.device_id, prekey_of, keys, seen, 202).reason, "duplicate")
        other = C.generate_device(now_ms())
        self.assertEqual(C.open_envelope(env, expect, bot.device_id, prekey_of,
                                         {sender["bundle"]["device_id"]: other.bundle["ed25519_pub"]}, {}, 1).reason,
                         "bad_signature")
        self.assertEqual(C.open_envelope(env, expect, bot.device_id, prekey_of, {}, {}, 1).reason, "unknown_sender")
        self.assertEqual(C.open_envelope(env, expect, bot.device_id, lambda i: None, keys, {}, 1).reason,
                         "prekey_deleted")
        self.assertEqual(C.open_envelope(env, expect, other.device_id, prekey_of, keys, {}, 1).reason,
                         "not_for_this_device")
        self.assertEqual(C.open_envelope(dict(env, v=2), expect, bot.device_id, prekey_of, keys, {}, 1).reason,
                         "old_format")

    def test_python_envelope_opens_in_js(self):
        bot, bpk, _ = self._bot_with_prekey()
        friend = js("gen_device", now=now_ms())
        fg = js("gen_prekey", device=friend, not_before=now_ms() - 1000)
        gid = "g_" + C.b64e(os.urandom(9))
        plain = {"kind": "text", "body": "✓ decrypted · signature OK", "reply_to": "42"}
        recips = [{"device_id": friend["bundle"]["device_id"], "prekey": fg["prekey"]},
                  {"device_id": bot.device_id, "prekey": bpk}]
        env = C.encrypt_v3("group", {"group": gid}, bot, recips, plain)
        me = {"device_id": friend["bundle"]["device_id"],
              "prekeys": {fg["prekey"]["prekey_id"]: {"pkcs8": fg["pkcs8"], "pub": fg["prekey"]["x25519_pub"]}}}
        keys = {bot.device_id: bot.bundle["ed25519_pub"]}
        expect = {"scope": "group", "group": gid, "kind": "text"}
        r = js("open", envelope=env, expect=expect, me=me, sender_keys=keys, seen_key=7)
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["plain"], plain)
        for field in ("ciphertext", "nonce", "sig"):
            r = js("open", envelope=dict(env, **{field: flip(env[field])}), expect=expect, me=me, sender_keys=keys,
                   seen_key=7)
            self.assertEqual(r, {"ok": False, "reason": "bad_signature"}, field)
        r = js("open", envelope=env, expect=dict(expect, group="other"), me=me, sender_keys=keys, seen_key=7)
        self.assertEqual(r["reason"], "wrong_conversation")
        r = js("open", envelope=env, expect=expect, me=me, sender_keys=keys, seen_key=8,
               seen={C.jload(C.b64d(env["aad"]))["client_id"]: 7})
        self.assertEqual(r["reason"], "duplicate")

    def test_python_votes_and_reactions_open_in_js(self):
        bot, bpk, _ = self._bot_with_prekey()
        friend = js("gen_device", now=now_ms())
        fg = js("gen_prekey", device=friend, not_before=now_ms() - 1000)
        recips = [{"device_id": friend["bundle"]["device_id"], "prekey": fg["prekey"]}]
        me = {"device_id": friend["bundle"]["device_id"],
              "prekeys": {fg["prekey"]["prekey_id"]: {"pkcs8": fg["pkcs8"], "pub": fg["prekey"]["x25519_pub"]}}}
        keys = {bot.device_id: bot.bundle["ed25519_pub"]}
        env = C.encrypt_v3("react", {"conv": "c1"}, bot, recips, {"kind": "react", "emoji": "🔥"}, target="9")
        r = js("open", envelope=env, expect={"scope": "react", "conv": "c1", "target": "9"}, me=me, sender_keys=keys,
               seen_key="r")
        self.assertTrue(r["ok"], r)
        r = js("open", envelope=env, expect={"scope": "react", "conv": "c1", "target": "10"}, me=me, sender_keys=keys,
               seen_key="r")
        self.assertEqual(r["reason"], "wrong_target")

    def test_plaintext_rules_match(self):
        att = {"kind": "attachment", "type": "photo", "att_id": "A" * 22, "key": C.b64e(b"k" * 32),
               "nonce": C.b64e(b"n" * 12), "chunks": 1, "size": 1000, "mime": "image/jpeg", "name": "photo.jpg",
               "width": 10, "height": 20, "duration_ms": None, "thumb": None, "reply_to": None}
        cases = [
            ({"kind": "text", "body": "hi", "reply_to": None}, "dm"),
            ({"kind": "text", "body": "   ", "reply_to": None}, "dm"),
            ({"kind": "text", "body": "x" * 2001, "reply_to": None}, "group"),
            ({"kind": "text", "body": "hi", "reply_to": "bad id!"}, "dm"),
            ({"kind": "text", "body": "hi"}, "dm"),
            ({"kind": "poll", "question": "Where?", "options": ["a", "b"], "multi": False}, "group"),
            ({"kind": "poll", "question": "Where?", "options": ["a", "A"], "multi": False}, "group"),
            ({"kind": "poll", "question": " Where?", "options": ["a", "b"], "multi": False}, "group"),
            ({"kind": "poll", "question": "Wh  ere", "options": ["a", "b"], "multi": False}, "group"),
            ({"kind": "plan", "title": "Pizza", "place": None, "when": "2026-12-31T20:00"}, "dm"),
            ({"kind": "plan", "title": "Pizza", "place": None, "when": "2026-02-30T20:00"}, "dm"),
            ({"kind": "plan", "title": "Pizza", "place": "Here\u00a0 there", "when": None}, "dm"),
            ({"kind": "vote", "choice": [0, 2]}, "vote"),
            ({"kind": "vote", "choice": [0, 0]}, "vote"),
            ({"kind": "vote", "choice": "maybe"}, "vote"),
            ({"kind": "react", "emoji": "🔥"}, "react"),
            ({"kind": "react", "emoji": "🦄"}, "react"),
            (att, "dm"),
            (dict(att, size=0), "dm"),
            (dict(att, chunks=2), "dm"),
            (dict(att, mime="image/png"), "dm"),
            (dict(att, name="a/b.jpg"), "dm"),
            (dict(att, type="video", mime="video/mp4", width=None, height=None, duration_ms=1500), "group"),
            (dict(att, type="voice", mime="audio/mp4", width=None, height=None, duration_ms=200000), "dm"),
            (dict(att, thumb=C.b64e(b"\xff\xd8\xff\xe0" + b"x" * 10)), "dm"),
            (dict(att, type="viewonce", thumb=C.b64e(b"\xff\xd8\xff\xe0" + b"x" * 10)), "dm"),
        ]
        for plain, scope in cases:
            self.assertEqual(C.validate_plain(plain, scope), js("validate", plain=plain, scope=scope)["err"],
                             (scope, plain))

    # ---- attachments ----

    def test_js_attachment_decrypts_in_python(self):
        data = os.urandom(2 * C.ATT_CHUNK + 12345)   # three chunks
        att_id, key, nonce = C.b64e(os.urandom(16)), os.urandom(32), os.urandom(12)
        ct = C.b64d(js("att_encrypt", data=C.b64e(data), att_id=att_id, key=C.b64e(key), nonce=C.b64e(nonce))["ciphertext"])
        self.assertEqual(len(ct), C.ciphertext_size(len(data)))
        meta = {"att_id": att_id, "key": C.b64e(key), "nonce": C.b64e(nonce), "chunks": 3, "size": len(data)}

        def run(ct_bytes, m=meta):
            out = []
            size = C.ciphertext_size(m["size"])
            C.decrypt_chunks(m, lambda i: ct_bytes[slice(*C.ct_range(i, size))], lambda i, pt: out.append(pt))
            return b"".join(out)

        self.assertEqual(run(ct), data)
        for at in (3, C.ATT_CHUNK + 20, len(ct) - 1):   # a byte in each chunk
            bad = bytearray(ct)
            bad[at] ^= 1
            with self.assertRaises(C.CryptoError, msg=at):
                run(bytes(bad))
        # truncated after the 2nd chunk: chunk 1 wasn't sealed as final, so it fails
        two = ct[: 2 * (C.ATT_CHUNK + 16)]
        with self.assertRaises(C.CryptoError):
            run(two, dict(meta, chunks=2, size=2 * C.ATT_CHUNK))
        # swapped chunks, another att id
        swapped = ct[C.ATT_CHUNK + 16: 2 * (C.ATT_CHUNK + 16)] + ct[: C.ATT_CHUNK + 16] + ct[2 * (C.ATT_CHUNK + 16):]
        with self.assertRaises(C.CryptoError):
            run(swapped)
        with self.assertRaises(C.CryptoError):
            run(ct, dict(meta, att_id=C.b64e(os.urandom(16))))

    def test_python_attachment_decrypts_in_js(self):
        data = os.urandom(C.ATT_CHUNK + 777)
        att_id, key, nonce = C.b64e(os.urandom(16)), os.urandom(32), os.urandom(12)
        ct = C.encrypt_bytes(data, att_id, key, nonce)
        meta = {"att_id": att_id, "key": C.b64e(key), "nonce": C.b64e(nonce), "chunks": 2, "size": len(data)}
        r = js("att_decrypt", ciphertext=C.b64e(ct), meta=meta)
        self.assertTrue(r["ok"], r)
        self.assertEqual(C.b64d(r["data"]), data)
        bad = bytearray(ct)
        bad[len(ct) // 2] ^= 1
        self.assertFalse(js("att_decrypt", ciphertext=C.b64e(bytes(bad)), meta=meta)["ok"])
        # the final flag: a one-chunk file whose only chunk is sealed as "not final"
        one = C.encrypt_chunk(key, nonce, att_id, 0, False, b"short")
        self.assertFalse(js("att_decrypt", ciphertext=C.b64e(one),
                            meta=dict(meta, chunks=1, size=5))["ok"])
        # and the same bytes made by e2ee.js
        same = C.b64d(js("att_encrypt", data=C.b64e(data), att_id=att_id, key=C.b64e(key), nonce=C.b64e(nonce))["ciphertext"])
        self.assertEqual(same, ct)

    def test_safety_code_matches(self):
        keys = [C.generate_device(1).bundle["ed25519_pub"] for _ in range(3)]
        self.assertEqual(C.safety_code(keys), js("safety_code", keys=keys)["code"])
        self.assertEqual(C.safety_code(keys), C.safety_code(list(reversed(keys))))


class PrekeyStoreTest(unittest.TestCase):
    """prekeystore.js's rules, on disk: 7 days ahead by server time, back to
    back windows, read back before upload, deleted at window + lifetime + 2 h."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.dev = C.generate_device(now_ms())

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_top_up_and_sweep(self):
        ps = store.PrekeyStore(self.tmp)
        t = 1_800_000_000_000
        r = ps.top_up(self.dev, t)
        self.assertFalse(r["failed"])
        self.assertEqual(r["made"], 8)   # covers now + 7 days: 8 windows starting a minute early
        ups = r["upload"]
        self.assertEqual(ups[0]["not_before"], t - store.START_SLACK)
        for a, b in zip(ups, ups[1:]):
            self.assertEqual(b["not_before"], a["not_after"])   # back to back
        for pk in ups:
            self.assertTrue(C.verify_prekey(pk, self.dev.device_id, self.dev.bundle["ed25519_pub"]))
            p = ps.dir / (pk["prekey_id"] + ".pk8")
            self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600)
            self.assertTrue(C.check_prekey_pair(ps.open(pk["prekey_id"])[0], pk["x25519_pub"]))
        self.assertEqual(stat.S_IMODE(ps.dir.stat().st_mode), 0o700)
        self.assertEqual(ps.top_up(self.dev, t)["made"], 0)   # nothing more to do
        # a day later: one more window
        self.assertEqual(ps.top_up(self.dev, t + DAY)["made"], 1)
        first = ups[0]
        lifetime = 24 * 3600 * 1000
        # not yet: 26 h after its window minus a second
        self.assertEqual(ps.sweep(first["not_after"] + lifetime + store.MARGIN - 1000, lifetime), [])
        self.assertEqual(ps.sweep(first["not_after"] + lifetime + store.MARGIN, lifetime), [first["prekey_id"]])
        self.assertIsNone(ps.open(first["prekey_id"]))
        self.assertFalse((ps.dir / (first["prekey_id"] + ".pk8")).exists())
        # the lifetime comes from the server: none known, nothing deleted
        self.assertEqual(ps.sweep(t + 365 * DAY, None), [])
        # a shorter server lifetime deletes sooner
        second = ups[1]
        self.assertEqual(ps.sweep(second["not_after"] + 120_000 + store.MARGIN, 120_000), [second["prekey_id"]])

    def test_a_key_that_doesnt_read_back_is_never_uploaded(self):
        ps = store.PrekeyStore(self.tmp)
        real_get = ps.get
        calls = {"n": 0}

        def flaky(pid):
            calls["n"] += 1
            if calls["n"] == 3:
                rec, der = real_get(pid)
                return rec, der[:-1] + bytes([der[-1] ^ 1])   # a different private key on disk
            return real_get(pid)

        ps.get = flaky
        r = ps.top_up(self.dev, now_ms())
        self.assertTrue(r["failed"])
        self.assertEqual(r["made"], 2)
        self.assertEqual(len(r["upload"]), 2)    # the bad one and everything after it: never made or uploaded
        self.assertEqual(len(ps.list()), 2)

    def test_device_store_never_replaces(self):
        ds = store.DeviceStore(self.tmp / "state")
        dev = ds.create(now_ms())
        self.assertEqual(ds.load().bundle, dev.bundle)
        for name in ("device-x25519.pk8", "device-ed25519.pk8", "device.json"):
            self.assertEqual(stat.S_IMODE((ds.dir / name).stat().st_mode), 0o600)
        with self.assertRaises(RuntimeError):
            ds.create(now_ms())
        # a private key that doesn't match the public bundle is refused
        other = C.generate_device(now_ms())
        store.write_private(ds.ed_path, C.pkcs8(other.ed_priv))
        with self.assertRaises(RuntimeError):
            ds.load()


# ---- attachment metadata checks ----

def jpeg(segments: list[tuple[int, bytes]], w=640, h=480) -> bytes:
    out = b"\xff\xd8"
    for code, body in segments:
        out += bytes([0xFF, code]) + struct.pack(">H", len(body) + 2) + body
    out += b"\xff\xc0" + struct.pack(">HBHHB", 11, 8, h, w, 1) + b"\x01\x11\x00"
    out += b"\xff\xda" + struct.pack(">H", 8) + b"\x01\x01\x00\x00\x3f\x00" + b"\x12\x34" + b"\xff\xd9"
    return out


def png(extra: list[tuple[bytes, bytes]], w=3, h=2) -> bytes:
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
    out = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
    for t, d in extra:
        out += chunk(t, d)
    return out + chunk(b"IDAT", zlib.compress(b"\x00" * (w * 3 + 1) * h)) + chunk(b"IEND", b"")


def box(t: bytes, body: bytes) -> bytes:
    return struct.pack(">I", len(body) + 8) + t + body


def mp4(moov_extra: bytes = b"", top_extra: bytes = b"") -> bytes:
    mvhd = box(b"mvhd", b"\x00" * 4 + b"\x00" * 8 + struct.pack(">II", 1000, 12500) + b"\x00" * 80)
    tkhd = box(b"tkhd", b"\x00" * 4 + b"\x00" * 72 + struct.pack(">II", 1920 << 16, 1080 << 16))
    trak = box(b"trak", tkhd + box(b"mdia", box(b"hdlr", b"\x00" * 8 + b"vide" + b"\x00" * 12)))
    return box(b"ftyp", b"isom\x00\x00\x02\x00isomiso2mp41") + box(b"moov", mvhd + trak + moov_extra) + top_extra + \
        box(b"mdat", os.urandom(64))


class MediaCheckTest(unittest.TestCase):
    def check(self, data: bytes) -> media.Report:
        fd, p = tempfile.mkstemp()
        try:
            os.write(fd, data)
            os.close(fd)
            return media.analyze(p)
        finally:
            os.unlink(p)

    def test_clean_jpeg(self):
        r = self.check(jpeg([(0xE0, b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00")]))
        self.assertEqual((r.type, r.width, r.height), ("JPEG", 640, 480))
        self.assertEqual(r.found, [])
        self.assertIn("✓ no location or device metadata found", r.metadata_line())

    def test_jpeg_metadata_is_found(self):
        r = self.check(jpeg([(0xE1, b"Exif\x00\x00MM\x00*"), (0xE1, b"http://ns.adobe.com/xap/1.0/\x00<x/>"),
                             (0xED, b"Photoshop 3.0\x00"), (0xFE, b"made with a phone")]))
        line = r.metadata_line()
        self.assertTrue(line.startswith("⚠ found: "), line)
        for what in ("Exif (APP1)", "XMP (APP1)", "APP13", "COM comment"):
            self.assertIn(what, line)

    def test_png(self):
        self.assertEqual(self.check(png([])).found, [])
        r = self.check(png([(b"tEXt", b"Comment\x00hi"), (b"iTXt", b"XML:com.adobe.xmp\x00\x00\x00\x00\x00<x/>"),
                            (b"zTXt", b"Raw\x00\x00" + zlib.compress(b"x")), (b"eXIf", b"MM\x00*")]))
        self.assertEqual((r.type, r.width, r.height), ("PNG", 3, 2))
        self.assertEqual(len(r.found), 4)

    def test_mp4(self):
        r = self.check(mp4())
        self.assertEqual((r.type, r.width, r.height, r.duration_ms), ("MP4", 1920, 1080, 12500))
        self.assertEqual(r.found, [], r.found)
        loc = box(b"meta", b"\x00" * 4 + box(b"hdlr", b"\x00" * 24) +
                  box(b"keys", b"\x00" * 8 + box(b"mdta", b"com.apple.quicktime.location.ISO6709")))
        r = self.check(mp4(moov_extra=box(b"udta", box(b"\xa9xyz", b"\x00\x05\x15\xc7+37.3-122.0/")) + loc))
        joined = "; ".join(r.found)
        self.assertIn("udta box at moov/udta", joined)
        self.assertIn("©xyz box at moov/udta/©xyz", joined)
        self.assertIn("meta box at moov/meta", joined)
        self.assertIn("com.apple.quicktime.location.ISO6709", joined)
        self.assertEqual(sum("location" in f for f in r.found), 1)   # one key, reported once
        r = self.check(mp4(top_extra=box(b"udta", b"")))
        self.assertIn("udta box at the top level", "; ".join(r.found))

    def test_other_types(self):
        self.assertEqual(self.check(b"%PDF-1.7\n").type, "PDF")
        self.assertEqual(self.check(b"plain text").type, "text")
        self.assertIn("not checked", self.check(b"%PDF-1.7\n").metadata_line())


if __name__ == "__main__":
    unittest.main()
