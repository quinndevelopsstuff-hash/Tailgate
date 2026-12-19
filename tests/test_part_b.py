"""The "+" menu, part B: view-once photos, voice messages, doodles.

Run from the repo root:  .venv/bin/python -m unittest discover -s tests -v

View once: each recipient can fetch the photo exactly once, with a
single-use token bound to them; a second fetch (same token, a new token,
HEAD, Range) fails; nobody outside a DM ever gets it; the sender can't
reopen it; the file is deleted from disk once every recipient has opened it.
Voice: over 2 minutes is rejected, metadata is stripped. Doodles: re-encoded,
and a decompression bomb is rejected.
"""

from __future__ import annotations

import io
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from tailgate import push as pushmod
from tailgate.app import create_app
from tailgate.config import Config

ORIGIN = "https://tailgate.test"
ALICE = "alice@example.com"
BOB = "bob@example.com"
MALLORY = "mallory@example.com"
ADMIN = "admin@example.com"
CAROL = "carol@example.com"   # joins the group after the photo was sent
SECRET = "kumquat-lighthouse-4471"
HAVE_FF = bool(shutil.which("ffmpeg") and shutil.which("ffprobe"))


def jpeg_with_gps() -> bytes:
    from PIL import Image
    im = Image.new("RGB", (40, 30), (90, 160, 220))
    exif = Image.Exif()
    exif[0x8825] = {1: "N", 2: (51.0, 30.0, 0.0)}
    exif[0x010F] = SECRET
    buf = io.BytesIO()
    im.save(buf, "JPEG", exif=exif.tobytes())
    return buf.getvalue()


def png(w=300, h=200) -> bytes:
    from PIL import Image
    buf = io.BytesIO()
    Image.new("RGBA", (w, h), (255, 0, 0, 255)).save(buf, "PNG")
    return buf.getvalue()


def bomb_png() -> bytes:
    from PIL import Image
    buf = io.BytesIO()
    Image.new("1", (20000, 20000), 0).save(buf, "PNG", optimize=True)
    return buf.getvalue()


class PartBTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        (self.tmp / "allowlist.txt").write_text(f"{ALICE}\n{BOB}\n{MALLORY}\n{CAROL}\n")
        (self.tmp / "rules.md").write_text("# Rules\n1. Be nice.\n")
        cfg = Config()
        cfg.public_origins = [ORIGIN]
        cfg.admin_login = ADMIN
        cfg.allowlist_file = self.tmp / "allowlist.txt"
        cfg.rules_file = self.tmp / "rules.md"
        cfg.data_dir = self.tmp / "data"
        cfg.upload_dir = self.tmp / "data" / "uploads"
        cfg.rate_limit_count = 50
        self.cfg = cfg
        self.app, self.sio = create_app(cfg)
        self.captured = []
        pushmod.LAST_INSTANCE.send_func = lambda sub, payload, kind: self.captured.append((payload, kind))
        self.http = self.app.test_client()
        self.chat_dir = cfg.upload_dir / "chat"
        self.gid = self.make_group(BOB, MALLORY)

    def uid_of(self, c, name):
        return next(u["uid"] for u in c.emit("dm_contacts", callback=True)["users"] if u["name"] == name)

    def make_group(self, *members):
        """Alice's group; each of `members` has accepted. The admin is not a member."""
        alice = self.client(ALICE)
        r = alice.emit("g_create", {"name": "Crew", "uids": [self.uid_of(alice, m.split("@")[0]) for m in members]},
                       callback=True)
        self.assertTrue(r["ok"], r)
        for m in members:
            self.join(m)
        alice.disconnect()
        return r["group"]["id"]

    def join(self, login):
        c = self.client(login)
        inv = c.emit("g_list", callback=True)["invites"][0]["id"]
        self.assertTrue(c.emit("g_invite_accept", {"invite": inv}, callback=True)["ok"])
        c.disconnect()

    def g(self, c, event, data):
        return c.emit("g_" + event, {**data, "group": self.gid}, callback=True)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def client(self, login):
        c = self.sio.test_client(self.app, headers={"Tailscale-User-Login": login, "Origin": ORIGIN})
        self.assertTrue(c.is_connected())
        self.assertTrue(c.emit("agree_rules", {"version": self.cfg.rules_version}, callback=True)["ok"])
        return c

    def attach(self, login, body, kind=None, conv=None, name="x"):
        h = {"Tailscale-User-Login": login, "Origin": ORIGIN, "X-Tailgate": "1", "X-Filename": name}
        if kind:
            h["X-Kind"] = kind
        if conv:
            h["X-Conv"] = conv
        else:
            h["X-Group"] = self.gid
        return self.http.post("/api/attach", data=body, headers=h)

    def get(self, login, url, **headers):
        return self.http.get(url, headers={"Tailscale-User-Login": login, **headers})

    @staticmethod
    def last(c, name):
        out = [e["args"][0] if isinstance(e["args"], list) else e["args"] for e in c.get_received() if e["name"] == name]
        return out[-1] if out else None

    def files_on_disk(self):
        return list(self.chat_dir.iterdir()) if self.chat_dir.exists() else []

    # ---- view once ----

    def test_view_once_group(self):
        alice, bob, mallory, admin = (self.client(x) for x in (ALICE, BOB, MALLORY, ADMIN))
        r = self.attach(ALICE, jpeg_with_gps(), kind="viewonce", name="beach.jpg")
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        msg = self.last(bob, "g_message")
        self.assertEqual(msg["kind"], "viewonce")
        self.assertEqual(msg["data"], {"type": "viewonce"})   # no id, size, name or preview
        self.assertNotIn("beach", str(msg))
        self.assertEqual(msg["opened"], [])
        self.assertEqual(len(self.files_on_disk()), 1)
        mid = msg["id"]
        # Carol joins after it was sent: she isn't one of its recipients
        alice.emit("g_invite", {"group": self.gid, "uids": [self.uid_of(alice, "carol")]}, callback=True)
        self.join(CAROL)
        carol = self.client(CAROL)
        self.assertEqual(self.g(carol, "viewonce_open", {"id": mid})["error"], "not_found")
        # the server admin isn't a member: same answer as for a group that doesn't exist
        self.assertEqual(self.g(admin, "viewonce_open", {"id": mid})["error"], "not_found")
        # the sender can't open their own
        self.assertEqual(self.g(alice, "viewonce_open", {"id": mid})["error"], "own_viewonce")
        # Bob: HEAD and Range don't consume or reveal anything; the GET works once
        url = self.g(bob, "viewonce_open", {"id": mid})["url"]
        self.assertEqual(self.http.head(url, headers={"Tailscale-User-Login": BOB}).status_code, 404)
        self.assertEqual(self.get(BOB, url, Range="bytes=0-100").status_code, 404)
        self.assertEqual(self.get(MALLORY, url).status_code, 404)   # bound to Bob (and now burned)
        url = self.g(bob, "viewonce_open", {"id": mid})["url"]
        got = self.get(BOB, url)
        self.assertEqual(got.status_code, 200)
        self.assertEqual(got.mimetype, "image/jpeg")
        self.assertIn("no-store", got.headers["Cache-Control"])
        self.assertNotIn("Accept-Ranges", got.headers)
        self.assertNotIn(SECRET.encode(), got.data)   # EXIF gone
        # second fetch: same token, then a new token, both refused
        self.assertEqual(self.get(BOB, url).status_code, 404)
        self.assertEqual(self.g(bob, "viewonce_open", {"id": mid})["error"], "already_opened")
        # the sender sees who opened it
        self.assertEqual(len(self.last(alice, "g_viewonce_opened")["opened"]), 1)
        # there is no other way in: /a/<id> refuses view-once attachments
        from tailgate.db import Database
        att = Database(self.cfg.db_path).attachment_for_message("g:" + self.gid, mid)
        self.assertEqual(self.get(BOB, "/a/" + att["id"]).status_code, 404)
        self.assertEqual(self.get(MALLORY, "/a/" + att["id"]).status_code, 404)
        # still on disk until every recipient (Bob, Mallory) has opened it, then gone
        self.assertEqual(len(self.files_on_disk()), 1)
        u = self.g(mallory, "viewonce_open", {"id": mid})["url"]
        self.assertEqual(self.get(MALLORY, u).status_code, 200)
        self.assertEqual(self.files_on_disk(), [])
        self.assertEqual(len(self.last(alice, "g_viewonce_opened")["opened"]), 2)
        # and the bubble is still there for history, with "opened by"
        msgs = self.g(self.client(ALICE), "history", {})["messages"]
        self.assertEqual(len(next(m for m in msgs if m["id"] == mid)["opened"]), 2)

    def test_view_once_dm(self):
        alice, bob, mallory = (self.client(x) for x in (ALICE, BOB, MALLORY))
        users = alice.emit("dm_contacts", callback=True)["users"]
        conv = alice.emit("dm_open", {"uid": next(u["uid"] for u in users if u["name"] == "bob")}, callback=True)["conversation"]["id"]
        self.assertEqual(self.attach(MALLORY, jpeg_with_gps(), kind="viewonce", conv=conv).status_code, 404)
        r = self.attach(ALICE, jpeg_with_gps(), kind="viewonce", conv=conv)
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        mid = r.get_json()["id"]
        # Mallory: no token, ever
        self.assertEqual(mallory.emit("dm_viewonce_open", {"conv": conv, "id": mid}, callback=True)["error"], "not_found")
        self.assertEqual(mallory.emit("viewonce_open", {"id": 1}, callback=True)["error"], "gone")
        # Bob's token is useless to Mallory
        url = bob.emit("dm_viewonce_open", {"conv": conv, "id": mid}, callback=True)["url"]
        self.assertEqual(self.get(MALLORY, url).status_code, 404)
        url = bob.emit("dm_viewonce_open", {"conv": conv, "id": mid}, callback=True)["url"]
        self.assertEqual(self.get(BOB, url).status_code, 200)
        self.assertEqual(self.get(BOB, url).status_code, 404)
        self.assertEqual(bob.emit("dm_viewonce_open", {"conv": conv, "id": mid}, callback=True)["error"], "already_opened")
        self.assertEqual(alice.emit("dm_viewonce_open", {"conv": conv, "id": mid}, callback=True)["error"], "own_viewonce")
        # Bob was the only recipient: the file is gone
        self.assertEqual(self.files_on_disk(), [])
        self.assertEqual(len(self.last(alice, "dm_viewonce_opened")["opened"]), 1)
        self.assertNotIn("dm_viewonce_opened", [e["name"] for e in mallory.get_received()])

    def test_view_once_photos_only_and_quiet_push(self):
        self.client(ALICE)
        bob = self.client(BOB)
        bob.emit("push_subscribe", {"endpoint": "https://web.push.apple.com/QH-x", "keys": {"p256dh": "B" * 87, "auth": "A" * 22}}, callback=True)
        bob.emit("push_prefs", {"chat": True}, callback=True)
        bob.emit("visibility", {"visible": False})
        self.assertEqual(self.attach(ALICE, b"%PDF-1.4 hello", kind="viewonce").status_code, 415)
        self.assertEqual(self.attach(ALICE, jpeg_with_gps(), kind="viewonce", name=SECRET + ".jpg").status_code, 200)
        end = time.time() + 5
        while not self.captured and time.time() < end:
            time.sleep(0.05)
        self.assertTrue(self.captured)
        for payload, kind in self.captured:
            self.assertEqual(kind, "chat")
            self.assertNotIn(SECRET, payload)
            self.assertNotIn("view", payload.lower())
        self.assertEqual(self.attach(ALICE, b"x", kind="bogus").status_code, 400)

    # ---- voice ----

    def ff(self, *args):
        subprocess.run(["ffmpeg", "-v", "error", "-y", *args], check=True)

    @unittest.skipUnless(HAVE_FF, "needs ffmpeg")
    def test_voice(self):
        alice = self.client(ALICE)
        ok = self.tmp / "ok.m4a"
        self.ff("-f", "lavfi", "-i", "sine=frequency=440:duration=5", "-c:a", "aac", "-b:a", "32k",
                "-metadata", "title=" + SECRET, "-metadata", "location=+51.5-000.1/", str(ok))
        r = self.attach(ALICE, ok.read_bytes(), kind="voice")
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        m = self.last(alice, "g_message")
        self.assertEqual(m["kind"], "voice")
        self.assertTrue(4500 <= m["data"]["duration_ms"] <= 5500, m["data"])
        self.assertEqual(m["body"], "\U0001F3A4 Voice message (0:05)")
        got = self.get(BOB, "/a/" + m["data"]["att"])
        self.assertEqual(got.mimetype, "audio/mp4")
        self.assertNotIn(SECRET.encode(), got.data)
        # Chrome-style WebM with no duration in it: measured after the remux
        webm = self.tmp / "chrome.webm"
        with open(webm, "wb") as f:
            subprocess.run(["ffmpeg", "-v", "error", "-f", "lavfi", "-i", "sine=duration=3", "-c:a", "libopus",
                            "-f", "webm", "pipe:1"], stdout=f, check=True)
        r = self.attach(ALICE, webm.read_bytes(), kind="voice")
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertEqual(self.last(alice, "g_message")["data"]["name"], "voice.webm")
        # over 2 minutes: rejected, whether the length is in the file or not
        long = self.tmp / "long.m4a"
        self.ff("-f", "lavfi", "-i", "sine=duration=130", "-c:a", "aac", "-b:a", "16k", str(long))
        r = self.attach(ALICE, long.read_bytes(), kind="voice")
        self.assertEqual(r.status_code, 422, r.get_data(as_text=True))
        self.assertEqual(r.get_json()["error"], "voice_too_long")
        longwebm = self.tmp / "long.webm"
        with open(longwebm, "wb") as f:
            subprocess.run(["ffmpeg", "-v", "error", "-f", "lavfi", "-i", "sine=duration=130", "-c:a", "libopus",
                            "-b:a", "12k", "-f", "webm", "pipe:1"], stdout=f, check=True)
        r = self.attach(ALICE, longwebm.read_bytes(), kind="voice")
        self.assertEqual(r.status_code, 422, r.get_data(as_text=True))
        # not audio, and too big
        self.assertEqual(self.attach(ALICE, png(), kind="voice").status_code, 415)
        self.assertEqual(self.attach(ALICE, b"\0" * (10 * 1024 * 1024 + 1), kind="voice").status_code, 413)
        # nothing left behind by the refused ones; both good ones count toward the files quota
        self.assertEqual(len(self.files_on_disk()), 2)
        self.assertGreater(alice.emit("files_state", callback=True)["limits"]["files_used"], 0)

    def test_microphone_permission(self):
        r = self.get(ALICE, "/")
        self.assertEqual(r.headers["Permissions-Policy"], "camera=(), microphone=(self), geolocation=(), payment=()")

    # ---- doodle ----

    def test_doodle(self):
        alice = self.client(ALICE)
        r = self.attach(ALICE, png(), kind="doodle")
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        m = self.last(alice, "g_message")
        self.assertEqual((m["kind"], m["data"]["w"], m["data"]["h"]), ("doodle", 300, 200))
        got = self.get(BOB, "/a/" + m["data"]["att"])
        self.assertEqual((got.status_code, got.mimetype), (200, "image/png"))
        self.assertEqual(got.headers["Content-Disposition"], "inline")
        # a decompression bomb, an oversized canvas, a non-PNG, and a too-big body
        r = self.attach(ALICE, bomb_png(), kind="doodle")
        self.assertEqual(r.status_code, 413, r.get_data(as_text=True))
        self.assertEqual(self.attach(ALICE, png(2049, 10), kind="doodle").status_code, 413)
        self.assertEqual(self.attach(ALICE, jpeg_with_gps(), kind="doodle").status_code, 415)
        self.assertEqual(self.attach(ALICE, b"\x89PNG" + b"\0" * (4 * 1024 * 1024), kind="doodle").status_code, 413)
        self.assertEqual(len(self.files_on_disk()), 1)


if __name__ == "__main__":
    unittest.main()
