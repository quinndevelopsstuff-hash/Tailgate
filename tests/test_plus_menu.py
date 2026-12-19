"""The "+" menu's message types: polls, plans, dice, short fuse, attachments.

Run from the repo root:  .venv/bin/python -m unittest discover -s tests -v

Covers the server-side rules (validation, one vote per person, creator-only
close, server-made dice, clamped fuse times, metadata stripping) and, above
all, forged requests: someone who isn't in a DM can't read, vote in, answer,
close, post to or download anything from it. Pushes stay zero-content.
"""

from __future__ import annotations

import io
import json
import shutil
import tempfile
import time
import unittest
from pathlib import Path

from e2ee_helpers import envelope, rand_id, register
from tailgate import extras, push as pushmod
from tailgate.app import create_app
from tailgate.config import Config

ORIGIN = "https://tailgate.test"
ALICE = "alice@example.com"
BOB = "bob@example.com"
MALLORY = "mallory@example.com"   # allowed in, but not in Alice and Bob's DM
SECRET = "pineapple-volcano-31337"


def png_with_gps() -> bytes:
    from PIL import Image
    im = Image.new("RGB", (40, 30), (200, 80, 40))
    exif = Image.Exif()
    exif[0x8825] = {1: "N", 2: (51.0, 30.0, 0.0)}   # GPSInfo
    exif[0x010F] = "SpyCam"                           # Make
    buf = io.BytesIO()
    im.save(buf, "JPEG", exif=exif.tobytes())
    return buf.getvalue()


def bomb_png() -> bytes:
    """Tiny file, enormous pixel count: must hit Pillow's decompression-bomb guard."""
    from PIL import Image
    im = Image.new("1", (20000, 20000), 0)
    buf = io.BytesIO()
    im.save(buf, "PNG", optimize=True)
    return buf.getvalue()


class PlusMenuTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        (self.tmp / "allowlist.txt").write_text(f"{ALICE}\n{BOB}\n{MALLORY}\n")
        (self.tmp / "rules.md").write_text("# Rules\n1. Be nice.\n")
        cfg = Config()
        cfg.public_origins = [ORIGIN]
        cfg.admin_login = "admin@example.com"
        cfg.allowlist_file = self.tmp / "allowlist.txt"
        cfg.rules_file = self.tmp / "rules.md"
        cfg.data_dir = self.tmp / "data"
        cfg.upload_dir = self.tmp / "data" / "uploads"
        cfg.rate_limit_count = 50
        self.cfg = cfg
        self.app, self.sio = create_app(cfg)
        self.captured: list[tuple[str, str, str]] = []
        self.push = pushmod.LAST_INSTANCE
        self.push.send_func = lambda sub, payload, kind: self.captured.append((sub["endpoint"], payload, kind))
        self.http = self.app.test_client()
        self.make_group()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    # ---- helpers ----

    def client(self, login):
        c = self.sio.test_client(self.app, headers={"Tailscale-User-Login": login, "Origin": ORIGIN})
        self.assertTrue(c.is_connected())
        self.assertTrue(c.emit("agree_rules", {"version": self.cfg.rules_version}, callback=True)["ok"])
        return c

    def open_dm(self, a, b_name):
        users = a.emit("dm_contacts", callback=True)["users"]
        r = a.emit("dm_open", {"uid": next(u["uid"] for u in users if u["name"] == b_name)}, callback=True)
        self.assertTrue(r["ok"])
        return r["conversation"]["id"]

    def hdrs(self, login, **extra):
        return {"Tailscale-User-Login": login, "Origin": ORIGIN, "X-Tailgate": "1", **extra}

    def attach(self, login, body, name="pic.jpg", conv=None):
        h = self.hdrs(login, **{"X-Filename": name})
        if conv:
            h["X-Conv"] = conv
        else:
            h["X-Group"] = self.gid
        return self.http.post("/api/attach", data=body, headers=h)

    def make_group(self):
        """Alice owns a group; Bob has accepted her invite. Mallory is outside it."""
        alice, bob = self.client(ALICE), self.client(BOB)
        bob_uid = next(u["uid"] for u in alice.emit("dm_contacts", callback=True)["users"] if u["name"] == "bob")
        r = alice.emit("g_create", {"name": "Crew", "emoji": "", "uids": [bob_uid]}, callback=True)
        self.assertTrue(r["ok"], r)
        self.gid = r["group"]["id"]
        inv = bob.emit("g_list", callback=True)["invites"][0]["id"]
        self.assertTrue(bob.emit("g_invite_accept", {"invite": inv}, callback=True)["ok"])
        alice.disconnect()
        bob.disconnect()

    def g(self, c, event, data, callback=True):
        return c.emit("g_" + event, {**data, "group": self.gid}, callback=callback)

    @staticmethod
    def events(c, name):
        out = []
        for e in c.get_received():
            if e["name"] == name:
                a = e["args"]
                out.append(a[0] if isinstance(a, list) else a)
        return out

    def history(self):
        alice = self.client(ALICE)
        return self.g(alice, "history", {})["messages"]

    # ---- group chat ----

    def test_poll_rules(self):
        alice, bob = self.client(ALICE), self.client(BOB)
        bad = [{"type": "poll", "question": "", "options": ["a", "b"]},
               {"type": "poll", "question": "q", "options": ["a"]},
               {"type": "poll", "question": "q", "options": list("abcdefg")},
               {"type": "poll", "question": "q", "options": ["a", "a"]},
               {"type": "poll", "question": "x" * 201, "options": ["a", "b"]},
               {"type": "poll", "question": "q", "options": ["a", "y" * 81]},
               {"type": "nope"}]
        for d in bad:
            self.assertFalse(self.g(alice, "post", d, callback=True)["ok"], d)
        r = self.g(alice, "post", {"type": "poll", "question": "Pizza?", "options": ["Yes", "No", "Maybe"]}, callback=True)
        self.assertTrue(r["ok"])
        pid = r["id"]
        # single choice: a second vote replaces the first
        self.assertTrue(self.g(bob, "vote", {"id": pid, "choice": 0}, callback=True)["ok"])
        self.assertTrue(self.g(bob, "vote", {"id": pid, "choice": 2}, callback=True)["ok"])
        self.assertFalse(self.g(bob, "vote", {"id": pid, "choice": 3}, callback=True)["ok"])
        self.assertFalse(self.g(bob, "vote", {"id": pid, "choice": "0"}, callback=True)["ok"])
        votes = self.events(alice, "g_votes")[-1]["votes"]
        self.assertEqual(list(votes), ["2"])
        self.assertEqual(len(votes["2"]), 1)
        self.assertNotIn(BOB, json.dumps(votes))   # opaque ids, never logins
        # only the creator can close it; then nobody can vote
        self.assertEqual(self.g(bob, "poll_close", {"id": pid}, callback=True)["error"], "forbidden")
        self.assertTrue(self.g(alice, "poll_close", {"id": pid}, callback=True)["ok"])
        self.assertEqual(self.g(bob, "vote", {"id": pid, "choice": 1}, callback=True)["error"], "closed")
        # votes come with the history too
        msg = next(m for m in self.history() if m["id"] == pid)
        self.assertTrue(msg["data"]["closed"])
        self.assertEqual(list(msg["votes"]), ["2"])

    def test_multi_poll_and_plan(self):
        alice, bob = self.client(ALICE), self.client(BOB)
        pid = self.g(alice, "post", {"type": "poll", "question": "Days?", "options": ["Fri", "Sat"], "multi": True},
                         callback=True)["id"]
        self.g(bob, "vote", {"id": pid, "choice": 0}, callback=True)
        self.g(bob, "vote", {"id": pid, "choice": 1}, callback=True)
        self.assertEqual(sorted(self.events(alice, "g_votes")[-1]["votes"]), ["0", "1"])
        self.g(bob, "vote", {"id": pid, "choice": 0}, callback=True)   # toggles off
        self.assertEqual(sorted(self.events(alice, "g_votes")[-1]["votes"]), ["1"])

        self.assertFalse(self.g(alice, "post", {"type": "plan", "title": "Bowling", "when": "tomorrow"}, callback=True)["ok"])
        r = self.g(alice, "post", {"type": "plan", "title": "Bowling", "when": "2026-12-20T19:30", "place": "Lanes"},
                       callback=True)
        self.assertTrue(r["ok"])
        self.assertTrue(self.g(bob, "vote", {"id": r["id"], "choice": "in"}, callback=True)["ok"])
        self.assertTrue(self.g(bob, "vote", {"id": r["id"], "choice": "out"}, callback=True)["ok"])
        self.assertFalse(self.g(bob, "vote", {"id": r["id"], "choice": "yes"}, callback=True)["ok"])
        self.assertEqual(list(self.events(alice, "g_votes")[-1]["votes"]), ["out"])
        # plans and dice aren't votable as polls and vice versa
        did = self.g(alice, "post", {"type": "dice", "dice": "d6"}, callback=True)["id"]
        self.assertEqual(self.g(bob, "vote", {"id": did, "choice": 0}, callback=True)["error"], "not_votable")

    def test_dice_is_server_made(self):
        alice = self.client(ALICE)
        seen = set()
        for _ in range(40):
            r = self.g(alice, "post", {"type": "dice", "dice": "d20", "result": [20]}, callback=True)
            self.assertTrue(r["ok"])
        for m in self.events(alice, "g_message"):
            self.assertEqual(m["kind"], "dice")
            (v,) = m["data"]["result"]
            self.assertTrue(1 <= v <= 20)
            seen.add(v)
        self.assertGreater(len(seen), 3)   # not the client's "20" every time
        coin = self.g(alice, "post", {"type": "dice", "dice": "coin"}, callback=True)
        self.assertTrue(coin["ok"])
        self.assertIn(self.events(alice, "g_message")[-1]["data"]["result"][0], ("heads", "tails"))
        self.assertFalse(self.g(alice, "post", {"type": "dice", "dice": "d100"}, callback=True)["ok"])

    def test_dice_rate_limited(self):
        self.cfg.rate_limit_count = 3
        self.app, self.sio = create_app(self.cfg)
        alice = self.client(ALICE)
        results = [self.g(alice, "post", {"type": "dice", "dice": "coin"}, callback=True) for _ in range(5)]
        self.assertEqual([r.get("error") for r in results][-1], "rate_limited")

    def test_short_fuse_clamped_and_swept(self):
        alice = self.client(ALICE)
        life = self.cfg.message_lifetime_seconds
        for asked, expect in ((1, 60), (600, 600), (10 ** 9, life)):
            self.assertTrue(self.g(alice, "send", {"body": "boom", "fuse": asked}, callback=True)["ok"])
            m = self.events(alice, "g_message")[-1]
            self.assertEqual((m["expires_at"] - m["created_at"]) // 1000, expect)
            self.assertEqual(m["data"], {"fuse": expect})
        self.assertFalse(self.g(alice, "send", {"body": "x", "fuse": "soon"}, callback=True)["ok"])
        # it's deleted on time: with the floor lowered for the test, a 1 s fuse
        # is gone within a few seconds, without waiting for the regular sweep
        old = extras.FUSE_MIN_S
        extras.FUSE_MIN_S = 1
        try:
            r = self.g(alice, "send", {"body": "quick", "fuse": 1}, callback=True)
            end = time.time() + 8
            removed = []
            while time.time() < end and r["id"] not in removed:
                time.sleep(0.2)
                for e in self.events(alice, "g_removed"):
                    removed += e["ids"]
            self.assertIn(r["id"], removed)
        finally:
            extras.FUSE_MIN_S = old

    def test_non_finite_numbers_rejected(self):
        # NaN and ±Infinity are valid in Socket.IO's JSON; int() on them used to crash the handler
        alice, bob = self.client(ALICE), self.client(BOB)
        conv = self.open_dm(alice, "bob")
        bad = {"ok": False, "error": "bad_request"}
        for value in (float("inf"), float("-inf"), float("nan")):
            self.assertEqual(self.g(alice, "send", {"body": "x", "fuse": value}, callback=True), bad)
            env = envelope(conv, rand_id(), [rand_id()])
            self.assertEqual(alice.emit("dm_send", {"conv": conv, "envelope": env, "fuse": value}, callback=True), bad)
        self.assertEqual([m for m in self.events(alice, "g_message") if m["kind"] != "system"], [])        # nothing was stored or sent
        self.assertEqual(self.events(bob, "dm_message"), [])
        admin = self.client(self.cfg.admin_login)
        for value in (float("inf"), float("nan")):
            self.assertFalse(admin.emit("admin_report_delete_message", {"id": value}, callback=True)["ok"])

    def test_group_attachments(self):
        alice = self.client(ALICE)
        r = self.attach(ALICE, png_with_gps(), name="holiday.jpeg")
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        msg = self.events(alice, "g_message")[-1]
        self.assertEqual(msg["kind"], "photo")
        self.assertEqual((msg["data"]["w"], msg["data"]["h"]), (40, 30))
        got = self.http.get("/a/" + msg["data"]["att"], headers={"Tailscale-User-Login": BOB})
        self.assertEqual(got.status_code, 200)
        self.assertEqual(got.mimetype, "image/jpeg")
        self.assertNotIn(b"SpyCam", got.data)
        from PIL import Image
        with Image.open(io.BytesIO(got.data)) as im:
            self.assertEqual(len(im.getexif()), 0)
        # a non-media file: stored untouched, served only as a download
        r = self.attach(ALICE, b"<html><script>alert(1)</script>", name="page.html")
        self.assertEqual(r.status_code, 200)
        msg = self.events(alice, "g_message")[-1]
        self.assertEqual(msg["kind"], "file")
        got = self.http.get("/a/" + msg["data"]["att"], headers={"Tailscale-User-Login": BOB})
        self.assertEqual(got.data, b"<html><script>alert(1)</script>")
        self.assertIn("attachment", got.headers["Content-Disposition"])
        self.assertEqual(got.mimetype, "application/octet-stream")
        self.assertIn("sandbox", got.headers["Content-Security-Policy"])
        # counts toward the files quota
        state = alice.emit("files_state", callback=True)
        self.assertGreater(state["limits"]["files_used"], 0)
        # CSRF guard
        r = self.http.post("/api/attach", data=b"x", headers={"Tailscale-User-Login": ALICE, "Origin": ORIGIN})
        self.assertEqual(r.status_code, 403)
        # bomb
        r = self.attach(ALICE, bomb_png(), name="bomb.png")
        self.assertEqual(r.status_code, 413, r.get_data(as_text=True))

    @unittest.skipUnless(shutil.which("ffmpeg") and shutil.which("ffprobe"), "needs ffmpeg")
    def test_video_attachment_metadata_stripped(self):
        import subprocess
        src = self.tmp / "in.mp4"
        subprocess.run(["ffmpeg", "-v", "error", "-f", "lavfi", "-i", "testsrc=size=64x48:rate=10", "-t", "1",
                        "-c:v", "libx264", "-pix_fmt", "yuv420p", "-metadata", "location=+51.5000-000.1200/",
                        "-metadata", "title=" + SECRET, str(src)], check=True)
        self.assertIn(SECRET.encode(), src.read_bytes())
        alice = self.client(ALICE)
        r = self.attach(ALICE, src.read_bytes(), name="clip.mov")
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        msg = self.events(alice, "g_message")[-1]
        self.assertEqual(msg["kind"], "video")
        got = self.http.get("/a/" + msg["data"]["att"], headers={"Tailscale-User-Login": BOB})
        self.assertEqual(got.mimetype, "video/mp4")
        self.assertNotIn(SECRET.encode(), got.data)
        self.assertNotIn(b"+51.5000", got.data)
        part = self.http.get("/a/" + msg["data"]["att"], headers={"Tailscale-User-Login": BOB, "Range": "bytes=0-99"})
        self.assertEqual(part.status_code, 206)

    def test_admin_delete_removes_attachment_file(self):
        alice = self.client(ALICE)
        self.attach(ALICE, b"some bytes", name="notes.txt")
        msg = self.events(alice, "g_message")[-1]
        chat_dir = self.cfg.upload_dir / "chat"
        self.assertEqual(len(list(chat_dir.iterdir())), 1)
        bob = self.client(BOB)
        self.assertTrue(self.g(bob, "report", {"id": msg["id"]})["ok"])
        admin = self.client("admin@example.com")
        reports = admin.emit("admin_state", callback=True)["reports"]
        self.assertEqual([r["source"] for r in reports], ["group"])
        self.assertTrue(admin.emit("admin_report_delete_message", {"id": reports[0]["id"]}, callback=True)["ok"])
        end = time.time() + 5
        while time.time() < end and list(chat_dir.iterdir()):
            time.sleep(0.1)
        self.assertEqual(list(chat_dir.iterdir()), [])
        got = self.http.get("/a/" + msg["data"]["att"], headers={"Tailscale-User-Login": ALICE})
        self.assertEqual(got.status_code, 404)

    # ---- DMs: forged requests ----

    def test_dm_types_and_forged_access(self):
        alice, bob, mallory = self.client(ALICE), self.client(BOB), self.client(MALLORY)
        conv = self.open_dm(alice, "bob")
        poll = alice.emit("dm_post", {"conv": conv, "type": "poll", "question": SECRET, "options": ["a", "b"]},
                          callback=True)
        self.assertTrue(poll["ok"])
        plan = alice.emit("dm_post", {"conv": conv, "type": "plan", "title": SECRET}, callback=True)
        self.assertTrue(plan["ok"])
        dice = alice.emit("dm_post", {"conv": conv, "type": "dice", "dice": "2d6"}, callback=True)
        self.assertTrue(dice["ok"])
        a_dev, b_dev = register(alice), register(bob)   # DM text is end-to-end encrypted (Phase E1)
        env = envelope(conv, a_dev["device_id"], [a_dev["device_id"], b_dev["device_id"]])
        self.assertTrue(alice.emit("dm_send", {"conv": conv, "envelope": env, "fuse": 600}, callback=True)["ok"])
        r = self.attach(ALICE, png_with_gps(), conv=conv)
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        r = self.attach(ALICE, SECRET.encode(), name="secret.txt", conv=conv)
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))

        hist = bob.emit("dm_history", {"conv": conv}, callback=True)
        self.assertTrue(hist["ok"])
        kinds = [m["kind"] for m in hist["messages"]]
        self.assertEqual(kinds, ["poll", "plan", "dice", "enc", "photo", "file"])
        att_ids = [m["data"]["att"] for m in hist["messages"] if m["kind"] in ("photo", "file")]
        # Bob (participant) can vote, answer and download
        self.assertTrue(bob.emit("dm_vote", {"conv": conv, "id": poll["id"], "choice": 1}, callback=True)["ok"])
        self.assertTrue(bob.emit("dm_vote", {"conv": conv, "id": plan["id"], "choice": "maybe"}, callback=True)["ok"])
        for a in att_ids:
            self.assertEqual(self.http.get("/a/" + a, headers={"Tailscale-User-Login": BOB}).status_code, 200)
        self.assertEqual(bob.emit("dm_poll_close", {"conv": conv, "id": poll["id"]}, callback=True)["error"], "forbidden")

        # Mallory: allowed in the app, not in this conversation
        nf = "not_found"
        self.assertEqual(mallory.emit("dm_history", {"conv": conv}, callback=True)["error"], nf)
        self.assertEqual(mallory.emit("dm_vote", {"conv": conv, "id": poll["id"], "choice": 0}, callback=True)["error"], nf)
        self.assertEqual(mallory.emit("dm_vote", {"conv": conv, "id": plan["id"], "choice": "in"}, callback=True)["error"], nf)
        self.assertEqual(mallory.emit("dm_poll_close", {"conv": conv, "id": poll["id"]}, callback=True)["error"], nf)
        self.assertEqual(mallory.emit("dm_post", {"conv": conv, "type": "dice", "dice": "d6"}, callback=True)["error"], nf)
        self.assertEqual(mallory.emit("dm_send", {"conv": conv, "envelope": env, "fuse": 600}, callback=True)["error"], nf)
        for a in att_ids:
            for method in ("get", "head"):
                resp = getattr(self.http, method)("/a/" + a, headers={"Tailscale-User-Login": MALLORY, "Range": "bytes=0-10"})
                self.assertEqual(resp.status_code, 404)
                self.assertNotIn(SECRET.encode(), resp.data)
        r = self.attach(MALLORY, b"spam", name="x.txt", conv=conv)
        self.assertEqual(r.status_code, 404)
        # a group vote with a DM message id doesn't reach DMs either (Mallory isn't in the group: not_found)
        self.assertEqual(self.g(mallory, "vote", {"id": poll["id"], "choice": 0})["error"], "not_found")
        # and nothing from the DM was ever sent to Mallory's socket
        everything = json.dumps([e.get("args") for e in mallory.get_received()])
        self.assertNotIn(SECRET, everything)
        self.assertNotIn(conv, everything)
        # also not after the votes: Alice sees them, Mallory doesn't
        self.assertTrue(self.events(alice, "dm_votes"))

    def test_blocked_dm_refuses_attachments(self):
        alice, bob = self.client(ALICE), self.client(BOB)
        conv = self.open_dm(alice, "bob")
        alice_uid = next(u["uid"] for u in bob.emit("dm_contacts", callback=True)["users"] if u["name"] == "alice")
        self.assertTrue(bob.emit("dm_block", {"uid": alice_uid}, callback=True)["ok"])
        self.assertEqual(self.attach(ALICE, b"hi", name="a.txt", conv=conv).status_code, 403)
        self.assertEqual(alice.emit("dm_post", {"conv": conv, "type": "dice", "dice": "d6"}, callback=True)["error"],
                         "cant_message")
        self.assertEqual(list((self.cfg.upload_dir / "chat").iterdir()), [])

    # ---- pushes stay zero-content ----

    def test_pushes_for_new_types_carry_no_content(self):
        alice, bob = self.client(ALICE), self.client(BOB)
        endpoint = "https://web.push.apple.com/QH-test"
        bob.emit("push_subscribe", {"endpoint": endpoint, "keys": {"p256dh": "B" * 87, "auth": "A" * 22}}, callback=True)
        bob.emit("push_prefs", {"chat": True}, callback=True)
        bob.emit("visibility", {"visible": False})
        conv = self.open_dm(alice, "bob")
        self.g(alice, "post", {"type": "poll", "question": SECRET, "options": ["a", "b"]}, callback=True)
        alice.emit("dm_post", {"conv": conv, "type": "plan", "title": SECRET, "place": SECRET}, callback=True)
        end = time.time() + 5
        while len(self.captured) < 2 and time.time() < end:
            time.sleep(0.05)
        time.sleep(1.2)   # collapse window
        self.assertEqual(self.attach(ALICE, SECRET.encode(), name=SECRET + ".txt", conv=conv).status_code, 200)
        time.sleep(1.0)
        self.assertGreaterEqual(len(self.captured), 2)
        for _ep, payload, kind in self.captured:
            self.assertIn(kind, ("chat", "dm"))
            self.assertNotIn(SECRET, payload)
            self.assertNotIn(conv, payload)
            data = json.loads(payload)
            self.assertEqual(data["body"], pushmod.PAYLOADS[kind]["body"])


if __name__ == "__main__":
    unittest.main()
