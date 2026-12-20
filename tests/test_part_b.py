"""The "+" menu, part B: view-once photos (and the microphone policy).

Run from the repo root:  .venv/bin/python -m unittest discover -s tests -v

View once: each recipient can fetch the (encrypted, Phase E3) photo exactly
once, with a single-use token bound to them; a second fetch (same token, a
new token, HEAD, Range) fails; nobody outside a DM ever gets it; the sender
can't reopen it; the file is deleted from disk once every recipient has
opened it. Since E3 the phone checks a voice message's length and redraws
doodles; the server only sees ciphertext and its size limits
(test_e3_attachments.py).
"""

from __future__ import annotations

import shutil
import tempfile
import time
import unittest
from pathlib import Path

from e2ee_helpers import att_start, ct_size, dm_attach, g_attach, register
from tailgate import push as pushmod
from tailgate.app import create_app
from tailgate.config import Config

ORIGIN = "https://tailgate.test"
ALICE = "alice@example.com"
BOB = "bob@example.com"
MALLORY = "mallory@example.com"
ADMIN = "admin@example.com"
CAROL = "carol@example.com"   # joins the group after the photo was sent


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
        self.devs = {}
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
        if login != ADMIN:   # one encryption device per person, shared by their sockets
            if login not in self.devs:
                self.devs[login] = register(c)
            c.e2ee_dev = self.devs[login]
        return c

    def attach(self, c, login, kind="viewonce", conv=None):
        """Phase E3: upload ciphertext, then send the envelope naming it."""
        if conv:
            return dm_attach(self.http, c, login, ORIGIN, conv, kind)
        return g_attach(self.http, c, login, ORIGIN, self.gid, kind)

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
        r, att_id, ct = self.attach(alice, ALICE)
        self.assertTrue(r["ok"], r)
        msg = self.last(bob, "g_message")
        self.assertEqual(msg["kind"], "enc")
        self.assertEqual((msg["data"]["type"], msg["data"]["kind"]), ("attachment", "viewonce"))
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
        self.assertEqual(got.data, ct)   # ciphertext: Bob's phone decrypts it in memory
        self.assertEqual(got.mimetype, "application/octet-stream")
        self.assertTrue(got.headers["Content-Disposition"].startswith("attachment"))
        self.assertEqual(got.headers["X-Content-Type-Options"], "nosniff")
        self.assertIn("sandbox", got.headers["Content-Security-Policy"])
        self.assertIn("no-store", got.headers["Cache-Control"])
        self.assertNotIn("Accept-Ranges", got.headers)
        # second fetch: same token, then a new token, both refused
        self.assertEqual(self.get(BOB, url).status_code, 404)
        self.assertEqual(self.g(bob, "viewonce_open", {"id": mid})["error"], "already_opened")
        # the sender sees who opened it
        self.assertEqual(len(self.last(alice, "g_viewonce_opened")["opened"]), 1)
        # there is no other way in: /a/<id> refuses view-once attachments
        self.assertEqual(self.get(BOB, "/a/" + att_id).status_code, 404)
        self.assertEqual(self.get(MALLORY, "/a/" + att_id).status_code, 404)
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
        self.assertEqual(att_start(self.http, MALLORY, ORIGIN, {"conv": conv}, "viewonce", ct_size(9)).status_code, 404)
        r, _att, _ct = self.attach(alice, ALICE, conv=conv)
        self.assertTrue(r["ok"], r)
        mid = r["id"]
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

    def test_view_once_quiet_push(self):
        alice = self.client(ALICE)
        bob = self.client(BOB)
        bob.emit("push_subscribe", {"endpoint": "https://web.push.apple.com/QH-x", "keys": {"p256dh": "B" * 87, "auth": "A" * 22}}, callback=True)
        bob.emit("push_prefs", {"chat": True}, callback=True)
        bob.emit("visibility", {"visible": False})
        self.assertTrue(self.attach(alice, ALICE)[0]["ok"])
        end = time.time() + 5
        while not self.captured and time.time() < end:
            time.sleep(0.05)
        self.assertTrue(self.captured)
        for payload, kind in self.captured:
            self.assertEqual(kind, "chat")
            self.assertNotIn("view", payload.lower())
        # a view-once photo is a re-encoded JPEG: 25 MB at most, never empty
        self.assertEqual(att_start(self.http, ALICE, ORIGIN, {"group": self.gid}, "viewonce", 16).status_code, 400)
        self.assertEqual(att_start(self.http, ALICE, ORIGIN, {"group": self.gid}, "viewonce",
                                   ct_size(25 * 1024 * 1024 + 1)).status_code, 413)

    def test_microphone_permission(self):
        r = self.get(ALICE, "/")
        self.assertEqual(r.headers["Permissions-Policy"], "camera=(), microphone=(self), geolocation=(), payment=()")


if __name__ == "__main__":
    unittest.main()
