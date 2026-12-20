"""Phase E3: end-to-end encrypted chat attachments, the server's side.

Run from the repo root:  .venv/bin/python -m unittest discover -s tests -v

The server only ever holds ciphertext. These tests cover the upload
protocol (start, chunks, finish: owner only, members only, every chunk in
range and exactly the right size, nothing extra or missing, quotas checked
at start), claiming an upload with g_send / dm_send (the sender's own,
finished, for this same chat, once), unfinished uploads being swept, the
ciphertext never being served inline, reports carrying the reporter's key
for ONE attachment (deleted with the report), and the migration that wipes
the old plaintext attachments. The chunk format itself is tested in
tests/js/e3_attach.test.js; view once is in test_part_b.py.
"""

from __future__ import annotations

import json
import shutil
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path

from e2ee_helpers import (ATT_CT_CHUNK, att_finish, att_put, att_start, ct_chunks, ct_size, dm_attach, dm_enc,
                          encrypt_attachment, g_attach, g_send, register, upload)
from tailgate import push as pushmod
from tailgate.app import create_app
from tailgate.config import Config

ORIGIN = "https://tailgate.test"
ALICE = "alice@example.com"
BOB = "bob@example.com"
MALLORY = "mallory@example.com"   # on Orbit, in neither the group nor the DM
ADMIN = "admin@example.com"
SECRET = "marmalade-zeppelin-80211"
MB = 1024 * 1024


class E3AttachmentTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        (self.tmp / "allowlist.txt").write_text(f"{ALICE}\n{BOB}\n{MALLORY}\n")
        (self.tmp / "rules.md").write_text("# Rules\n1. Be nice.\n")
        cfg = Config()
        cfg.public_origins = [ORIGIN]
        cfg.admin_login = ADMIN
        cfg.allowlist_file = self.tmp / "allowlist.txt"
        cfg.rules_file = self.tmp / "rules.md"
        cfg.data_dir = self.tmp / "data"
        cfg.upload_dir = self.tmp / "data" / "uploads"
        cfg.rate_limit_count = 200
        self.cfg = cfg
        self.start_app()
        self.devs: dict[str, dict] = {}
        self.alice, self.bob, self.mallory = (self.client(x) for x in (ALICE, BOB, MALLORY))
        bob_uid = self.uid(self.alice, "bob")
        r = self.alice.emit("g_create", {"name": "Crew", "emoji": "", "uids": [bob_uid]}, callback=True)
        self.gid = r["group"]["id"]
        inv = self.bob.emit("g_list", callback=True)["invites"][0]["id"]
        self.assertTrue(self.bob.emit("g_invite_accept", {"invite": inv}, callback=True)["ok"])
        self.conv = self.alice.emit("dm_open", {"uid": bob_uid}, callback=True)["conversation"]["id"]
        for c in (self.alice, self.bob, self.mallory):
            c.get_received()

    def start_app(self):
        self.app, self.sio = create_app(self.cfg)
        self.captured = []
        pushmod.LAST_INSTANCE.send_func = lambda sub, payload, kind: self.captured.append((payload, kind))
        self.http = self.app.test_client()
        self.chat_dir = self.cfg.upload_dir / "chat"

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    # ---- helpers ----

    def client(self, login):
        c = self.sio.test_client(self.app, headers={"Tailscale-User-Login": login, "Origin": ORIGIN})
        self.assertTrue(c.is_connected())
        self.assertTrue(c.emit("agree_rules", {"version": self.cfg.rules_version}, callback=True)["ok"])
        if login not in self.devs and login != ADMIN:
            self.devs[login] = register(c)
        c.e2ee_dev = self.devs.get(login)
        c.get_received()
        return c

    @staticmethod
    def uid(c, name):
        return next(u["uid"] for u in c.emit("dm_contacts", callback=True)["users"] if u["name"] == name)

    def start(self, login=ALICE, where=None, kind="file", size=None):
        return att_start(self.http, login, ORIGIN, where or {"group": self.gid}, kind,
                         size if size is not None else ct_size(100))

    def get(self, login, url, **headers):
        return self.http.get(url, headers={"Tailscale-User-Login": login, **headers})

    def raw_db(self):
        c = sqlite3.connect(self.cfg.db_path, timeout=5)
        c.row_factory = sqlite3.Row
        return c

    def files(self, sub="chat"):
        d = self.cfg.upload_dir / sub
        return sorted(p.name for p in d.iterdir()) if d.exists() else []

    def wait(self, cond, timeout=8.0):
        end = time.time() + timeout
        while time.time() < end:
            if cond():
                return True
            time.sleep(0.05)
        return cond()

    def sweep_now(self):
        self.app.extensions["tailgate.wake_sweeper"]()

    # ---- 1. start / chunk / finish: owner only, members only ----

    def test_only_members_can_start_and_only_the_owner_can_continue(self):
        # Mallory isn't in the group or the DM; the admin isn't either: "not found"
        self.client(ADMIN)
        for login in (MALLORY, ADMIN):
            for where in ({"group": self.gid}, {"conv": self.conv}, {"group": "A" * 24}):
                self.assertEqual(self.start(login, where).status_code, 404, (login, where))
        self.assertEqual(self.files(), [])
        # no X-Tailgate header, or a foreign Origin: refused before anything else
        r = self.http.post("/api/attach/start", json={"group": self.gid, "kind": "file", "total_ciphertext_size": 116},
                           headers={"Tailscale-User-Login": ALICE, "Origin": ORIGIN})
        self.assertEqual(r.status_code, 403)
        r = self.http.post("/api/attach/start", json={"group": self.gid, "kind": "file", "total_ciphertext_size": 116},
                           headers={"Tailscale-User-Login": ALICE, "Origin": "https://evil.test", "X-Tailgate": "1"})
        self.assertEqual(r.status_code, 403)
        # Alice's upload: Bob (a member of the same group) still can't touch it
        r = self.start()
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        att = r.get_json()["att"]
        self.assertEqual(r.get_json()["chunks"], 1)
        body = b"\1" * ct_size(100)
        for login in (BOB, MALLORY):
            self.assertEqual(att_put(self.http, login, ORIGIN, att, 0, body).status_code, 404)
            self.assertEqual(att_finish(self.http, login, ORIGIN, att).status_code, 404)
        self.assertEqual(att_put(self.http, ALICE, ORIGIN, att, 0, body).status_code, 200)
        self.assertEqual(att_finish(self.http, BOB, ORIGIN, att).status_code, 404)
        self.assertEqual(att_finish(self.http, ALICE, ORIGIN, att).status_code, 200)
        # a raw body only: multipart / form posts aren't how chunks arrive
        r = self.http.put(f"/api/attach/{att}/0", data={"f": "x"},
                          headers={"Tailscale-User-Login": ALICE, "Origin": ORIGIN, "X-Tailgate": "1"})
        self.assertNotEqual(r.status_code, 200)
        # a blocked DM refuses uploads before any bytes arrive
        self.assertTrue(self.bob.emit("dm_block", {"uid": self.uid(self.bob, "alice")}, callback=True)["ok"])
        self.assertEqual(self.start(ALICE, {"conv": self.conv}).status_code, 403)

    def test_chunks_must_be_in_range_exactly_sized_and_all_present(self):
        size = ct_size(2 * MB + 5)   # three chunks: 1 MiB+16, 1 MiB+16, 21 bytes
        r = self.start(size=size)
        self.assertEqual(r.get_json()["chunks"], 3)
        att = r.get_json()["att"]
        parts = ct_chunks(b"\7" * size)
        self.assertEqual([len(p) for p in parts], [ATT_CT_CHUNK, ATT_CT_CHUNK, 21])
        put = lambda i, b: att_put(self.http, ALICE, ORIGIN, att, i, b).status_code
        self.assertEqual(put(3, parts[2]), 400)               # past the end: an extra chunk
        self.assertEqual(put(-1, parts[2]), 404)              # not even a route
        self.assertEqual(put(0, parts[0] + b"x"), 400)        # oversized
        self.assertEqual(put(0, parts[0][:-1]), 400)          # short
        self.assertEqual(put(2, parts[0]), 400)               # the last chunk is exactly 21 bytes
        self.assertEqual(put(0, parts[0]), 200)
        self.assertEqual(put(0, parts[0]), 200)               # a retry is fine
        self.assertEqual(put(2, parts[2]), 200)
        r = att_finish(self.http, ALICE, ORIGIN, att)          # chunk 1 is missing
        self.assertEqual((r.status_code, r.get_json()["error"]), (400, "incomplete"))
        self.assertEqual(put(1, parts[1]), 200)
        self.assertEqual(att_finish(self.http, ALICE, ORIGIN, att).status_code, 200)
        self.assertEqual(put(1, parts[1]), 409)               # nothing after finish
        self.assertEqual(att_finish(self.http, ALICE, ORIGIN, att).status_code, 200)   # idempotent
        # sizes that no plaintext could produce
        for bad in (0, 15, ATT_CT_CHUNK + 5, -1, "116", True):
            self.assertEqual(self.start(size=bad).status_code, 400, bad)
        self.assertEqual(self.start(kind="photo", size=16).status_code, 400)   # only a file may be empty
        self.assertEqual(self.start(size=16).status_code, 200)
        self.assertEqual(self.start(kind="sticker").status_code, 400)

    # ---- 2. quotas, at start and on the total ----

    def test_quotas_checked_at_start(self):
        r = self.start(kind="voice", size=ct_size(10 * MB + 1))
        self.assertEqual((r.status_code, r.get_json()["error"]), (413, "too_big"))
        self.assertEqual(self.start(kind="doodle", size=ct_size(4 * MB + 1)).status_code, 413)
        self.assertEqual(self.start(kind="photo", size=ct_size(25 * MB + 1)).status_code, 413)
        self.assertEqual(self.start(kind="file", size=ct_size(self.cfg.max_file_bytes + 1)).status_code, 413)
        self.assertEqual(self.files(), [])   # nothing reserved on disk by a refusal
        # the per-person total: what's sent, plus uploads in progress
        self.cfg.file_quota_bytes = 3 * MB
        a = self.start(size=ct_size(2 * MB))
        self.assertEqual(a.status_code, 200)
        r = self.start(size=ct_size(MB + 1))
        self.assertEqual((r.status_code, r.get_json()["error"]), (413, "quota"))
        self.assertEqual(self.start(BOB, size=ct_size(MB + 1)).status_code, 200)   # Bob has his own
        # a sent attachment still counts
        self.cfg.file_quota_bytes = 1536 * MB
        r, _att, _ = g_attach(self.http, self.alice, ALICE, ORIGIN, self.gid, plain=500 * 1024)
        self.assertTrue(r["ok"])
        used = self.alice.emit("files_state", callback=True)["limits"]["files_used"]
        self.assertGreaterEqual(used, ct_size(2 * MB) + ct_size(500 * 1024))
        # at most 8 uploads in flight per person
        self.cfg.file_quota_bytes = 1536 * MB
        codes = [self.start().status_code for _ in range(8)]
        self.assertEqual(codes, [200] * 7 + [429])   # the first one is still in flight: 8 in all

    # ---- 3. claiming: the sender's, finished, this chat, once ----

    def test_an_upload_is_claimed_once_by_its_owner_in_its_own_chat(self):
        att, _ = upload(self.http, ALICE, ORIGIN, {"group": self.gid})
        # not someone else's
        self.assertEqual(g_send(self.bob, self.gid, att=att)["error"], "bad_attachment")
        # not moved to another chat (the DM), not a bogus id
        self.assertEqual(dm_enc(self.alice, self.conv, att=att)["error"], "bad_attachment")
        self.assertEqual(g_send(self.alice, self.gid, att="x" * 22)["error"], "bad_attachment")
        self.assertEqual(g_send(self.alice, self.gid, att=["x"])["error"], "bad_attachment")
        # no envelope, or plaintext: refused, and the upload is still there to retry
        self.assertEqual(self.alice.emit("g_send", {"group": self.gid, "att": att}, callback=True)["error"],
                         "bad_envelope")
        self.assertEqual(self.alice.emit("g_send", {"group": self.gid, "att": att, "body": "x"}, callback=True)["error"],
                         "encryption_required")
        r = g_send(self.alice, self.gid, att=att)
        self.assertTrue(r["ok"], r)
        msg = [e["args"][0] for e in self.bob.get_received() if e["name"] == "g_message"][-1]
        self.assertEqual(msg["kind"], "enc")
        # all the server knows: kind, id, ciphertext size, chunk count
        self.assertEqual(msg["data"], {"type": "attachment", "kind": "file", "att": att, "size": ct_size(100),
                                       "chunks": 1})
        self.assertEqual(msg["body"], "")
        # sent: can't be attached again, here or anywhere
        self.assertEqual(g_send(self.alice, self.gid, att=att)["error"], "bad_attachment")
        self.assertEqual(dm_enc(self.alice, self.conv, att=att)["error"], "bad_attachment")
        # unfinished: not yet
        pend = self.start().get_json()["att"]
        self.assertEqual(g_send(self.alice, self.gid, att=pend)["error"], "not_finished")
        # a DM upload works in its DM; v1 envelopes are for E1 text only
        r, datt, _ = dm_attach(self.http, self.alice, ALICE, ORIGIN, self.conv, kind="voice")
        self.assertTrue(r["ok"], r)
        hist = self.bob.emit("dm_history", {"conv": self.conv}, callback=True)["messages"]
        self.assertEqual(hist[-1]["data"]["kind"], "voice")
        self.assertEqual(hist[-1]["data"]["att"], datt)

    def test_racing_claims_attach_it_once(self):
        att, _ = upload(self.http, ALICE, ORIGIN, {"group": self.gid})
        from tailgate.db import AttachmentClaimError, Database
        db = Database(self.cfg.db_path)
        db.g_add_message(self.gid, ALICE, "", 3600, kind="enc", attachment={"id": att, "claim": True})
        with self.assertRaises(AttachmentClaimError):
            db.g_add_message(self.gid, ALICE, "", 3600, kind="enc", attachment={"id": att, "claim": True})
        n = self.raw_db().execute("SELECT COUNT(*) FROM g_messages WHERE kind = 'enc'").fetchone()[0]
        self.assertEqual(n, 1)   # the failed claim rolled its message back

    # ---- 4. unfinished uploads are swept after an hour ----

    def test_unfinished_and_unsent_uploads_are_swept(self):
        pend = self.start().get_json()["att"]
        done, _ = upload(self.http, ALICE, ORIGIN, {"group": self.gid})   # finished, never sent
        fresh = self.start().get_json()["att"]
        r, sent, _ = g_attach(self.http, self.alice, ALICE, ORIGIN, self.gid)
        self.assertEqual(len(self.files()), 4)
        raw = self.raw_db()
        old = int(time.time() * 1000) - 3601 * 1000
        raw.execute("UPDATE att_uploads SET created_at = ? WHERE id IN (?, ?)", (old, pend, done))
        raw.commit()
        self.sweep_now()
        self.assertTrue(self.wait(lambda: len(self.files()) == 2), self.files())
        left = {r[0] for r in raw.execute("SELECT id FROM att_uploads")}
        self.assertEqual(left, {fresh})
        self.assertEqual(self.get(BOB, "/a/" + sent).status_code, 200)   # sent ones are untouched
        self.assertEqual(att_put(self.http, ALICE, ORIGIN, pend, 0, b"x" * ct_size(100)).status_code, 404)

    # ---- 5. served as ciphertext only, never inline ----

    def test_ciphertext_is_never_served_inline(self):
        r, att, ct = g_attach(self.http, self.alice, ALICE, ORIGIN, self.gid, kind="photo", plain=MB + 100)
        got = self.get(BOB, "/a/" + att)
        self.assertEqual(got.status_code, 200)
        self.assertEqual(got.data, ct)
        self.assertEqual(got.mimetype, "application/octet-stream")
        self.assertTrue(got.headers["Content-Disposition"].startswith("attachment"))
        self.assertEqual(got.headers["X-Content-Type-Options"], "nosniff")
        self.assertIn("sandbox", got.headers["Content-Security-Policy"])
        self.assertIn("default-src 'none'", got.headers["Content-Security-Policy"])
        # Range on chunk boundaries (how the phone fetches)
        part = self.get(BOB, "/a/" + att, Range=f"bytes={ATT_CT_CHUNK}-{len(ct) - 1}")
        self.assertEqual(part.status_code, 206)
        self.assertEqual(part.data, ct[ATT_CT_CHUNK:])
        self.assertEqual(part.mimetype, "application/octet-stream")
        # outsiders: the same "not found" as for nothing at all
        for login in (MALLORY, ADMIN):
            self.assertEqual(self.get(login, "/a/" + att).status_code, 404)
        # leaving the group cuts it off at once
        self.assertTrue(self.bob.emit("g_leave", {"group": self.gid}, callback=True)["ok"])
        self.assertEqual(self.get(BOB, "/a/" + att).status_code, 404)

    def test_pushes_stay_zero_content(self):
        self.bob.emit("push_subscribe", {"endpoint": "https://web.push.apple.com/QH-x",
                                         "keys": {"p256dh": "B" * 87, "auth": "A" * 22}}, callback=True)
        self.bob.emit("push_prefs", {"chat": True}, callback=True)
        self.bob.emit("visibility", {"visible": False})
        r, att, _ = dm_attach(self.http, self.alice, ALICE, ORIGIN, self.conv, kind="viewonce")
        self.assertTrue(r["ok"], r)
        self.assertTrue(self.wait(lambda: bool(self.captured)))
        for payload, kind in self.captured:
            self.assertEqual(json.loads(payload)["body"], pushmod.PAYLOADS[kind]["body"])
            self.assertNotIn(att, payload)
            self.assertNotIn("view", payload.lower())

    # ---- 6. reports: the reporter's key to ONE attachment ----

    def report_flow(self, where, reporter, event, data):
        plain = SECRET.encode() * 50000   # ~1.2 MB: two chunks
        size = len(plain) + 16 * 2
        r = att_start(self.http, ALICE, ORIGIN, where, "file", size)
        att = r.get_json()["att"]
        ct, key, nonce, n = encrypt_attachment(plain, att)
        self.assertEqual(len(ct), size)
        for i, part in enumerate(ct_chunks(ct)):
            self.assertEqual(att_put(self.http, ALICE, ORIGIN, att, i, part).status_code, 200)
        self.assertEqual(att_finish(self.http, ALICE, ORIGIN, att).status_code, 200)
        sent = (g_send(self.alice, self.gid, att=att) if "group" in where else dm_enc(self.alice, self.conv, att=att))
        mid = sent["id"]
        base = {**data, "id": mid, "copy": "A file"}
        self.assertEqual(reporter.emit(event, base, callback=True)["error"], "key_required")
        bad = {"key": key, "nonce": nonce, "chunks": 1}
        self.assertEqual(reporter.emit(event, {**base, "att_key": bad}, callback=True)["error"], "bad_request")
        good = {"key": key, "nonce": nonce, "chunks": n}
        self.assertTrue(reporter.emit(event, {**base, "att_key": good}, callback=True)["ok"])
        admin = self.client(ADMIN)
        (rep,) = admin.emit("admin_state", callback=True)["reports"]
        self.assertTrue(rep["reporter_provided"])
        self.assertEqual(rep["attachment"]["kind"], "file")
        url = rep["attachment"]["url"]
        # only the admin, and decrypted only for this page
        self.assertEqual(self.get(BOB, url).status_code, 404)
        got = self.get(ADMIN, url)
        self.assertEqual(got.status_code, 200, got.get_data(as_text=True))
        self.assertEqual(got.data, plain)
        self.assertIn("attachment", got.headers["Content-Disposition"])
        self.assertEqual(got.headers["X-Content-Type-Options"], "nosniff")
        # the key and the reported copy live with the report, and die with it
        raw = self.raw_db()
        row = raw.execute("SELECT att_key, att_storage FROM dm_reports").fetchone()
        self.assertEqual(row["att_key"], key)
        self.assertIn(row["att_storage"], self.files("reports"))
        self.assertTrue(admin.emit("admin_report_dismiss", {"id": rep["id"]}, callback=True)["ok"])
        self.assertEqual(raw.execute("SELECT COUNT(*) FROM dm_reports").fetchone()[0], 0)
        self.assertEqual(self.get(ADMIN, url).status_code, 404)
        self.assertNotIn(key, open(self.cfg.db_path, "rb").read().decode("latin-1"))   # really gone (secure_delete/VACUUM)
        return row["att_storage"]

    def test_group_report_carries_one_key_deleted_with_the_report(self):
        name = self.report_flow({"group": self.gid}, self.bob, "g_report", {"group": self.gid})
        # the hard-linked copy goes on the next sweep (once a minute old)
        p = self.cfg.upload_dir / "reports" / name
        import os
        os.utime(p, (time.time() - 120, time.time() - 120))
        self.sweep_now()
        self.assertTrue(self.wait(lambda: name not in self.files("reports")))

    def test_dm_report_carries_one_key(self):
        self.report_flow({"conv": self.conv}, self.bob, "dm_report", {"conv": self.conv})

    def test_reporting_text_needs_no_key(self):
        mid = g_send(self.alice, self.gid)["id"]
        self.assertTrue(self.bob.emit("g_report", {"group": self.gid, "id": mid, "copy": "hi"}, callback=True)["ok"])

    # ---- 7. the migration wipes plaintext chat attachments only ----

    def test_migration_wipes_plaintext_chat_attachments(self):
        from tailgate.db import Database
        db = Database(self.cfg.db_path)
        self.chat_dir.mkdir(parents=True, exist_ok=True)
        enc = g_send(self.alice, self.gid)["id"]
        kinds = ("photo", "video", "file", "voice", "doodle", "viewonce")
        for i, kind in enumerate(kinds):
            for scope, add in (("g", lambda **kw: db.g_add_message(self.gid, ALICE, "x", 3600, **kw)),
                               ("d", lambda **kw: db.dm_add_message(self.conv, ALICE, "x", 3600, **kw))):
                name = ("a" if scope == "g" else "b") + str(i) + "0" * 30   # a hex storage name
                (self.chat_dir / name).write_bytes(SECRET.encode())
                add(kind=kind, data=json.dumps({"att": f"att{scope}{i}"}),
                    attachment={"id": f"att{scope}{i}", "kind": kind, "storage_name": name, "mime": "text/plain",
                                "name": "a.txt", "size": 10})
        dice = self.alice.emit("g_post", {"group": self.gid, "type": "dice", "dice": "d6"}, callback=True)["id"]
        # a file in the Files tab and a story: E4, untouched
        r = self.http.post("/api/files", data=b"files tab", headers={
            "Tailscale-User-Login": ALICE, "Origin": ORIGIN, "X-Tailgate": "1", "X-Filename": "keep.txt"})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        raw = self.raw_db()
        raw.execute("PRAGMA user_version=9")
        raw.commit()
        self.start_app()   # restart: runs the migration
        gk = sorted(k for (k,) in raw.execute("SELECT kind FROM g_messages WHERE kind != 'system'"))
        dk = sorted(k for (k,) in raw.execute("SELECT kind FROM dm_messages"))
        self.assertEqual(gk, ["dice", "enc"])
        self.assertEqual(dk, [])
        self.assertEqual({r[0] for r in raw.execute("SELECT id FROM g_messages")} >= {enc, dice}, True)
        self.assertEqual(raw.execute("PRAGMA user_version").fetchone()[0], 10)
        self.assertTrue(self.wait(lambda: self.files() == [], 10), self.files())
        self.assertTrue(self.wait(lambda: raw.execute("SELECT COUNT(*) FROM attachments").fetchone()[0] == 0))
        self.assertEqual(raw.execute("SELECT COUNT(*) FROM files").fetchone()[0], 1)
        self.assertEqual(len(self.files("files")), 1)


if __name__ == "__main__":
    unittest.main()
