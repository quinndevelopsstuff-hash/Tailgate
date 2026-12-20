"""Phase E4: Stories and the Files tab, end-to-end encrypted to a chosen
audience (server side), plus the changelog endpoint.

The phone encrypts (E3's chunk format) and uploads through /api/attach with
scope "story" / "file", then posts a v3 envelope (scope "story" / "file",
bound to that upload) addressed to exactly the audience's and the poster's
current devices. The server keeps the audience and enforces it on listing,
ciphertext, views, viewers and deletes; outsiders get "doesn't exist". The
old plaintext routes and server-side media processing are gone, and the
v12 migration wipes the old plaintext stories and files.
"""

from __future__ import annotations

import os
import shutil
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path

from e2ee_helpers import att_start, ct_size, envelope, make_device, rand_id, register, upload
from tailgate import docs
from tailgate.app import create_app
from tailgate.config import Config

ORIGIN = "https://tailgate.test"
ALICE, BOB, CAROL, MALLORY, ADMIN = ("alice@example.com", "bob@example.com", "carol@example.com",
                                     "mallory@example.com", "admin@example.com")


def shared_envelope(scope: str, att: str, sender_device: str, recipient_ids, v: int = 3) -> dict:
    aad = {"v": v, "scope": scope, "att": att, "sender_device": sender_device, "client_id": rand_id(),
           "ts": int(time.time() * 1000)}
    return envelope("", sender_device, recipient_ids, aad=aad, v=v)


class SharedTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        (self.tmp / "allowlist.txt").write_text("\n".join([ALICE, BOB, CAROL, MALLORY]) + "\n")
        (self.tmp / "rules.md").write_text("# Rules\n1. Be nice.\n")
        cfg = Config()
        cfg.public_origins = [ORIGIN]
        cfg.admin_login = ADMIN
        cfg.allowlist_file = self.tmp / "allowlist.txt"
        cfg.rules_file = self.tmp / "rules.md"
        cfg.data_dir = self.tmp / "data"
        cfg.upload_dir = self.tmp / "data" / "uploads"
        cfg.rate_limit_count = 500
        self.cfg = cfg
        self.app, self.sio = create_app(cfg)
        self.http = self.app.test_client()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    # ---- helpers ----

    def client(self, login, device=True):
        c = self.sio.test_client(self.app, headers={"Tailscale-User-Login": login, "Origin": ORIGIN})
        self.assertTrue(c.is_connected())
        self.assertTrue(c.emit("agree_rules", {"version": self.cfg.rules_version}, callback=True)["ok"])
        c.login = login
        if device:
            c.e2ee_dev = register(c)
        c.get_received()
        return c

    def uid(self, c, login):
        name = login.split("@")[0]
        return next(u["uid"] for u in c.emit("dm_contacts", callback=True)["users"] if u["name"] == name)

    def targets(self, c, audience_uids):
        """The devices a phone would encrypt to (audience_keys_for)."""
        r = c.emit("audience_keys_for", {"audience": audience_uids}, callback=True)
        self.assertTrue(r["ok"], r)
        return [d["device_id"] for d in r["devices"] if not d["removed"] and d["prekey"]]

    def post(self, c, scope, audience_logins, *, kind=None, plain=100, recipients=None, envelope_=None, att=None):
        """Upload + post. Returns (answer, att_id)."""
        kind = kind or ("photo" if scope == "story" else "file")
        if att is None:
            att, _ = upload(self.http, c.login, ORIGIN, {"scope": scope}, kind, plain)
        uids = [self.uid(c, lg) for lg in audience_logins]
        if envelope_ is None:
            rec = recipients if recipients is not None else self.targets(c, uids)
            envelope_ = shared_envelope(scope, att, c.e2ee_dev["device_id"], rec)
        ev = "story_post" if scope == "story" else "file_post"
        return c.emit(ev, {"att": att, "audience": uids, "envelope": envelope_}, callback=True), att

    def get(self, login, path, **kw):
        return self.http.get(path, headers={"Tailscale-User-Login": login, **kw})

    # ---- tests ----

    def test_audience_is_required_and_capped(self):
        a = self.client(ALICE)
        self.client(BOB)
        att, _ = upload(self.http, ALICE, ORIGIN, {"scope": "file"}, "file", 100)
        env = shared_envelope("file", att, a.e2ee_dev["device_id"], [a.e2ee_dev["device_id"]])
        r = a.emit("file_post", {"att": att, "audience": [], "envelope": env}, callback=True)
        self.assertEqual(r["error"], "audience_required")
        r = a.emit("file_post", {"att": att, "envelope": env}, callback=True)
        self.assertEqual(r["error"], "audience_required")
        r = a.emit("file_post", {"att": att, "audience": [rand_id() for _ in range(51)], "envelope": env}, callback=True)
        self.assertEqual(r["error"], "audience_too_big")
        self.assertEqual(r["max"], 50)
        # myself, a stranger, a duplicate: refused
        bob = self.uid(a, BOB)
        for bad in ([bob, bob], ["nobody-like-this"], [None]):
            r = a.emit("file_post", {"att": att, "audience": bad, "envelope": env}, callback=True)
            self.assertEqual(r["error"], "bad_audience", bad)
        self.assertEqual(a.emit("audience_keys_for", {"audience": []}, callback=True)["error"], "audience_required")
        # nothing was posted by any of that
        self.assertEqual(a.emit("files_state", callback=True)["files"], [])

    def test_audience_blocks_are_refused(self):
        a, b = self.client(ALICE), self.client(BOB)
        self.client(CAROL)
        self.assertTrue(b.emit("dm_block", {"uid": self.uid(b, ALICE)}, callback=True)["ok"])
        uids = [self.uid(a, BOB)]
        self.assertEqual(a.emit("audience_keys_for", {"audience": uids}, callback=True)["error"], "bad_audience")
        r, _ = self.post(a, "story", [CAROL])
        self.assertTrue(r["ok"], r)
        att, _ = upload(self.http, ALICE, ORIGIN, {"scope": "story"}, "photo", 100)
        env = shared_envelope("story", att, a.e2ee_dev["device_id"], [a.e2ee_dev["device_id"], b.e2ee_dev["device_id"]])
        r = a.emit("story_post", {"att": att, "audience": uids, "envelope": env}, callback=True)
        self.assertEqual(r["error"], "bad_audience", "someone who blocked you can't be in the audience")

    def test_only_the_audience_sees_it(self):
        a, b, c = self.client(ALICE), self.client(BOB), self.client(CAROL)
        m = self.client(MALLORY)
        for scope in ("story", "file"):
            r, att = self.post(a, scope, [BOB, CAROL])
            self.assertTrue(r["ok"], r)
            item = r["story" if scope == "story" else "file"]
            iid = item["id"]
            self.assertEqual(sorted(item["audience"]), sorted([self.uid(a, BOB), self.uid(a, CAROL)]))
            self.assertEqual(item["att"], att)
            self.assertEqual(item["envelope"]["v"], 3)
            state_ev = "stories_state" if scope == "story" else "files_state"
            key = "stories" if scope == "story" else "files"
            path = f"/{key}/{iid}/ct"
            # the audience lists it (without the audience list) and can fetch the ciphertext
            for viewer in (b, c):
                items = viewer.emit(state_ev, callback=True)[key]
                self.assertEqual([x["id"] for x in items], [iid])
                self.assertNotIn("audience", items[0])
                resp = self.get(viewer.login, path)
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(resp.mimetype, "application/octet-stream")
                self.assertEqual(resp.headers["X-Content-Type-Options"], "nosniff")
            # an outsider: not listed, 404, and the same as a made-up id
            self.assertEqual(m.emit(state_ev, callback=True)[key], [])
            self.assertEqual(self.get(MALLORY, path).status_code, 404)
            self.assertEqual(self.get(MALLORY, f"/{key}/{iid + 999}/ct").status_code, 404)
            self.assertEqual(self.get(ADMIN, path).status_code, 404, "the admin isn't in the audience either")
            if scope == "story":
                self.assertEqual(m.emit("story_view", {"id": iid}, callback=True)["error"], "not_found")
                self.assertEqual(m.emit("story_viewers", {"id": iid}, callback=True)["error"], "not_found")
                self.assertTrue(b.emit("story_view", {"id": iid}, callback=True)["ok"])
                self.assertEqual(b.emit("story_viewers", {"id": iid}, callback=True)["error"], "forbidden")
                viewers = a.emit("story_viewers", {"id": iid}, callback=True)
                self.assertEqual([v["name"] for v in viewers["viewers"]], ["bob"])
            # deleting: an outsider gets not_found, an audience member forbidden
            dev = "story_delete" if scope == "story" else "file_delete"
            self.assertEqual(m.emit(dev, {"id": iid}, callback=True)["error"], "not_found")
            self.assertEqual(b.emit(dev, {"id": iid}, callback=True)["error"], "forbidden")
        # the poster and the admin can delete
        r, _ = self.post(a, "file", [BOB])
        self.assertTrue(a.emit("file_delete", {"id": r["file"]["id"]}, callback=True)["ok"])
        r, _ = self.post(a, "story", [BOB])
        admin = self.client(ADMIN)
        self.assertTrue(admin.emit("story_delete", {"id": r["story"]["id"]}, callback=True)["ok"])
        self.assertEqual(self.get(BOB, f"/stories/{r['story']['id']}/ct").status_code, 404)

    def test_picker_candidates_and_sender_keys(self):
        a, b = self.client(ALICE), self.client(BOB)
        self.client(CAROL)
        m = self.client(MALLORY)
        r = a.emit("audience_candidates", callback=True)
        self.assertTrue(r["ok"])
        self.assertEqual(r["max"], 50)
        names = [p["name"] for p in r["people"]]
        self.assertEqual(names, ["bob", "carol", "mallory"], "everyone on the allowlist but me, by name")
        # blocked either way: not offered
        self.assertTrue(m.emit("dm_block", {"uid": self.uid(m, ALICE)}, callback=True)["ok"])
        self.assertTrue(a.emit("dm_block", {"uid": self.uid(a, CAROL)}, callback=True)["ok"])
        self.assertEqual([p["name"] for p in a.emit("audience_candidates", callback=True)["people"]], ["bob"])
        # off the allowlist: not offered
        (self.tmp / "allowlist.txt").write_text("\n".join([ALICE, CAROL, MALLORY]) + "\n")
        os.utime(self.tmp / "allowlist.txt", (time.time() + 5, time.time() + 5))
        self.assertEqual(a.emit("audience_candidates", callback=True)["people"], [])
        (self.tmp / "allowlist.txt").write_text("\n".join([ALICE, BOB, CAROL, MALLORY]) + "\n")
        os.utime(self.tmp / "allowlist.txt", (time.time() + 10, time.time() + 10))
        # the poster's keys, only for someone who can see the item
        r, _ = self.post(a, "story", [BOB])
        sid_ = r["story"]["id"]
        k = b.emit("shared_sender_keys", {"kind": "story", "id": sid_}, callback=True)
        self.assertTrue(k["ok"], k)
        self.assertEqual(k["owner"], self.uid(b, ALICE))
        self.assertEqual([d["device_id"] for d in k["devices"]], [a.e2ee_dev["device_id"]])
        for who, args in ((m, {"kind": "story", "id": sid_}), (b, {"kind": "file", "id": sid_}),
                          (b, {"kind": "story", "id": sid_ + 99}), (b, {"kind": "story", "id": str(sid_)})):
            self.assertEqual(who.emit("shared_sender_keys", args, callback=True)["error"], "not_found", args)
        self.assertTrue(a.emit("shared_sender_keys", {"kind": "story", "id": sid_}, callback=True)["ok"])

    def test_live_updates_go_only_to_the_audience(self):
        a, b, m = self.client(ALICE), self.client(BOB), self.client(MALLORY)
        r, _ = self.post(a, "story", [BOB])
        self.assertTrue(r["ok"], r)
        self.assertIn("story_added", [e["name"] for e in b.get_received()])
        self.assertNotIn("story_added", [e["name"] for e in m.get_received()])
        self.assertTrue(a.emit("story_delete", {"id": r["story"]["id"]}, callback=True)["ok"])
        self.assertIn("stories_removed", [e["name"] for e in b.get_received()])
        self.assertNotIn("stories_removed", [e["name"] for e in m.get_received()])

    def test_a_later_block_hides_it_again(self):
        a, b = self.client(ALICE), self.client(BOB)
        r, _ = self.post(a, "file", [BOB])
        fid = r["file"]["id"]
        self.assertEqual(len(b.emit("files_state", callback=True)["files"]), 1)
        self.assertTrue(a.emit("dm_block", {"uid": self.uid(a, BOB)}, callback=True)["ok"])
        self.assertEqual(b.emit("files_state", callback=True)["files"], [])
        self.assertEqual(self.get(BOB, f"/files/{fid}/ct").status_code, 404)

    def test_envelope_must_address_exactly_the_audience_and_the_poster(self):
        a, b, c = self.client(ALICE), self.client(BOB), self.client(CAROL)
        m = self.client(MALLORY)
        ad, bd, cd, md = (x.e2ee_dev["device_id"] for x in (a, b, c, m))
        # missing the poster's own device / an audience member's device
        for rec in ([bd], [ad]):
            r, _ = self.post(a, "file", [BOB], recipients=rec)
            self.assertEqual(r["error"], "devices_changed", rec)
        # someone outside the audience added
        r, _ = self.post(a, "file", [BOB], recipients=[ad, bd, md])
        self.assertEqual(r["error"], "unknown_device")
        # an envelope for another upload, another scope, or v2
        att, _ = upload(self.http, ALICE, ORIGIN, {"scope": "file"}, "file", 100)
        other, _ = upload(self.http, ALICE, ORIGIN, {"scope": "file"}, "file", 100)
        for env in (shared_envelope("file", other, ad, [ad, bd]), shared_envelope("story", att, ad, [ad, bd]),
                    shared_envelope("file", att, ad, [ad, bd], v=2), shared_envelope("file", att, ad, [ad, bd], v=1)):
            r, _ = self.post(a, "file", [BOB], att=att, envelope_=env)
            self.assertFalse(r["ok"], env)
        # a stale audience member is left out (E3.5): exactly the fresh devices
        stale_dev = make_device()
        self.assertTrue(c.emit("device_register", stale_dev, callback=True)["ok"])
        r, _ = self.post(a, "story", [BOB, CAROL], recipients=[ad, bd, cd])
        self.assertTrue(r["ok"], r)
        r, _ = self.post(a, "story", [BOB, CAROL], recipients=[ad, bd, cd, stale_dev["device_id"]])
        self.assertEqual(r["error"], "devices_changed")
        # the correct set works
        r, _ = self.post(a, "file", [BOB])
        self.assertTrue(r["ok"], r)
        # and an upload can be posted only once, only by its owner, only in its scope
        att2, _ = upload(self.http, ALICE, ORIGIN, {"scope": "story"}, "photo", 100)
        r, _ = self.post(b, "story", [ALICE], att=att2)
        self.assertEqual(r["error"], "bad_attachment")
        r, _ = self.post(a, "file", [BOB], att=att2)
        self.assertEqual(r["error"], "bad_attachment")
        r, _ = self.post(a, "story", [BOB], att=att2)
        self.assertTrue(r["ok"], r)
        r, _ = self.post(a, "story", [BOB], att=att2)
        self.assertEqual(r["error"], "bad_attachment")
        # a shared upload can't be claimed by a chat message either
        att3, _ = upload(self.http, ALICE, ORIGIN, {"scope": "file"}, "file", 100)
        conv = a.emit("dm_open", {"uid": self.uid(a, BOB)}, callback=True)["conversation"]["id"]
        keys = a.emit("keys_for", {"conv": conv}, callback=True)
        devs = [d["device_id"] for d in keys["devices"] if d["prekey"]]
        r = a.emit("dm_send", {"conv": conv, "att": att3, "envelope": envelope(conv, ad, devs)}, callback=True)
        self.assertFalse(r["ok"])

    def test_plaintext_uploads_and_old_routes_are_gone(self):
        self.client(ALICE)
        h = {"Tailscale-User-Login": ALICE, "Origin": ORIGIN, "X-Tailgate": "1", "Content-Type": "application/octet-stream"}
        jpeg = b"\xff\xd8\xff\xe0" + os.urandom(200)
        for path in ("/api/files", "/api/stories"):
            self.assertIn(self.http.post(path, data=jpeg, headers=h).status_code, (404, 405), path)
        for path in ("/files/1/preview", "/files/1/download", "/stories/1/media"):
            self.assertEqual(self.get(ALICE, path).status_code, 404, path)
        # only the right kinds per scope
        for where, kind in (({"scope": "story"}, "file"), ({"scope": "story"}, "voice"), ({"scope": "file"}, "photo"),
                            ({"scope": "nope"}, "file"), ({"scope": "file", "group": "x" * 24}, "file")):
            r = att_start(self.http, ALICE, ORIGIN, where, kind, ct_size(100))
            self.assertEqual(r.status_code, 400, (where, kind))
        # media.py and its tools are gone
        self.assertFalse((Path(__file__).resolve().parent.parent / "tailgate" / "media.py").exists())

    def test_story_video_count_and_quota(self):
        self.cfg.story_videos_per_day = 2
        self.app, self.sio = create_app(self.cfg)
        self.http = self.app.test_client()
        a = self.client(ALICE)
        self.client(BOB)
        for _ in range(2):
            r, _ = self.post(a, "story", [BOB], kind="video")
            self.assertTrue(r["ok"], r)
        # a third video: refused at start
        r = att_start(self.http, ALICE, ORIGIN, {"scope": "story"}, "video", ct_size(100))
        self.assertEqual(r.status_code, 429)
        self.assertEqual(r.get_json()["error"], "video_limit")
        # photos still fine
        r, _ = self.post(a, "story", [BOB], kind="photo")
        self.assertTrue(r["ok"], r)
        lim = a.emit("stories_state", callback=True)["limits"]
        self.assertEqual(lim["videos_today"], 2)
        # quota: story uploads count toward the story quota, files toward the files quota
        used = lim["stories_used"]
        self.cfg.story_quota_bytes = used + 50
        r = att_start(self.http, ALICE, ORIGIN, {"scope": "story"}, "photo", ct_size(100))
        self.assertEqual(r.status_code, 413)
        self.assertEqual(r.get_json()["error"], "quota")
        r = att_start(self.http, ALICE, ORIGIN, {"scope": "file"}, "file", ct_size(100))
        self.assertEqual(r.status_code, 200, "files have their own quota")
        # and the size caps
        self.cfg.story_quota_bytes = 10 ** 12
        self.cfg.story_max_bytes = 1000
        r = att_start(self.http, ALICE, ORIGIN, {"scope": "story"}, "photo", ct_size(1001))
        self.assertEqual(r.status_code, 413)

    def test_expired_items_are_swept_with_their_ciphertext(self):
        a, b = self.client(ALICE), self.client(BOB)
        r, _ = self.post(a, "file", [BOB])
        fid = r["file"]["id"]
        up = self.app.extensions["tailgate.uploads"]
        db_path = self.cfg.data_dir / "tailgate.db"
        with sqlite3.connect(db_path) as conn:
            name = conn.execute("SELECT storage_name FROM files WHERE id = ?", (fid,)).fetchone()[0]
            conn.execute("UPDATE files SET expires_at = 1 WHERE id = ?", (fid,))
        path = self.cfg.upload_dir / "chat" / name
        self.assertTrue(path.exists())
        up.sweep()
        self.assertFalse(path.exists())
        with sqlite3.connect(db_path) as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM file_audience").fetchone()[0], 0)
        self.assertEqual(b.emit("files_state", callback=True)["files"], [])


class MigrationTest(unittest.TestCase):
    """The v12 migration wipes the old plaintext stories and files."""

    def test_wipe(self):
        tmp = Path(tempfile.mkdtemp())
        try:
            data = tmp / "data"
            data.mkdir()
            (tmp / "allowlist.txt").write_text(ALICE + "\n")
            (tmp / "rules.md").write_text("# Rules\n1. Be nice.\n")
            up = data / "uploads"
            for sub in ("files", "stories", "chat", "reports", "tmp"):
                (up / sub).mkdir(parents=True)
            old_file, old_story = "a" * 32, "b" * 32
            (up / "files" / old_file).write_bytes(b"%PDF plaintext")
            (up / "stories" / old_story).write_bytes(b"\xff\xd8\xff plaintext photo")
            old = time.time() - 3600
            for p in (up / "files" / old_file, up / "stories" / old_story):
                os.utime(p, (old, old))
            # a v11 database with the old plaintext tables and rows
            conn = sqlite3.connect(data / "tailgate.db")
            conn.executescript("""
                CREATE TABLE files (id INTEGER PRIMARY KEY AUTOINCREMENT, owner_login TEXT NOT NULL,
                    storage_name TEXT NOT NULL UNIQUE, original_name TEXT NOT NULL, size_bytes INTEGER NOT NULL,
                    preview_mime TEXT, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
                CREATE TABLE stories (id INTEGER PRIMARY KEY AUTOINCREMENT, owner_login TEXT NOT NULL,
                    kind TEXT NOT NULL, storage_name TEXT NOT NULL UNIQUE, mime TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL, duration_ms INTEGER, created_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL);
                CREATE TABLE story_views (story_id INTEGER NOT NULL REFERENCES stories(id) ON DELETE CASCADE,
                    login TEXT NOT NULL, viewed_at INTEGER NOT NULL, PRIMARY KEY (story_id, login));
            """)
            far = int(time.time() * 1000) + 10 ** 7
            conn.execute("INSERT INTO files (owner_login, storage_name, original_name, size_bytes, preview_mime, "
                         "created_at, expires_at) VALUES (?, ?, 'notes.pdf', 14, NULL, 1, ?)", (ALICE, old_file, far))
            conn.execute("INSERT INTO stories (owner_login, kind, storage_name, mime, size_bytes, duration_ms, "
                         "created_at, expires_at) VALUES (?, 'photo', ?, 'image/jpeg', 20, NULL, 1, ?)", (ALICE, old_story, far))
            conn.execute("INSERT INTO story_views VALUES (1, 'bob@example.com', 2)")
            conn.execute("PRAGMA user_version=11")
            conn.commit()
            conn.close()

            cfg = Config()
            cfg.public_origins = [ORIGIN]
            cfg.allowlist_file = tmp / "allowlist.txt"
            cfg.rules_file = tmp / "rules.md"
            cfg.data_dir = data
            cfg.upload_dir = up
            app, _ = create_app(cfg)
            with sqlite3.connect(data / "tailgate.db") as conn:
                self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 12)
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM files").fetchone()[0], 0)
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM stories").fetchone()[0], 0)
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM story_views").fetchone()[0], 0)
                cols = {r[1] for r in conn.execute("PRAGMA table_info(files)")}
                self.assertNotIn("original_name", cols)
                self.assertIn("envelope", cols)
            # the files on disk go in the first sweep (the sweeper runs it at startup)
            end = time.time() + 10
            while time.time() < end and ((up / "files" / old_file).exists() or (up / "stories" / old_story).exists()):
                time.sleep(0.1)
            self.assertFalse((up / "files" / old_file).exists())
            self.assertFalse((up / "stories" / old_story).exists())
            del app
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class ChangelogTest(unittest.TestCase):
    def test_strict_parser(self):
        text = "\n".join([
            "# Changelog",
            "Some intro text that isn't a version.",
            "- a bullet before any version (ignored)",
            "## Version 7 \u2014 2026-12-20",
            "- Stories are encrypted",
            "  - a nested bullet (ignored)",
            "* a star bullet (ignored)",
            "<script>alert(1)</script>",
            "-not a bullet",
            "- Files too\u202e",
            "",
            "## Version 6 - 2026-11-01",
            "- Daily keys",
            "## Version 5 \u2014 2026-02-30",
            "- an impossible date: ignored with its heading",
            "## Version 6 \u2014 2026-10-01",
            "- a duplicate version: ignored",
            "## version 4 \u2014 2026-01-01",
            "### Version 3 \u2014 2026-01-01",
        ])
        self.assertEqual(docs.parse_changelog(text), [
            {"version": 7, "date": "2026-12-20", "items": ["Stories are encrypted", "Files too"]},
            {"version": 6, "date": "2026-11-01", "items": ["Daily keys"]},
        ])

    def test_endpoint_and_repo_changelog(self):
        tmp = Path(tempfile.mkdtemp())
        try:
            (tmp / "allowlist.txt").write_text(ALICE + "\n")
            (tmp / "rules.md").write_text("# Rules\n1. Be nice.\n")
            cfg = Config()
            cfg.allowlist_file = tmp / "allowlist.txt"
            cfg.rules_file = tmp / "rules.md"
            cfg.data_dir = tmp / "data"
            cfg.upload_dir = tmp / "data" / "uploads"
            app, _ = create_app(cfg)
            http = app.test_client()
            r = http.get("/api/changelog", headers={"Tailscale-User-Login": ALICE})
            self.assertEqual(r.status_code, 200)
            data = r.get_json()
            self.assertTrue(data, "CHANGELOG.md has entries")
            self.assertEqual(data, docs.load_changelog())
            versions = [c["version"] for c in data]
            self.assertEqual(versions, sorted(versions, reverse=True), "newest first")
            for c in data:
                self.assertEqual(set(c), {"version", "date", "items"})
                self.assertTrue(c["items"])
            # identity-gated like every page
            self.assertIn(http.get("/api/changelog").status_code, (401, 403))
            about = http.get("/api/about-encryption", headers={"Tailscale-User-Login": ALICE})
            self.assertEqual(about.mimetype, "text/plain")
            self.assertIn("What the server still sees", about.get_data(as_text=True))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
