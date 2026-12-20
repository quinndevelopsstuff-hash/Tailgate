"""Invite-only group chats: authorization above all.

Run from the repo root:  .venv/bin/python -m unittest discover -s tests -v

The forged-request tests: a non-member, an invitee who hasn't accepted, a
removed member and the server admin each try every group event and the
upload routes, and get the same "not found" as for a group that doesn't
exist, with no data, and none of them ever receives a group event. Then the
rules: invite expiry, group full, too many groups, owner handoff, deleting the
group with its last member (files gone from disk), allowlist removal, the
everyone room being gone, and the one-time migration that empties it.
"""

from __future__ import annotations

import json
import shutil
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path

from e2ee_helpers import (att_finish, att_put, att_start, ct_size, device_of, g_attach, g_post, g_react,
                          g_send, g_vote)
from tailgate import groups as groupsmod, push as pushmod
from tailgate.app import create_app
from tailgate.config import Config

ORIGIN = "https://tailgate.test"
ALICE = "alice@example.com"       # owner
BOB = "bob@example.com"           # member
CAROL = "carol@example.com"       # invited, hasn't accepted
DAVE = "dave@example.com"         # was a member, removed by Alice
MALLORY = "mallory@example.com"   # on Orbit, never invited
ADMIN = "admin@example.com"       # the server admin: not a member
SECRET = "walrus-trombone-60913"
GROUP_NAME = "Secret Picnic 4471"


class GroupsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        (self.tmp / "allowlist.txt").write_text("\n".join([ALICE, BOB, CAROL, DAVE, MALLORY]) + "\n")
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
        self.app, self.sio = create_app(cfg)
        self.captured = []
        pushmod.LAST_INSTANCE.send_func = lambda sub, payload, kind: self.captured.append((payload, kind))
        self.http = self.app.test_client()
        self.chat_dir = cfg.upload_dir / "chat"

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    # ---- helpers ----

    def client(self, login):
        c = self.sio.test_client(self.app, headers={"Tailscale-User-Login": login, "Origin": ORIGIN})
        self.assertTrue(c.is_connected())
        self.assertTrue(c.emit("agree_rules", {"version": self.cfg.rules_version}, callback=True)["ok"])
        device_of(c)   # every client has an encryption device (Phase E2: groups are encrypted)
        c.get_received()
        return c

    @staticmethod
    def uid(c, login):
        name = login.split("@")[0]
        return next(u["uid"] for u in c.emit("dm_contacts", callback=True)["users"] if u["name"] == name)

    def create(self, owner, name=GROUP_NAME, invite=(), emoji="🧺"):
        r = owner.emit("g_create", {"name": name, "emoji": emoji, "uids": [self.uid(owner, x) for x in invite]},
                       callback=True)
        self.assertTrue(r["ok"], r)
        return r["group"]["id"]

    def accept(self, c):
        invites = c.emit("g_list", callback=True)["invites"]
        self.assertTrue(invites)
        r = c.emit("g_invite_accept", {"invite": invites[0]["id"]}, callback=True)
        self.assertTrue(r["ok"], r)
        return r

    @staticmethod
    def events(c, name=None):
        out = []
        for e in c.get_received():
            if name is None or e["name"] == name:
                a = e["args"]
                out.append((e["name"], a[0] if isinstance(a, list) and a else a) if name is None
                           else (a[0] if isinstance(a, list) else a))
        return out

    def attach(self, c, login, gid, kind="file"):
        """Phase E3: upload ciphertext and send it as an encrypted attachment."""
        r, att, _ = g_attach(self.http, c, login, ORIGIN, gid, kind)
        self.assertTrue(r["ok"], r)
        return r["id"], att

    def get(self, login, url):
        return self.http.get(url, headers={"Tailscale-User-Login": login})

    def files_on_disk(self):
        return list(self.chat_dir.iterdir()) if self.chat_dir.exists() else []

    def wait(self, cond, timeout=8.0):
        end = time.time() + timeout
        while time.time() < end:
            if cond():
                return True
            time.sleep(0.1)
        return cond()

    def system_lines(self, c, gid):
        return [m["body"] for m in c.emit("g_history", {"group": gid}, callback=True)["messages"] if m["kind"] == "system"]

    # ---- the most important part: forged requests ----

    def test_outsiders_get_not_found_and_nothing_else(self):
        alice, bob, carol, dave, mallory, admin = (self.client(x) for x in (ALICE, BOB, CAROL, DAVE, MALLORY, ADMIN))
        gid = self.create(alice, invite=(BOB, CAROL, DAVE))
        self.accept(bob)
        self.accept(dave)
        self.assertTrue(alice.emit("g_remove", {"group": gid, "uid": self.uid(alice, DAVE)}, callback=True)["ok"])
        self.assertEqual(self.events(dave, "g_gone")[-1], {"group": gid, "reason": "removed"})

        # content to go after: a text, a poll, a file, a view-once photo
        mid = g_send(alice, gid)["id"]
        poll = g_post(alice, gid, "poll")["id"]
        _, file_att = self.attach(alice, ALICE, gid)
        self.assertEqual(self.events(bob, "g_message")[-1]["data"]["att"], file_att)
        vo, _ = self.attach(alice, ALICE, gid, "viewonce")
        # an upload of Alice's that's still in progress
        pending = att_start(self.http, ALICE, ORIGIN, {"group": gid}, "file", ct_size(10)).get_json()["att"]
        bob_url = bob.emit("g_viewonce_open", {"group": gid, "id": vo}, callback=True)["url"]
        for c in (carol, dave, mallory, admin):
            c.get_received()   # start clean: from here on, they must receive nothing about the group

        fake = "A" * 24   # a well-formed id for a group that doesn't exist
        events = [
            ("g_info", {}), ("g_history", {}), ("g_candidates", {}), ("g_keys_for", {}),
            ("g_send", {"body": "hi"}), ("g_send", {"body": "hi", "reply_to": mid}),
            ("g_post", {"type": "dice", "dice": "d6"}),
            ("g_vote", {"target": poll, "envelope": {}}), ("g_poll_close", {"id": poll}),
            ("g_react", {"target": mid, "envelope": {}}), ("g_seen", {"id": mid}),
            ("g_viewonce_open", {"id": vo}), ("g_report", {"id": mid}),
            ("g_mute", {"muted": True}), ("g_invite", {"uids": [self.uid(alice, MALLORY)]}),
            ("g_rename", {"name": "pwned", "emoji": ""}), ("g_remove", {"uid": self.uid(alice, BOB)}),
            ("g_leave", {}), ("g_delete", {}),
        ]
        for who, c, login in ((CAROL, carol, CAROL), (DAVE, dave, DAVE), (MALLORY, mallory, MALLORY),
                              (ADMIN, admin, ADMIN)):
            for event, extra in events:
                for g in (gid, fake):
                    r = c.emit(event, {**extra, "group": g}, callback=True)
                    self.assertEqual(r, {"ok": False, "error": "not_found"}, f"{who} {event} {g == gid}")
            self.assertFalse(c.emit("g_typing", {"group": gid}, callback=True))
            # uploads: posting, downloading, the view-once link
            for kind in ("file", "viewonce", "voice", "doodle"):
                self.assertEqual(att_start(self.http, login, ORIGIN, {"group": gid}, kind, ct_size(10)).status_code, 404)
            self.assertEqual(att_put(self.http, login, ORIGIN, pending, 0, b"x" * ct_size(10)).status_code, 404)
            self.assertEqual(att_finish(self.http, login, ORIGIN, pending).status_code, 404)
            for url in ("/a/" + file_att, bob_url):
                got = self.get(login, url)
                self.assertEqual(got.status_code, 404)
                self.assertNotIn(SECRET.encode(), got.data)
            # the Chats list shows them no group (Carol only her invite card)
            lst = c.emit("g_list", callback=True)
            self.assertEqual(lst["groups"], [])
            if c is carol:
                (card,) = lst["invites"]
                self.assertEqual(set(card), {"id", "name", "emoji", "members", "inviter", "inviter_name", "inviter_is_bot",
                                             "created_at", "expires_at"})
                self.assertNotIn(gid, json.dumps(card))   # not even the group id
                self.assertEqual(card["members"], 2)
            else:
                self.assertEqual(lst["invites"], [])

        # nothing changed: no new members, no rename, nobody removed or muted
        info = alice.emit("g_info", {"group": gid}, callback=True)
        self.assertEqual(info["group"]["name"], GROUP_NAME)
        self.assertEqual(len(info["members"]), 2)
        self.assertFalse(bob.emit("g_history", {"group": gid}, callback=True)["messages"][-1]["sealed_reactions"])
        self.assertEqual(self.wait(lambda: bool(self.get(BOB, "/a/" + file_att).status_code == 200)), True)

        # more activity in the group, of every kind
        g_send(alice, gid)
        self.assertTrue(g_react(bob, gid, mid)["ok"])
        self.assertTrue(g_vote(bob, gid, poll)["ok"])
        alice.emit("g_poll_close", {"group": gid, "id": poll}, callback=True)
        bob.emit("g_typing", {"group": gid})
        bob.emit("g_seen", {"group": gid, "id": mid}, callback=True)
        alice.emit("g_rename", {"group": gid, "name": GROUP_NAME + "!", "emoji": ""}, callback=True)
        alice.emit("g_invite", {"group": gid, "uids": [self.uid(alice, MALLORY)]}, callback=True)
        self.assertTrue(self.events(bob, "g_message"))   # members do get it

        for who, c in (("carol", carol), ("dave", dave), ("mallory", mallory), ("admin", admin)):
            got = self.events(c)
            names = [n for n, _ in got]
            self.assertFalse([n for n in names if n.startswith("g_") and n != "g_invites_changed"], (who, names))
            blob = json.dumps([a for _, a in got], ensure_ascii=False)
            self.assertNotIn(SECRET, blob, who)
            self.assertNotIn(gid, blob, who)
            self.assertNotIn(GROUP_NAME, blob, who)
        # Mallory was just invited: a content-free nudge, and only now does the card appear
        self.assertEqual(mallory.emit("g_list", callback=True)["invites"][0]["name"], GROUP_NAME + "!")

    def test_invitee_cant_use_someone_elses_invite(self):
        alice, carol, mallory = (self.client(x) for x in (ALICE, CAROL, MALLORY))
        gid = self.create(alice, invite=(CAROL,))
        inv = carol.emit("g_list", callback=True)["invites"][0]["id"]
        self.assertEqual(mallory.emit("g_invite_accept", {"invite": inv}, callback=True)["error"], "not_found")
        self.assertEqual(mallory.emit("g_invite_decline", {"invite": inv}, callback=True)["error"], "not_found")
        self.assertEqual(mallory.emit("g_invite_accept", {"invite": gid}, callback=True)["error"], "not_found")
        for bad in (None, 5, "x", "A" * 24, {"$ne": 1}):
            self.assertEqual(carol.emit("g_invite_accept", {"invite": bad}, callback=True)["error"], "not_found")
        # still valid for Carol
        self.assertTrue(carol.emit("g_invite_accept", {"invite": inv}, callback=True)["ok"])
        self.assertEqual(carol.emit("g_invite_accept", {"invite": inv}, callback=True)["error"], "not_found")

    def test_removed_members_other_sockets_leave_the_room(self):
        alice = self.client(ALICE)
        bob_phone, bob_laptop = self.client(BOB), self.client(BOB)
        gid = self.create(alice, invite=(BOB,))
        self.accept(bob_phone)
        g_send(alice, gid)
        self.assertTrue(self.events(bob_laptop, "g_message"))   # the other socket joined too
        self.assertTrue(alice.emit("g_remove", {"group": gid, "uid": self.uid(alice, BOB)}, callback=True)["ok"])
        for c in (bob_phone, bob_laptop):
            got = self.events(c)
            self.assertIn(("g_gone", {"group": gid, "reason": "removed"}), got)
        g_send(alice, gid)
        alice.emit("g_typing", {"group": gid})
        for c in (bob_phone, bob_laptop):
            self.assertNotIn(SECRET, json.dumps(self.events(c)))
        # and a reconnect doesn't put him back
        again = self.client(BOB)
        g_send(alice, gid)
        self.assertEqual(self.events(again, "g_message"), [])
        self.assertIn("Bob was removed".lower(), " ".join(self.system_lines(alice, gid)).lower())

    def test_invite_rules(self):
        alice, bob, carol, mallory = (self.client(x) for x in (ALICE, BOB, CAROL, MALLORY))
        gid = self.create(alice, invite=(BOB,))
        self.accept(bob)
        # any member can invite; not twice, not a member, not themselves
        self.assertTrue(bob.emit("g_invite", {"group": gid, "uids": [self.uid(bob, CAROL)]}, callback=True)["ok"])
        self.assertEqual(alice.emit("g_invite", {"group": gid, "uids": [self.uid(alice, CAROL)]}, callback=True)["error"],
                         "already_invited")
        self.assertEqual(alice.emit("g_invite", {"group": gid, "uids": [self.uid(alice, BOB)]}, callback=True)["error"],
                         "already_member")
        dave_uid = self.uid(alice, DAVE)
        cands = {u["name"] for u in bob.emit("g_candidates", {"group": gid}, callback=True)["users"]}
        self.assertEqual(cands, {"dave", "mallory", "admin"})
        # blocks either way
        self.assertTrue(mallory.emit("dm_block", {"uid": self.uid(mallory, BOB)}, callback=True)["ok"])
        self.assertEqual(bob.emit("g_invite", {"group": gid, "uids": [self.uid(bob, MALLORY)]}, callback=True)["error"],
                         "blocked")
        self.assertNotIn("mallory", {u["name"] for u in bob.emit("g_candidates", {"group": gid}, callback=True)["users"]})
        self.assertTrue(alice.emit("dm_block", {"uid": dave_uid}, callback=True)["ok"])
        self.assertEqual(alice.emit("g_invite", {"group": gid, "uids": [dave_uid]}, callback=True)["error"],
                         "blocked")
        # forged uids
        self.assertFalse(alice.emit("g_invite", {"group": gid, "uids": ["nope", 5, None]}, callback=True)["ok"])
        # the card shows who invited
        card = carol.emit("g_list", callback=True)["invites"][0]
        self.assertEqual(card["inviter_name"], "bob")
        # declining tells nobody
        bob.get_received()
        alice.get_received()
        self.assertTrue(carol.emit("g_invite_decline", {"invite": card["id"]}, callback=True)["ok"])
        self.assertEqual(carol.emit("g_list", callback=True)["invites"], [])
        self.assertEqual([n for n, _ in self.events(bob) + self.events(alice) if n.startswith("g_")], [])
        # names and emoji are validated
        for bad in ({"name": ""}, {"name": "x" * 41}, {"name": "ok", "emoji": "ab"},
                    {"name": "ok", "emoji": "🎉🎉"}, {"name": "ok", "emoji": 5}, {"name": 5}):
            self.assertFalse(alice.emit("g_create", bad, callback=True)["ok"], bad)
        for good in ("👍🏽", "🇳🇱", "👨‍👩‍👧", "1️⃣", ""):
            self.assertTrue(alice.emit("g_create", {"name": "ok", "emoji": good}, callback=True)["ok"], good)

    def test_invite_expiry(self):
        alice, carol = self.client(ALICE), self.client(CAROL)
        old = groupsmod.INVITE_LIFETIME_S
        groupsmod.INVITE_LIFETIME_S = 1
        try:
            self.create(alice, invite=(CAROL,))
        finally:
            groupsmod.INVITE_LIFETIME_S = old
        inv = carol.emit("g_list", callback=True)["invites"]
        self.assertEqual(len(inv), 1)
        time.sleep(1.2)
        # expired: not shown, can't be accepted, and the sweeper deletes the row
        self.assertEqual(carol.emit("g_list", callback=True)["invites"], [])
        self.assertEqual(carol.emit("g_invite_accept", {"invite": inv[0]["id"]}, callback=True)["error"], "not_found")
        db = sqlite3.connect(self.cfg.db_path)
        self.assertTrue(self.wait(lambda: db.execute("SELECT COUNT(*) FROM group_invites").fetchone()[0] == 0))

    def test_group_full_and_too_many_groups(self):
        self.cfg.group_max_members = 3
        self.cfg.max_groups_per_user = 2
        self.app, self.sio = create_app(self.cfg)
        alice, bob, carol, dave, mallory = (self.client(x) for x in (ALICE, BOB, CAROL, DAVE, MALLORY))
        gid = self.create(alice, invite=(BOB, CAROL, DAVE))   # invites can outnumber the seats
        self.accept(bob)
        self.accept(carol)
        self.assertEqual(dave.emit("g_invite_accept", {"invite": dave.emit("g_list", callback=True)["invites"][0]["id"]},
                                   callback=True)["error"], "group_full")
        self.assertEqual(alice.emit("g_invite", {"group": gid, "uids": [self.uid(alice, MALLORY)]}, callback=True)["error"],
                         "group_full")
        # a seat frees up: Dave's invite still works
        self.assertTrue(carol.emit("g_leave", {"group": gid}, callback=True)["ok"])
        self.accept(dave)
        # two groups each at most
        self.create(alice, name="Second")
        self.assertEqual(alice.emit("g_create", {"name": "Third"}, callback=True)["error"], "too_many_groups")
        self.create(mallory, name="M1", invite=(ALICE, BOB))
        self.assertEqual(alice.emit("g_invite_accept", {"invite": alice.emit("g_list", callback=True)["invites"][0]["id"]},
                                    callback=True)["error"], "too_many_groups")
        self.accept(bob)   # Bob was only in one; now two
        self.assertEqual(bob.emit("g_create", {"name": "B3"}, callback=True)["error"], "too_many_groups")

    def test_owner_handoff_and_controls(self):
        alice, bob, carol = (self.client(x) for x in (ALICE, BOB, CAROL))
        gid = self.create(alice, invite=(BOB, CAROL))
        self.accept(bob)
        time.sleep(0.01)
        self.accept(carol)
        # only the owner renames, removes or deletes
        self.assertEqual(bob.emit("g_rename", {"group": gid, "name": "mine"}, callback=True)["error"], "forbidden")
        self.assertEqual(bob.emit("g_remove", {"group": gid, "uid": self.uid(bob, CAROL)}, callback=True)["error"],
                         "forbidden")
        self.assertEqual(bob.emit("g_delete", {"group": gid}, callback=True)["error"], "forbidden")
        alice_uid = self.uid(bob, ALICE)
        self.assertEqual(alice.emit("g_remove", {"group": gid, "uid": alice_uid}, callback=True)["error"], "self")
        self.assertTrue(alice.emit("g_rename", {"group": gid, "name": "Renamed", "emoji": "🎈"}, callback=True)["ok"])
        self.assertEqual(bob.emit("g_info", {"group": gid}, callback=True)["group"]["emoji"], "🎈")
        # the owner leaves: the longest-standing member (Bob) takes over
        self.assertTrue(alice.emit("g_leave", {"group": gid}, callback=True)["ok"])
        info = bob.emit("g_info", {"group": gid}, callback=True)
        self.assertTrue(info["group"]["owner"])
        self.assertEqual([m["owner"] for m in info["members"]], [True, False])
        self.assertEqual(alice.emit("g_info", {"group": gid}, callback=True)["error"], "not_found")
        lines = self.system_lines(bob, gid)
        # Bob's history starts when he joined (Phase E2): not the "created" line
        self.assertNotIn("alice created the group", lines)
        self.assertIn("bob joined", lines)
        self.assertIn("alice renamed the group to \u201cRenamed\u201d", lines)
        self.assertIn("alice left", lines)
        self.assertIn("bob is now the owner", lines)
        self.assertTrue(bob.emit("g_rename", {"group": gid, "name": "Bob's"}, callback=True)["ok"])
        # system lines can't be reacted to, reported or replied to
        sys_id = next(m["id"] for m in bob.emit("g_history", {"group": gid}, callback=True)["messages"]
                      if m["kind"] == "system")
        self.assertFalse(g_react(carol, gid, sys_id)["ok"])
        self.assertFalse(carol.emit("g_report", {"group": gid, "id": sys_id}, callback=True)["ok"])

    def test_last_member_leaving_deletes_everything(self):
        alice, bob = self.client(ALICE), self.client(BOB)
        gid = self.create(alice, invite=(BOB,))
        self.accept(bob)
        _, att = self.attach(alice, ALICE, gid)
        self.attach(bob, BOB, gid, "viewonce")
        self.assertEqual(len(self.files_on_disk()), 2)
        self.assertTrue(bob.emit("g_leave", {"group": gid}, callback=True)["ok"])
        self.assertEqual(self.get(BOB, "/a/" + att).status_code, 404)   # cut off at once
        self.assertEqual(len(self.files_on_disk()), 2)                  # Alice is still in
        r = alice.emit("g_leave", {"group": gid}, callback=True)
        self.assertTrue(r["ok"] and r["deleted"])
        self.assertTrue(self.wait(lambda: self.files_on_disk() == []), self.files_on_disk())
        db = sqlite3.connect(self.cfg.db_path)
        for table in ("groups", "group_members", "group_invites", "g_messages", "g_reads"):
            self.assertEqual(db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], 0, table)
        self.assertEqual(db.execute("SELECT COUNT(*) FROM attachments").fetchone()[0], 0)

    def test_owner_deletes_group(self):
        alice, bob = self.client(ALICE), self.client(BOB)
        gid = self.create(alice, invite=(BOB, CAROL))
        self.accept(bob)
        self.attach(bob, BOB, gid)
        self.assertTrue(alice.emit("g_delete", {"group": gid}, callback=True)["ok"])
        self.assertIn(("g_gone", {"group": gid, "reason": "deleted"}), self.events(bob))
        self.assertTrue(self.wait(lambda: self.files_on_disk() == []))
        self.assertEqual(bob.emit("g_history", {"group": gid}, callback=True)["error"], "not_found")
        self.assertEqual(self.client(CAROL).emit("g_list", callback=True)["invites"], [])

    def test_allowlist_removal(self):
        alice, bob, admin = self.client(ALICE), self.client(BOB), self.client(ADMIN)
        gid = self.create(alice, invite=(BOB,))
        self.accept(bob)
        other = self.create(alice, name="Other", invite=(BOB,))   # a pending invite for Bob
        self.assertTrue(admin.emit("admin_remove_user", {"login": BOB}, callback=True)["ok"])
        info = alice.emit("g_info", {"group": gid}, callback=True)
        self.assertEqual([m["name"] for m in info["members"]], ["alice"])
        # the watchdog thread may be the one that takes Bob out: wait for its line
        self.assertTrue(self.wait(lambda: "bob was removed" in self.system_lines(alice, gid)))
        db = sqlite3.connect(self.cfg.db_path)
        self.assertEqual(db.execute("SELECT COUNT(*) FROM group_invites WHERE invitee_login = ?", (BOB,)).fetchone()[0], 0)
        self.assertEqual(db.execute("SELECT COUNT(*) FROM group_members WHERE login = ?", (BOB,)).fetchone()[0], 0)
        self.assertTrue(other)
        # a hand-edited allowlist works too: Dave is hidden at once, and taken
        # out before the group's next event goes anywhere (or by the sweeper)
        self.accept_after_invite(alice, gid, DAVE)
        self.assertEqual(len(alice.emit("g_info", {"group": gid}, callback=True)["members"]), 2)
        (self.tmp / "allowlist.txt").write_text(f"{ALICE}\n{CAROL}\n{MALLORY}\n")
        self.assertEqual(len(alice.emit("g_info", {"group": gid}, callback=True)["members"]), 1)
        g_send(alice, gid)
        self.assertEqual(db.execute("SELECT COUNT(*) FROM group_members WHERE login = ?", (DAVE,)).fetchone()[0], 0)
        self.assertIn("dave was removed", self.system_lines(alice, gid))

    def test_allowlist_removal_deletes_invites_they_sent(self):
        alice, bob, carol, dave, admin = (self.client(x) for x in (ALICE, BOB, CAROL, DAVE, ADMIN))
        gid = self.create(alice, invite=(BOB,))
        self.accept(bob)
        # Bob invites Carol and Dave, then leaves the group himself (so he's in no group)
        self.assertTrue(bob.emit("g_invite", {"group": gid, "uids": [self.uid(bob, CAROL), self.uid(bob, DAVE)]},
                                 callback=True)["ok"])
        alice.emit("g_invite", {"group": gid, "uids": [self.uid(alice, MALLORY)]}, callback=True)   # not Bob's
        self.assertEqual(len(carol.emit("g_list", callback=True)["invites"]), 1)
        carol.get_received()
        self.assertTrue(admin.emit("admin_remove_user", {"login": BOB}, callback=True)["ok"])
        db = sqlite3.connect(self.cfg.db_path)
        self.assertEqual(db.execute("SELECT COUNT(*) FROM group_invites WHERE inviter_login = ?", (BOB,)).fetchone()[0], 0)
        self.assertEqual(carol.emit("g_list", callback=True)["invites"], [])
        self.assertEqual(dave.emit("g_list", callback=True)["invites"], [])
        self.assertIn("g_invites_changed", [n for n, _ in self.events(carol)])   # her card refreshes live
        self.assertEqual(len(self.client(MALLORY).emit("g_list", callback=True)["invites"]), 1)   # Alice's stays

        # the same when the allowlist file is edited by hand and the inviter is in no group
        self.assertTrue(carol.emit("g_invite", {"group": gid, "uids": [self.uid(carol, DAVE)]}, callback=True)["error"]
                        == "not_found")   # Carol isn't a member
        self.assertTrue(alice.emit("g_invite", {"group": gid, "uids": [self.uid(alice, CAROL)]}, callback=True)["ok"])
        self.accept(carol)
        self.assertTrue(carol.emit("g_invite", {"group": gid, "uids": [self.uid(carol, DAVE)]}, callback=True)["ok"])
        self.assertTrue(carol.emit("g_leave", {"group": gid}, callback=True)["ok"])
        self.assertEqual(len(dave.emit("g_list", callback=True)["invites"]), 1)
        (self.tmp / "allowlist.txt").write_text(f"{ALICE}\n{DAVE}\n{MALLORY}\n")
        self.assertTrue(self.wait(lambda: db.execute("SELECT COUNT(*) FROM group_invites WHERE inviter_login = ?",
                                                     (CAROL,)).fetchone()[0] == 0, timeout=8))
        self.assertEqual(dave.emit("g_list", callback=True)["invites"], [])

    def accept_after_invite(self, inviter, gid, login):
        self.assertTrue(inviter.emit("g_invite", {"group": gid, "uids": [self.uid(inviter, login)]}, callback=True)["ok"])
        c = self.client(login)
        self.accept(c)
        c.disconnect()

    def test_everyone_room_is_gone(self):
        alice = self.client(ALICE)
        hello = self.sio.test_client(self.app, headers={"Tailscale-User-Login": ALICE, "Origin": ORIGIN})
        welcome = [e["args"][0] for e in hello.get_received() if e["name"] == "hello"][0]
        self.assertNotIn("messages", welcome)
        for event in ("send", "post", "vote", "poll_close", "viewonce_open", "react", "typing", "seen"):
            self.assertEqual(alice.emit(event, {"body": "hi", "id": 1}, callback=True), {"ok": False, "error": "gone"})
        r = self.http.post("/api/attach", data=b"x", headers={"Tailscale-User-Login": ALICE, "Origin": ORIGIN,
                                                               "X-Tailgate": "1", "X-Filename": "a.txt"})
        self.assertEqual(r.status_code, 404)   # the old plaintext route is gone (Phase E3)
        r = att_start(self.http, ALICE, ORIGIN, {}, "file", ct_size(1))
        self.assertEqual(r.status_code, 400)   # no group or DM named: nowhere to send it
        self.assertEqual(self.files_on_disk(), [])

    def test_migration_empties_the_everyone_room(self):
        from tailgate.db import Database
        db = Database(self.cfg.db_path)
        self.chat_dir.mkdir(parents=True, exist_ok=True)
        old = self.chat_dir / ("0" * 32)
        old.write_bytes(b"old")
        db.add_message(ALICE, SECRET, 3600, attachment={"id": "att1", "kind": "file", "storage_name": old.name,
                                                        "mime": "text/plain", "name": "a.txt", "size": 3})
        db.add_message(BOB, SECRET, 3600)
        raw = sqlite3.connect(self.cfg.db_path)
        raw.execute("PRAGMA user_version=6")
        raw.commit()
        self.app, self.sio = create_app(self.cfg)   # restart
        self.assertEqual(raw.execute("SELECT COUNT(*) FROM messages").fetchone()[0], 0)
        self.assertEqual(raw.execute("PRAGMA user_version").fetchone()[0], 12)
        self.assertTrue(self.wait(lambda: not old.exists()))
        self.assertTrue(self.wait(lambda: raw.execute("SELECT COUNT(*) FROM attachments").fetchone()[0] == 0))
        self.assertEqual(self.get(ALICE, "/a/att1").status_code, 404)

    def test_seen_reads_and_unread(self):
        alice, bob = self.client(ALICE), self.client(BOB)
        gid = self.create(alice, invite=(BOB,))
        self.accept(bob)
        mid = g_send(alice, gid)["id"]
        g = next(x for x in bob.emit("g_list", callback=True)["groups"] if x["id"] == gid)
        self.assertTrue(g["unread"])
        self.assertEqual(g["last"]["body"], "")            # encrypted: the phone decrypts its preview
        self.assertEqual(g["last"]["data"], {"type": "text"})
        self.assertEqual(g["last"]["envelope"]["v"], 3)
        self.assertTrue(bob.emit("g_seen", {"group": gid, "id": mid}, callback=True)["ok"])
        self.assertFalse(next(x for x in bob.emit("g_list", callback=True)["groups"] if x["id"] == gid)["unread"])
        seen = alice.emit("g_history", {"group": gid}, callback=True)["seen"]
        self.assertEqual(seen[self.uid(alice, BOB)], mid)
        self.assertNotIn(BOB, json.dumps(seen))

    def test_pushes(self):
        alice, bob = self.client(ALICE), self.client(BOB)
        bob.emit("push_subscribe", {"endpoint": "https://web.push.apple.com/QH-g", "keys": {"p256dh": "B" * 87,
                                                                                          "auth": "A" * 22}}, callback=True)
        bob.emit("visibility", {"visible": False})
        gid = self.create(alice, invite=(BOB,))
        self.assertTrue(self.wait(lambda: [k for _, k in self.captured] == ["invite"]))
        self.accept(bob)
        g_send(alice, gid)
        self.assertTrue(self.wait(lambda: [k for _, k in self.captured] == ["invite", "chat"]))
        for payload, kind in self.captured:
            data = json.loads(payload)
            self.assertEqual(data["body"], {"invite": "New group invite", "chat": "New message in a group"}[kind])
            for bad in (SECRET, GROUP_NAME, gid, "alice", "🧺"):
                self.assertNotIn(bad, payload)


if __name__ == "__main__":
    unittest.main()
