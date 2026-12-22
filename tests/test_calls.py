"""1:1 voice calls: the server is the referee.

Run from the repo root:  .venv/bin/python -m unittest discover -s tests -v

A non-participant can't start a call into someone else's DM, can't accept,
decline, signal, hang up, resume or fetch TURN credentials for a call
they're not in, and never receives a call event. Blocked users can't call,
and a block mid-ring ends the call. One call per person ("busy"). TURN
credentials go only to the two bound sockets of an ACTIVE call and expire
after an hour. Signals are relayed only to the callee socket that accepted.
Ring timeout, the reconnect grace, the DM log lines, and the call push,
which carries nothing about the caller.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import shutil
import tempfile
import time
import unittest
from pathlib import Path

from tailgate import calls as callsmod, push as pushmod
from e2ee_helpers import call_envelope, device_of, dm_devices, register
from tailgate.app import create_app
from tailgate.config import Config

ORIGIN = "https://tailgate.test"
ALICE = "alice@example.com"       # caller
BOB = "bob@example.com"           # callee
CAROL = "carol@example.com"       # someone else with her own DM with Alice
MALLORY = "mallory@example.com"   # on Orbit, in no call
ADMIN = "admin@example.com"
TURN_HOST = "100.101.102.103"
TURN_SECRET = "f" * 64
ENDPOINT = "https://web.push.apple.com/QGcallTest"
# Phase E5: plaintext signals as they were before (now always refused)
OFFER = {"type": "offer", "sdp": "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\n"}
ANSWER = {"type": "answer", "sdp": "v=0\r\no=- 3 4 IN IP4 127.0.0.1\r\ns=-\r\n"}
CAND = {"type": "candidate", "candidate": {"candidate": "candidate:1 1 udp 1 100.101.102.103 49170 typ relay",
                                           "sdpMid": "0", "sdpMLineIndex": 0}}
CALL_EVENTS = {"call_ringing", "call_accepted", "call_ended", "call_signal", "call_peer_away", "call_peer_back"}


class CallsTest(unittest.TestCase):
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
        cfg.rate_limit_count = 200
        cfg.turn_host, cfg.turn_secret = TURN_HOST, TURN_SECRET
        cfg.calls_on = True
        self.cfg = cfg
        self.saved = (callsmod.RING_TIMEOUT_S, callsmod.RECONNECT_GRACE_S)
        self.app, self.sio = create_app(cfg)
        self.captured = []
        pushmod.LAST_INSTANCE.send_func = lambda sub, payload, kind: self.captured.append((payload, kind))

    def tearDown(self):
        callsmod.RING_TIMEOUT_S, callsmod.RECONNECT_GRACE_S = self.saved
        shutil.rmtree(self.tmp, ignore_errors=True)

    # ---- helpers ----

    def client(self, login):
        c = self.sio.test_client(self.app, headers={"Tailscale-User-Login": login, "Origin": ORIGIN})
        self.assertTrue(c.is_connected())
        self.assertTrue(c.emit("agree_rules", {"version": self.cfg.rules_version}, callback=True)["ok"])
        c.get_received()
        return c

    @staticmethod
    def uid(c, login):
        name = login.split("@")[0]
        return next(u["uid"] for u in c.emit("dm_contacts", callback=True)["users"] if u["name"] == name)

    def conv(self, a, b_login):
        r = a.emit("dm_open", {"uid": self.uid(a, b_login)}, callback=True)
        self.assertTrue(r["ok"], r)
        return r["conversation"]["id"]

    @staticmethod
    def events(c):
        return [(e["name"], e["args"][0] if e["args"] else None) for e in c.get_received()]

    def call_events(self, c):
        return [(n, a) for n, a in self.events(c) if n in CALL_EVENTS]

    def ring(self, alice, conv):
        r = alice.emit("call_start", {"conv": conv}, callback=True)
        self.assertTrue(r["ok"], r)
        return r["call"]

    def wait(self, cond, timeout=5.0):
        end = time.time() + timeout
        while time.time() < end:
            if cond():
                return True
            time.sleep(0.05)
        return False

    def history(self, c, conv):
        return c.emit("dm_history", {"conv": conv}, callback=True)["messages"]

    def setup_call(self):
        alice, bob, mallory = self.client(ALICE), self.client(BOB), self.client(MALLORY)
        for c in (alice, bob, mallory):
            device_of(c)
        conv = self.conv(alice, BOB)
        bob.get_received()
        alice.get_received()
        self.conv_id = conv
        return alice, bob, mallory, conv

    def sig(self, c, cid, kind, n=1, *, recipients=None, conv=None, **over):
        """call_signal with a shape-valid scope "call" envelope from c's
        device, addressed (by default) to both people's current devices."""
        conv = conv or self.conv_id
        ids = recipients if recipients is not None else dm_devices(c, conv)
        env = call_envelope(cid, conv, device_of(c)["device_id"], ids, kind, n, over=over)
        return c.emit("call_signal", {"call": cid, "envelope": env}, callback=True), env

    # ---- authorization ----

    def test_non_participant_cant_start_a_call_in_someone_elses_dm(self):
        alice, bob, mallory, conv = self.setup_call()
        r = mallory.emit("call_start", {"conv": conv}, callback=True)
        self.assertEqual(r, {"ok": False, "error": "not_found"})
        for bad in (None, "x", 42, conv[:-1] + ("A" if conv[-1] != "A" else "B"), {"conv": conv}):
            self.assertFalse(mallory.emit("call_start", {"conv": bad}, callback=True)["ok"])
        self.assertFalse(mallory.emit("call_start", "nope", callback=True)["ok"])
        self.assertEqual(self.call_events(alice) + self.call_events(bob), [])
        self.assertEqual(self.sio_calls(), {})

    @staticmethod
    def sio_calls():
        return callsmod.LAST_INSTANCE.snapshot()["calls"]

    def test_non_participant_cant_touch_a_call_and_never_hears_of_it(self):
        alice, bob, mallory, conv = self.setup_call()
        bob2 = self.client(BOB)            # Bob's second device
        cid = self.ring(alice, conv)
        names = [n for n, _ in self.call_events(bob)]
        self.assertEqual(names, ["call_ringing"])
        self.assertEqual([n for n, _ in self.call_events(bob2)], ["call_ringing"])
        for ev, extra in (("call_accept", {}), ("call_decline", {}), ("call_cancel", {}), ("call_hangup", {}),
                          ("call_signal", {"signal": OFFER}), ("call_signal", {"envelope": {}}),
                          ("call_turn", {}), ("call_resume", {"token": "A" * 22})):
            r = mallory.emit(ev, {"call": cid, **extra}, callback=True)
            self.assertEqual(r, {"ok": False, "error": "not_found"}, ev)
        # the call is still ringing, untouched
        self.assertEqual(self.sio_calls()[cid].state, "ringing")

        self.assertTrue(bob.emit("call_accept", {"call": cid}, callback=True)["ok"])
        self.assertTrue(self.sig(alice, cid, "offer")[0]["ok"])
        env = call_envelope(cid, conv, device_of(mallory)["device_id"], dm_devices(alice, conv), "answer")
        for ev, extra in (("call_signal", {"signal": ANSWER}), ("call_signal", {"signal": CAND}),
                          ("call_signal", {"envelope": env}),
                          ("call_hangup", {}), ("call_turn", {}), ("call_accept", {})):
            r = mallory.emit(ev, {"call": cid, **extra}, callback=True)
            self.assertEqual(r, {"ok": False, "error": "not_found"}, ev)
        self.assertEqual(self.sio_calls()[cid].state, "active")
        self.assertTrue(alice.emit("call_hangup", {"call": cid}, callback=True)["ok"])
        # Mallory never received a single call event, nor the log line
        evs = self.events(mallory)
        self.assertEqual([n for n, _ in evs if n in CALL_EVENTS or n.startswith("call")], [])
        self.assertFalse(any(n == "dm_message" for n, _ in evs))

    def test_blocked_user_cant_call_either_way(self):
        alice, bob, mallory, conv = self.setup_call()
        self.assertTrue(bob.emit("dm_block", {"uid": self.uid(bob, ALICE)}, callback=True)["ok"])
        self.assertEqual(alice.emit("call_start", {"conv": conv}, callback=True)["error"], "cant_message")
        self.assertEqual(bob.emit("call_start", {"conv": conv}, callback=True)["error"], "blocked")
        self.assertEqual(self.call_events(bob), [])

    def test_block_mid_ring_ends_the_call(self):
        alice, bob, mallory, conv = self.setup_call()
        cid = self.ring(alice, conv)
        bob.get_received()
        self.assertTrue(bob.emit("dm_block", {"uid": self.uid(bob, ALICE)}, callback=True)["ok"])
        self.assertNotIn(cid, self.sio_calls())
        self.assertIn(("call_ended", {"call": cid, "reason": "blocked"}), self.call_events(alice))
        self.assertFalse(bob.emit("call_accept", {"call": cid}, callback=True)["ok"])

    def test_busy_one_call_per_person(self):
        alice, bob, mallory, conv = self.setup_call()
        carol = self.client(CAROL)
        conv_ac = self.conv(carol, ALICE)
        conv_bm = self.conv(mallory, BOB)
        self.ring(alice, conv)
        self.assertEqual(carol.emit("call_start", {"conv": conv_ac}, callback=True)["error"], "busy")
        self.assertEqual(mallory.emit("call_start", {"conv": conv_bm}, callback=True)["error"], "busy")
        self.assertEqual(alice.emit("call_start", {"conv": conv_ac}, callback=True)["error"], "already_in_call")

    def test_call_start_rate_limited(self):
        alice, bob, mallory, conv = self.setup_call()
        for _ in range(callsmod.CALL_START_PER_MIN):
            cid = self.ring(alice, conv)
            self.assertTrue(alice.emit("call_cancel", {"call": cid}, callback=True)["ok"])
        self.assertEqual(alice.emit("call_start", {"conv": conv}, callback=True)["error"], "rate_limited")

    def test_removed_user_cant_be_called(self):
        alice, bob, mallory, conv = self.setup_call()
        (self.tmp / "allowlist.txt").write_text("\n".join([ALICE, CAROL, MALLORY]) + "\n")
        time.sleep(1.1)   # the allowlist file is re-read by mtime
        self.assertEqual(alice.emit("call_start", {"conv": conv}, callback=True)["error"], "user_removed")

    def test_calls_off_without_turn_config(self):
        alice, bob, mallory, conv = self.setup_call()
        self.cfg.turn_secret = ""
        self.assertEqual(alice.emit("call_start", {"conv": conv}, callback=True)["error"], "calls_off")

    def test_calls_switched_off_refuses_everything_and_nothing_reaches_the_callee(self):
        # [calls] enabled = false (the default): the server refuses; hiding the button isn't the check
        alice, bob, mallory, conv = self.setup_call()
        # a call that was active before the switch (as if from before a restart)
        cid = self.ring(alice, conv)
        token = bob.emit("call_accept", {"call": cid}, callback=True)["token"]
        self.call_events(alice), self.call_events(bob)
        self.captured.clear()

        self.cfg.calls_on = False
        off = {"ok": False, "error": "calls_disabled"}
        self.assertEqual(alice.emit("call_start", {"conv": conv}, callback=True), off)
        self.assertEqual(alice.emit("call_turn", {"call": cid}, callback=True), off)
        self.assertEqual(bob.emit("call_turn", {"call": cid}, callback=True), off)
        bob2 = self.client(BOB)
        self.assertEqual(bob2.emit("call_resume", {"call": cid, "token": token}, callback=True), off)
        self.assertEqual(bob2.emit("call_accept", {"call": cid}, callback=True), off)
        conv2 = self.conv(bob, CAROL)
        carol = self.client(CAROL)
        self.assertEqual(bob.emit("call_start", {"conv": conv2}, callback=True), off)
        # nothing rang, no credentials anywhere, no push, no log line
        time.sleep(0.3)
        for c in (alice, bob, bob2, carol, mallory):
            evs = self.events(c)
            self.assertEqual([n for n, _ in evs if n in CALL_EVENTS], [])
            self.assertNotIn(TURN_SECRET, json.dumps(evs))
            self.assertNotIn('"turn"', json.dumps(evs))
        self.assertEqual(self.captured, [])
        hist = carol.emit("dm_history", {"conv": conv2}, callback=True)["messages"]
        self.assertEqual([m for m in hist if m["kind"] == "system"], [])
        # the app hears calls are off (the button stays and shows a notice)
        fresh = self.sio.test_client(self.app, headers={"Tailscale-User-Login": ALICE, "Origin": ORIGIN})
        hello = next(e["args"][0] for e in fresh.get_received() if e["name"] == "hello")
        self.assertIs(hello["calls"], False)
        fresh.disconnect()

        # switched back on (enabled = true + restart): calls work exactly as before
        self.cfg.calls_on = True
        self.assertTrue(alice.emit("call_turn", {"call": cid}, callback=True)["ok"])

    # ---- TURN credentials ----

    def test_turn_credentials_only_for_the_two_participants_of_an_active_call(self):
        alice, bob, mallory, conv = self.setup_call()
        bob2 = self.client(BOB)
        # never in page HTML or the hello payload
        page = self.app.test_client().get("/", headers={"Tailscale-User-Login": ALICE}).get_data(as_text=True)
        self.assertNotIn(TURN_HOST, page)
        self.assertNotIn(TURN_SECRET, page)
        fresh = self.sio.test_client(self.app, headers={"Tailscale-User-Login": ALICE, "Origin": ORIGIN})
        hello = next(e["args"][0] for e in fresh.get_received() if e["name"] == "hello")
        self.assertIs(hello["calls"], True)
        self.assertNotIn(TURN_HOST, json.dumps(hello))
        fresh.disconnect()

        cid = self.ring(alice, conv)
        start = time.time()
        # ringing: nobody gets credentials yet
        self.assertFalse(alice.emit("call_turn", {"call": cid}, callback=True)["ok"])
        self.assertFalse(bob.emit("call_turn", {"call": cid}, callback=True)["ok"])
        self.assertFalse(any("turn" in (a or {}) for _, a in self.call_events(bob)))
        r = bob.emit("call_accept", {"call": cid}, callback=True)
        self.assertTrue(r["ok"])
        acc = [a for n, a in self.call_events(alice) if n == "call_accepted"]
        self.assertEqual(len(acc), 1)
        for turn in (r["turn"], acc[0]["turn"], alice.emit("call_turn", {"call": cid}, callback=True)["turn"]):
            self.assertEqual(turn["urls"], [f"turn:{TURN_HOST}:3478?transport=udp", f"turn:{TURN_HOST}:3478?transport=tcp"])
            expiry, opaque = turn["username"].split(":")
            self.assertTrue(start + 3600 - 5 <= int(expiry) <= time.time() + 3600 + 1)   # valid one hour
            self.assertNotIn("alice", opaque)
            self.assertNotIn("bob", opaque)
            want = base64.b64encode(hmac.new(TURN_SECRET.encode(), turn["username"].encode(), hashlib.sha1).digest()).decode()
            self.assertEqual(turn["credential"], want)
            self.assertNotIn(TURN_SECRET, json.dumps(turn))
        # Bob's other device (not the one that accepted) and Mallory get none
        self.assertFalse(bob2.emit("call_turn", {"call": cid}, callback=True)["ok"])
        self.assertFalse(mallory.emit("call_turn", {"call": cid}, callback=True)["ok"])
        self.assertFalse(any("turn" in json.dumps(a or {}) for _, a in self.events(bob2)))
        # after the call: none
        self.assertTrue(alice.emit("call_hangup", {"call": cid}, callback=True)["ok"])
        self.assertFalse(alice.emit("call_turn", {"call": cid}, callback=True)["ok"])
        self.assertFalse(bob.emit("call_turn", {"call": cid}, callback=True)["ok"])

    def test_turn_credentials_expire(self):
        t0 = 1_800_000_000
        c = callsmod.turn_credentials(TURN_SECRET, TURN_HOST, 3478, now=t0)
        expiry = int(c["username"].split(":")[0])
        self.assertEqual(expiry, t0 + 3600)
        self.assertEqual(c["expires_at"], (t0 + 3600) * 1000)
        # coturn refuses a username whose timestamp is in the past: a fresh
        # issue an hour later carries a later expiry, the old one is dead
        later = callsmod.turn_credentials(TURN_SECRET, TURN_HOST, 3478, now=t0 + 3601)
        self.assertGreater(int(later["username"].split(":")[0]), t0 + 3600)
        self.assertNotEqual(c["credential"], later["credential"])

    def test_turn_host_must_be_a_tailscale_address(self):
        import os
        from tailgate.config import load_config
        cfg_path = self.tmp / "c.toml"
        old = os.environ.get("TAILGATE_CONFIG")
        try:
            os.environ["TAILGATE_CONFIG"] = str(cfg_path)
            for host, good in (("100.101.102.103", True), ("192.168.1.20", False), ("8.8.8.8", False),
                               ("fivepi.local", False), ("fd7a:115c:a1e0::1", False), ("0.0.0.0", False)):
                cfg_path.write_text(f'[calls]\nenabled = true\nturn_host = "{host}"\nturn_secret = "{TURN_SECRET}"\n')
                if good:
                    self.assertTrue(load_config().calls_enabled)
                else:
                    with self.assertRaises(SystemExit):
                        load_config()
            cfg_path.write_text('[calls]\nturn_host = "100.101.102.103"\nturn_secret = "short"\n')
            with self.assertRaises(SystemExit):
                load_config()
            cfg_path.write_text('[calls]\nenabled = true\nturn_host = "100.101.102.103"\n')
            self.assertFalse(load_config().calls_enabled)
            # the switch: off by default, and must be a real boolean
            cfg_path.write_text(f'[calls]\nturn_host = "100.101.102.103"\nturn_secret = "{TURN_SECRET}"\n')
            self.assertFalse(load_config().calls_on)
            self.assertFalse(load_config().calls_enabled)
            cfg_path.write_text(f'[calls]\nenabled = "yes"\nturn_host = "100.101.102.103"\nturn_secret = "{TURN_SECRET}"\n')
            with self.assertRaises(SystemExit):
                load_config()
        finally:
            if old is None:
                os.environ.pop("TAILGATE_CONFIG", None)
            else:
                os.environ["TAILGATE_CONFIG"] = old

    # ---- signaling ----

    def test_signals_only_between_the_two_bound_sockets_and_relayed_verbatim(self):
        alice, bob, mallory, conv = self.setup_call()
        bob2 = self.client(BOB)
        register(bob2)    # Bob's second phone: its device is a recipient too
        cid = self.ring(alice, conv)
        # no signaling while ringing
        self.assertEqual(self.sig(alice, cid, "offer")[0]["error"], "not_found")
        self.assertTrue(bob.emit("call_accept", {"call": cid}, callback=True)["ok"])
        # Bob's other device stops ringing, and can't signal or accept
        self.assertIn(("call_ended", {"call": cid, "reason": "answered_elsewhere"}), self.call_events(bob2))
        self.assertEqual(self.sig(bob2, cid, "answer")[0]["error"], "not_found")
        self.assertFalse(bob2.emit("call_accept", {"call": cid}, callback=True)["ok"])
        self.assertFalse(bob2.emit("call_hangup", {"call": cid}, callback=True)["ok"])
        r1, offer = self.sig(alice, cid, "offer", 1)
        r2, cand = self.sig(alice, cid, "candidate", 2)
        self.assertTrue(r1["ok"] and r2["ok"])
        got = [a for n, a in self.call_events(bob) if n == "call_signal"]
        self.assertEqual(got, [{"call": cid, "envelope": offer}, {"call": cid, "envelope": cand}])
        # byte-for-byte: the same JSON text as sent
        self.assertEqual(json.dumps(got[0]["envelope"], sort_keys=True), json.dumps(offer, sort_keys=True))
        self.assertEqual([n for n, _ in self.call_events(bob2)], [])
        r, answer = self.sig(bob, cid, "answer")
        self.assertTrue(r["ok"], r)
        self.assertEqual([a for n, a in self.call_events(alice) if n == "call_signal"], [{"call": cid, "envelope": answer}])
        self.assertEqual(self.call_events(mallory), [])
        self.assertEqual(self.call_events(bob2), [])

    def test_plaintext_signals_are_refused(self):
        alice, bob, mallory, conv = self.setup_call()
        cid = self.ring(alice, conv)
        self.assertTrue(bob.emit("call_accept", {"call": cid}, callback=True)["ok"])
        _, env = self.sig(alice, cid, "offer")   # (accepted; used below with extra keys)
        bob.get_received()
        for payload in ({"signal": OFFER}, {"signal": CAND}, {"signal": {"type": "restart"}}, {},
                        {"envelope": env, "signal": OFFER}, {"envelope": env, "type": "offer"}):
            r = alice.emit("call_signal", {"call": cid, **payload}, callback=True)
            self.assertEqual(r, {"ok": False, "error": "encryption_required"}, payload)
        self.assertEqual(self.call_events(bob), [])

    def test_envelope_must_address_exactly_both_peoples_current_devices(self):
        alice, bob, mallory, conv = self.setup_call()
        cid = self.ring(alice, conv)
        self.assertTrue(bob.emit("call_accept", {"call": cid}, callback=True)["ok"])
        both = dm_devices(alice, conv)
        a_dev, b_dev, m_dev = (device_of(c)["device_id"] for c in (alice, bob, mallory))
        self.assertEqual(set(both), {a_dev, b_dev})
        self.assertEqual(self.sig(alice, cid, "offer", recipients=[a_dev])[0]["error"], "devices_changed")
        self.assertEqual(self.sig(alice, cid, "offer", recipients=[b_dev])[0]["error"], "devices_changed")
        self.assertEqual(self.sig(alice, cid, "offer", recipients=both + [m_dev])[0]["error"], "unknown_device")
        # a new device of Bob's appears: the old recipient list no longer fits
        bob3 = self.client(BOB)
        register(bob3)
        self.assertEqual(self.sig(alice, cid, "offer", recipients=both)[0]["error"], "devices_changed")
        self.assertTrue(self.sig(alice, cid, "offer")[0]["ok"])
        # the sender_device must be one of the sender's own devices
        self.assertEqual(self.sig(alice, cid, "candidate", 2, sender_device=b_dev)[0]["error"], "unknown_device")
        self.assertEqual(self.sig(alice, cid, "candidate", 2, sender_device=m_dev)[0]["error"], "unknown_device")

    def test_aad_must_name_this_call_and_its_dm(self):
        alice, bob, mallory, conv = self.setup_call()
        carol = self.client(CAROL)
        device_of(carol)
        other_conv = self.conv(alice, CAROL)
        cid = self.ring(alice, conv)
        self.assertTrue(bob.emit("call_accept", {"call": cid}, callback=True)["ok"])
        bob.get_received()
        self.assertEqual(self.sig(alice, cid, "offer", call="A" * 16)[0]["error"], "wrong_call")
        r, _ = self.sig(alice, cid, "offer")
        self.assertTrue(r["ok"])
        env = call_envelope(cid, other_conv, device_of(alice)["device_id"], dm_devices(alice, conv), "offer", 2)
        self.assertEqual(alice.emit("call_signal", {"call": cid, "envelope": env}, callback=True)["error"],
                         "wrong_conversation")
        for over in ({"scope": "dm"}, {"sig_type": "bogus"}, {"seq": 0}, {"seq": -1}, {"seq": True}, {"seq": "1"},
                     {"seq": 2 ** 31}, {"seq": None}, {"sig_type": None}, {"call": None}, {"extra": 1}, {"v": 2}):
            r, _ = self.sig(alice, cid, "candidate", 3, **over)
            self.assertFalse(r["ok"], over)
            self.assertIn(r["error"], ("bad_envelope", "wrong_call"), over)
        got = [a for n, a in self.call_events(bob) if n == "call_signal"]
        self.assertEqual(len(got), 1)

    def test_offer_only_from_caller_answer_only_from_callee(self):
        alice, bob, mallory, conv = self.setup_call()
        cid = self.ring(alice, conv)
        self.assertTrue(bob.emit("call_accept", {"call": cid}, callback=True)["ok"])
        self.assertEqual(self.sig(bob, cid, "offer")[0], {"ok": False, "error": "bad_signal"})
        self.assertEqual(self.sig(alice, cid, "answer")[0], {"ok": False, "error": "bad_signal"})
        for who, t in ((alice, "offer"), (alice, "candidate"), (alice, "restart"),
                       (bob, "answer"), (bob, "candidate"), (bob, "restart")):
            self.assertTrue(self.sig(who, cid, t, 5)[0]["ok"], (who, t))

    def test_oversized_signals_are_refused(self):
        alice, bob, mallory, conv = self.setup_call()
        cid = self.ring(alice, conv)
        self.assertTrue(bob.emit("call_accept", {"call": cid}, callback=True)["ok"])
        bob.get_received()
        ids = dm_devices(alice, conv)
        dev = device_of(alice)["device_id"]
        ok = call_envelope(cid, conv, dev, ids, "offer", ciphertext=b"x" * (17 * 1024))   # a big real SDP
        self.assertTrue(alice.emit("call_signal", {"call": cid, "envelope": ok}, callback=True)["ok"])
        big = call_envelope(cid, conv, dev, ids, "offer", 2, ciphertext=b"x" * (25 * 1024))
        self.assertEqual(alice.emit("call_signal", {"call": cid, "envelope": big}, callback=True)["error"], "too_long")
        for bad in (None, "x", [], {"v": 3}):
            r = alice.emit("call_signal", {"call": cid, "envelope": bad}, callback=True)
            self.assertEqual(r["error"], "bad_envelope", bad)
        self.assertEqual(len([1 for n, _ in self.call_events(bob) if n == "call_signal"]), 1)

    def test_signals_are_rate_limited(self):
        alice, bob, mallory, conv = self.setup_call()
        cid = self.ring(alice, conv)
        self.assertTrue(bob.emit("call_accept", {"call": cid}, callback=True)["ok"])
        ids = dm_devices(alice, conv)
        dev = device_of(alice)["device_id"]
        errors = []
        for i in range(callsmod.SIGNALS_PER_10S + 1):
            env = call_envelope(cid, conv, dev, ids, "candidate", i + 1)
            errors.append(alice.emit("call_signal", {"call": cid, "envelope": env}, callback=True).get("error"))
        self.assertEqual(errors[:-1], [None] * callsmod.SIGNALS_PER_10S)
        self.assertEqual(errors[-1], "rate_limited")

    def test_with_calls_off_signals_are_refused(self):
        alice, bob, mallory, conv = self.setup_call()
        cid = self.ring(alice, conv)
        self.assertTrue(bob.emit("call_accept", {"call": cid}, callback=True)["ok"])
        bob.get_received()
        self.cfg.calls_on = False
        self.assertEqual(self.sig(alice, cid, "offer")[0], {"ok": False, "error": "calls_disabled"})
        self.assertEqual(alice.emit("call_signal", {"call": cid, "signal": OFFER}, callback=True),
                         {"ok": False, "error": "calls_disabled"})
        self.assertEqual(self.call_events(bob), [])

    # ---- outcomes and the DM log ----

    def test_decline_cancel_and_hangup_write_log_lines(self):
        alice, bob, mallory, conv = self.setup_call()
        cid = self.ring(alice, conv)
        self.assertTrue(bob.emit("call_decline", {"call": cid}, callback=True)["ok"])
        self.assertIn(("call_ended", {"call": cid, "reason": "declined"}), self.call_events(alice))
        cid = self.ring(alice, conv)
        self.assertFalse(bob.emit("call_cancel", {"call": cid}, callback=True)["ok"])   # only the caller cancels
        self.assertTrue(alice.emit("call_cancel", {"call": cid}, callback=True)["ok"])
        self.assertIn(("call_ended", {"call": cid, "reason": "cancelled"}), self.call_events(bob))
        cid = self.ring(alice, conv)
        self.assertTrue(bob.emit("call_accept", {"call": cid}, callback=True)["ok"])
        self.sio_calls()[cid].answered_at -= 252   # 4:12
        self.assertTrue(bob.emit("call_hangup", {"call": cid}, callback=True)["ok"])
        self.assertIn(("call_ended", {"call": cid, "reason": "ended"}), self.call_events(alice))
        lines = [(m["kind"], m["body"]) for m in self.history(alice, conv)]
        self.assertEqual(lines, [("system", "Declined"), ("system", "Missed call"), ("system", "Voice call \u00b7 4:12")])
        msgs = self.history(bob, conv)
        self.assertTrue(all(m["expires_at"] > m["created_at"] for m in msgs))   # they expire like any message
        # no reactions or reports on log lines
        self.assertFalse(bob.emit("dm_react", {"conv": conv, "id": msgs[0]["id"], "emoji": "\U0001F525"}, callback=True)["ok"])
        self.assertFalse(bob.emit("dm_report", {"conv": conv, "id": msgs[0]["id"]}, callback=True)["ok"])
        # the missed call is unread for Bob; the others aren't
        lst = bob.emit("dm_list", callback=True)["conversations"]
        self.assertFalse(lst[0]["unread"])
        self.assertEqual(lst[0]["last"]["kind"], "system")

    def test_ring_timeout_is_a_missed_call(self):
        callsmod.RING_TIMEOUT_S = 0.3
        alice, bob, mallory, conv = self.setup_call()
        cid = self.ring(alice, conv)
        self.assertTrue(self.wait(lambda: cid not in self.sio_calls()))
        self.assertIn(("call_ended", {"call": cid, "reason": "missed"}), self.call_events(bob))
        self.assertEqual([m["body"] for m in self.history(bob, conv)], ["Missed call"])
        self.assertTrue(bob.emit("dm_list", callback=True)["conversations"][0]["unread"])
        self.assertFalse(bob.emit("call_accept", {"call": cid}, callback=True)["ok"])

    def test_disconnect_grace_and_resume(self):
        callsmod.RECONNECT_GRACE_S = 0.6
        alice, bob, mallory, conv = self.setup_call()
        cid = self.ring(alice, conv)
        r = bob.emit("call_accept", {"call": cid}, callback=True)
        token = r["token"]
        bob.disconnect()
        self.assertIn(("call_peer_away", {"call": cid}), self.call_events(alice))
        bob = self.client(BOB)
        # a wrong token (another device, a forger) can't take the call over
        self.assertFalse(bob.emit("call_resume", {"call": cid, "token": "B" * 22}, callback=True)["ok"])
        self.assertFalse(mallory.emit("call_resume", {"call": cid, "token": token}, callback=True)["ok"])
        r = bob.emit("call_resume", {"call": cid, "token": token}, callback=True)
        self.assertTrue(r["ok"] and r["state"] == "active" and "turn" in r)
        self.assertIn(("call_peer_back", {"call": cid}), self.call_events(alice))
        time.sleep(1.5)
        self.assertIn(cid, self.sio_calls())   # resumed in time: still on
        bob.disconnect()
        self.assertTrue(self.wait(lambda: cid not in self.sio_calls()))
        self.assertIn(("call_ended", {"call": cid, "reason": "ended"}), self.call_events(alice))

    def test_ringing_reaches_a_new_socket_of_the_callee(self):
        alice, bob, mallory, conv = self.setup_call()
        cid = self.ring(alice, conv)
        late = self.sio.test_client(self.app, headers={"Tailscale-User-Login": BOB, "Origin": ORIGIN})
        self.assertIn("call_ringing", [e["name"] for e in late.get_received()])
        self.assertTrue(late.emit("call_accept", {"call": cid}, callback=True)["ok"])

    def test_admin_removal_ends_the_call(self):
        alice, bob, mallory, conv = self.setup_call()
        admin = self.client(ADMIN)
        cid = self.ring(alice, conv)
        self.assertTrue(bob.emit("call_accept", {"call": cid}, callback=True)["ok"])
        self.assertTrue(admin.emit("admin_remove_user", {"login": BOB}, callback=True)["ok"])
        self.assertNotIn(cid, self.sio_calls())
        self.assertIn("call_ended", [n for n, _ in self.call_events(alice)])

    # ---- push ----

    def test_call_push_has_no_caller_info(self):
        alice, bob, mallory, conv = self.setup_call()
        alice_uid = self.uid(bob, ALICE)
        self.assertTrue(alice.emit("set_nickname", {"nickname": "Captain Zebra"}, callback=True)["ok"])
        r = bob.emit("push_subscribe", {"endpoint": ENDPOINT, "keys": {"p256dh": "B" * 87, "auth": "A" * 22}}, callback=True)
        self.assertTrue(r["ok"])
        bob.emit("visibility", {"visible": False})
        cid = self.ring(alice, conv)
        self.assertTrue(self.wait(lambda: self.captured))
        payload, kind = self.captured[0]
        self.assertEqual(kind, "call")
        data = json.loads(payload)
        self.assertEqual(set(data), {"title", "body", "tag", "url", "expires_at"})
        self.assertEqual((data["title"], data["body"], data["url"]), ("Orbit", "Incoming call", "/#dms"))
        self.assertLessEqual(data["expires_at"], int(time.time() * 1000) + 31_000)   # TTL 30 s
        for bad in ("alice", "Captain", "Zebra", "example.com", conv, cid, alice_uid):
            self.assertNotIn(bad, payload)
        self.assertEqual(pushmod.URGENCY["call"], "high")
        self.assertEqual(pushmod.TTL_FOR["call"], 30)
        # app open and visible on any device: it rings on screen, no push
        self.assertTrue(alice.emit("call_cancel", {"call": cid}, callback=True)["ok"])
        self.captured.clear()
        bob.emit("visibility", {"visible": True})
        self.ring(alice, conv)
        time.sleep(0.5)
        self.assertEqual(self.captured, [])
        # and nothing extra for the missed call beyond its log line
        self.assertEqual([k for _, k in self.captured], [])


if __name__ == "__main__":
    unittest.main()
