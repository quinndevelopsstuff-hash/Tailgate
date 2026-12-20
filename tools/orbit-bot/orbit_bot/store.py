"""The bot's keys on disk: its device (devicestore.js) and its daily keys
(prekeystore.js), with the same rules as the app.

Layout under the state dir (0700):
  device.json             the public bundle (device id, public keys, signature)
  device-x25519.pk8       private keys, PKCS#8 DER, 0600
  device-ed25519.pk8
  prekeys/<id>.json       a daily key's public half and window
  prekeys/<id>.pk8        its private half, PKCS#8 DER, 0600

Private key bytes are never logged, never sent anywhere. Every file is
written to a temp name, fsynced, renamed, and (for keys) read back and
checked before it counts.
"""

from __future__ import annotations

import json
import logging
import os
import re
from pathlib import Path

from . import crypto as C

log = logging.getLogger("orbit-bot")

DAY = 24 * 60 * 60 * 1000
AHEAD = 7 * DAY            # keep this much covered, by SERVER time
START_SLACK = 60 * 1000    # a first window starts a minute early, so it's current at once
MARGIN = 2 * 60 * 60 * 1000
MAX_UNEXPIRED = 8          # the server's per-device limit
_SAFE_ID = re.compile(r"[A-Za-z0-9_-]{22}")


def ensure_dir(path: Path, mode: int = 0o700) -> Path:
    path.mkdir(mode=mode, parents=True, exist_ok=True)
    os.chmod(path, mode)
    return path


def write_private(path: Path, data: bytes, mode: int = 0o600) -> None:
    """Atomically write a file that only this user can read."""
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as f:
            fd = -1
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
    finally:
        if fd != -1:
            os.close(fd)
    os.replace(tmp, path)
    dfd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


# ---------- the device ----------

class DeviceStore:
    def __init__(self, state_dir: Path):
        self.dir = ensure_dir(state_dir)
        self.bundle_path = self.dir / "device.json"
        self.x_path = self.dir / "device-x25519.pk8"
        self.ed_path = self.dir / "device-ed25519.pk8"

    def exists(self) -> bool:
        return self.bundle_path.exists() or self.x_path.exists() or self.ed_path.exists()

    def load(self) -> C.Device:
        """The saved device, checked: the private keys must match the public
        bundle. Raises if anything is missing or wrong: the bot never silently
        replaces its device."""
        bundle = json.loads(self.bundle_path.read_text())
        dev = C.Device(bundle["device_id"], bundle["created_at"], C.load_x25519(self.x_path.read_bytes()),
                       C.load_ed25519(self.ed_path.read_bytes()), bundle)
        if not C.verify_bundle(bundle) or not C.check_device_keys(dev):
            raise RuntimeError("the saved device keys don't match their public bundle")
        return dev

    def create(self, now_ms: int) -> C.Device:
        if self.exists():
            raise RuntimeError("a device already exists in the state dir; refusing to replace it")
        dev = C.generate_device(now_ms)
        write_private(self.x_path, C.pkcs8(dev.x_priv))
        write_private(self.ed_path, C.pkcs8(dev.ed_priv))
        write_private(self.bundle_path, C.jdump(dev.bundle), 0o600)
        back = self.load()   # read back and check before it's ever registered
        if back.bundle != dev.bundle:
            raise RuntimeError("the device didn't read back as written")
        return back


# ---------- daily keys ----------

def public_of(r: dict) -> dict:
    return {"device_id": r["deviceId"], "prekey_id": r["prekeyId"], "x25519_pub": r["xPub"],
            "not_before": r["notBefore"], "not_after": r["notAfter"], "sig": r["sig"]}


def plan(records: list[dict], device_id: str, server_now: int) -> list[dict]:
    """The windows to create now, back to back after this device's newest
    unexpired key (or starting now), until server_now + 7 days is covered,
    never more than 8 unexpired in all."""
    live = [r for r in records if r["deviceId"] == device_id and r["notAfter"] > server_now]
    end = max(r["notAfter"] for r in live) if live else server_now - START_SLACK
    count = len(live)
    out = []
    while end < server_now + AHEAD and count < MAX_UNEXPIRED:
        out.append({"notBefore": end, "notAfter": end + DAY})
        end += DAY
        count += 1
    return out


def due(records: list[dict], server_now: int, lifetime_ms) -> list[dict]:
    """The records whose private halves are due for deletion: past their
    window's end + the SERVER's message lifetime + 2 hours. No lifetime from
    the server: decide nothing."""
    if not isinstance(lifetime_ms, (int, float)) or isinstance(lifetime_ms, bool) or lifetime_ms <= 0:
        return []
    return [r for r in records
            if not (isinstance(r.get("notAfter"), int) and server_now < r["notAfter"] + lifetime_ms + MARGIN)]


class PrekeyStore:
    def __init__(self, state_dir: Path):
        self.dir = ensure_dir(state_dir / "prekeys")
        self._cache: dict[str, tuple] = {}

    def _paths(self, prekey_id: str) -> tuple[Path, Path]:
        if not _SAFE_ID.fullmatch(prekey_id):
            raise ValueError("bad prekey id")
        return self.dir / (prekey_id + ".json"), self.dir / (prekey_id + ".pk8")

    def list(self) -> list[dict]:
        out = []
        for p in sorted(self.dir.glob("*.json")):
            try:
                r = json.loads(p.read_text())
                if r.get("version") == 1 and r.get("prekeyId") == p.stem:
                    out.append(r)
            except (OSError, ValueError):
                continue
        return out

    def put(self, rec: dict, der: bytes) -> None:
        meta, key = self._paths(rec["prekeyId"])
        write_private(key, der)          # the private half first: a record without one is never used
        write_private(meta, C.jdump(rec), 0o600)

    def get(self, prekey_id: str) -> tuple[dict, bytes] | None:
        try:
            meta, key = self._paths(prekey_id)
            return json.loads(meta.read_text()), key.read_bytes()
        except (OSError, ValueError):
            return None

    def delete(self, prekey_id: str) -> None:
        self._cache.pop(prekey_id, None)
        for p in self._paths(prekey_id):
            try:
                p.unlink()
            except FileNotFoundError:
                pass

    def _verify(self, back, want: dict, dev: C.Device) -> bool:
        try:
            if back is None:
                return False
            rec, der = back
            if rec.get("version") != 1:
                return False
            for k in ("prekeyId", "deviceId", "notBefore", "notAfter", "xPub", "sig"):
                if rec.get(k) != want[k]:
                    return False
            priv = C.load_x25519(der)
            if not C.check_prekey_pair(priv, rec["xPub"]):
                return False
            return C.verify_prekey(public_of(rec), dev.device_id, dev.bundle["ed25519_pub"])
        except Exception:
            return False

    def top_up(self, dev: C.Device, server_now: int) -> dict:
        """Make the missing windows. Each new key is written, read back,
        re-imported and checked BEFORE its public half may be uploaded; the
        first that fails is deleted and the top-up stops there. Returns
        {upload: [public prekeys, oldest first], made, failed}."""
        failed, made = False, 0
        for w in plan(self.list(), dev.device_id, server_now):
            pub, der = C.generate_prekey(dev, w["notBefore"])
            rec = {"version": 1, "prekeyId": pub["prekey_id"], "deviceId": pub["device_id"],
                   "notBefore": pub["not_before"], "notAfter": pub["not_after"], "xPub": pub["x25519_pub"],
                   "sig": pub["sig"]}
            try:
                self.put(rec, der)
                back = self.get(rec["prekeyId"])
            except OSError:
                back = None
            if not self._verify(back, rec, dev):
                try:
                    self.delete(rec["prekeyId"])
                except (OSError, ValueError):
                    pass
                failed = True
                log.error("A new daily key didn't read back correctly; it was deleted and not uploaded")
                break
            made += 1
        upload = sorted((r for r in self.list() if r["deviceId"] == dev.device_id and r["notAfter"] > server_now
                         and self._paths(r["prekeyId"])[1].exists()), key=lambda r: r["notBefore"])
        return {"upload": [public_of(r) for r in upload], "made": made, "failed": failed}

    def sweep(self, server_now: int, lifetime_ms) -> list[str]:
        gone = []
        for r in due(self.list(), server_now, lifetime_ms):
            self.delete(r["prekeyId"])
            gone.append(r["prekeyId"])
        # private halves without a record (a crash mid-write) go too
        for p in self.dir.glob("*.pk8"):
            if not (self.dir / (p.stem + ".json")).exists():
                p.unlink(missing_ok=True)
        for p in self.dir.glob("*.tmp"):
            p.unlink(missing_ok=True)
        return gone

    def open(self, prekey_id: str):
        """(private key, pub b64) of one daily key, or None once it's deleted."""
        if prekey_id in self._cache:
            return self._cache[prekey_id]
        got = self.get(prekey_id) if _SAFE_ID.fullmatch(prekey_id or "") else None
        if not got:
            return None
        rec, der = got
        try:
            pair = (C.load_x25519(der), rec["xPub"])
        except Exception:
            return None
        self._cache[prekey_id] = pair
        return pair
