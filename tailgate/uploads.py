"""Upload storage: directories, streaming writes, quotas, cleanup.

Layout under the upload dir (TAILGATE_UPLOAD_DIR):
    files/<uuid4hex>      Files tab, bytes exactly as uploaded
    stories/<uuid4hex>    story media, already metadata-stripped
    chat/<uuid4hex>       chat attachments: ciphertext only (Phase E3)
    reports/<uuid4hex>    a reported attachment's ciphertext, kept with its report
    tmp/<uuid4hex>.part   uploads in progress / raw story input

Names on disk are always random; nothing the user sends becomes part of a
path. Request bodies are streamed to disk in 1 MiB chunks, so memory use is
flat no matter how big the file is.
"""

from __future__ import annotations

import logging
import os
import re
import shutil
import threading
import time
import uuid
from collections import defaultdict
from contextlib import contextmanager
from pathlib import Path

log = logging.getLogger("tailgate.uploads")

CHUNK = 1024 * 1024
MAX_CONCURRENT_PER_USER = 3
ORPHAN_MIN_AGE_S = 10 * 60       # never touch files younger than this
TMP_MAX_AGE_S = 6 * 3600         # stale partial uploads
DISK_CHECK_EVERY = 64 * CHUNK

_NAME = re.compile(r"^[0-9a-f]{32}$")
_CTRL = re.compile(r"[\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069]")


class UploadError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def clean_filename(raw: str) -> str:
    """Display name only. It's stored in the database and never used to
    build a path, but strip directories and control characters anyway."""
    name = raw.replace("\\", "/").rsplit("/", 1)[-1]
    name = _CTRL.sub("", name).strip().strip(".") or "file"
    if len(name) > 180:
        stem, dot, ext = name.rpartition(".")
        name = (stem[:170] + dot + ext[:9]) if dot and len(ext) <= 9 else name[:180]
    return name


def fmt_gb(n: int) -> str:
    if n >= 1024 ** 3:
        return f"{n / (1024 ** 3):.1f}".removesuffix(".0") + " GB"
    mb = n / (1024 ** 2)
    return (f"{mb:.1f}".removesuffix(".0") if mb < 10 else f"{mb:.0f}") + " MB"


class Storage:
    SUBDIRS = ("files", "stories", "chat", "reports", "tmp")
    STORED = ("files", "stories", "chat", "reports")   # subdirs that hold finished uploads

    def __init__(self, root: Path, explicit: bool, min_free: int):
        self.root = root
        self.min_free = min_free
        self.enabled = False
        self.error = ""
        self._lock = threading.Lock()
        self._reserved: dict[tuple, int] = defaultdict(int)
        self._active: dict[str, int] = defaultdict(int)
        self._pending: set[str] = set()   # final names not yet in the database
        self._tmp_in_use: set[str] = set()
        try:
            if explicit:
                # An explicit dir must already exist: if the HDD isn't mounted
                # we refuse rather than quietly writing to the SD card.
                if not root.is_dir():
                    raise OSError(f"upload dir {root} does not exist (is the drive mounted?)")
            else:
                root.mkdir(mode=0o700, parents=True, exist_ok=True)
            for sub in self.SUBDIRS:
                (root / sub).mkdir(mode=0o700, exist_ok=True)
            probe = root / "tmp" / f".write-test-{uuid.uuid4().hex}"
            probe.write_bytes(b"")
            probe.unlink()
            self.enabled = True
        except OSError as e:
            self.error = str(e)
            log.error("Uploads disabled: %s", e)

    # ---- paths ---------------------------------------------------------

    def path(self, sub: str, name: str) -> Path:
        if sub not in self.STORED or not _NAME.match(name):
            raise ValueError("bad storage name")
        return self.root / sub / name

    def new_tmp(self) -> Path:
        name = uuid.uuid4().hex + ".part"
        with self._lock:
            self._tmp_in_use.add(name)
        return self.root / "tmp" / name

    def release_tmp(self, p: Path) -> None:
        try:
            p.unlink()
        except FileNotFoundError:
            pass
        with self._lock:
            self._tmp_in_use.discard(p.name)

    def finalize(self, tmp: Path, sub: str) -> str:
        """Move a finished temp file into place under a fresh random name.
        The name stays 'pending' (safe from the orphan sweep) until
        mark_stored() is called after the database row exists."""
        name = uuid.uuid4().hex
        with self._lock:
            self._pending.add(name)
        os.replace(tmp, self.path(sub, name))
        with self._lock:
            self._tmp_in_use.discard(tmp.name)
        return name

    def hold(self, name: str) -> None:
        """A final name about to be written outside finalize(): keep the
        orphan sweep away until mark_stored()."""
        with self._lock:
            self._pending.add(name)

    def mark_stored(self, name: str) -> None:
        with self._lock:
            self._pending.discard(name)

    def unlink(self, sub: str, name: str) -> None:
        try:
            self.path(sub, name).unlink()
        except FileNotFoundError:
            pass
        except ValueError:
            log.warning("Refusing to unlink odd storage name %r", name)
        with self._lock:
            self._pending.discard(name)

    # ---- limits ----------------------------------------------------------

    def check_disk(self, incoming: int) -> None:
        free = shutil.disk_usage(self.root).free
        if free - incoming < self.min_free:
            raise UploadError(507, "disk_full", "The server is low on disk space. Try again later.")

    @contextmanager
    def slot(self, login: str):
        with self._lock:
            if self._active[login] >= MAX_CONCURRENT_PER_USER:
                raise UploadError(429, "busy", f"You already have {MAX_CONCURRENT_PER_USER} uploads in progress.")
            self._active[login] += 1
        try:
            yield
        finally:
            with self._lock:
                self._active[login] -= 1

    @contextmanager
    def reservation(self, key: tuple, used: int, quota: int, initial: int, error: UploadError):
        """Holds bytes against a quota while an upload is in flight, so
        concurrent uploads by the same person can't overshoot it together.
        `grow(n)` raises `error` if reserving n more bytes would go over."""
        held = [0]

        def grow(n: int) -> None:
            with self._lock:
                if used + self._reserved[key] + n > quota:
                    raise error
                self._reserved[key] += n
                held[0] += n

        grow(initial)
        try:
            yield grow, held
        finally:
            with self._lock:
                self._reserved[key] -= held[0]

    # ---- streaming -----------------------------------------------------

    def receive(self, stream, dest: Path, max_bytes: int, declared: int | None,
                grow, held, too_big: UploadError) -> int:
        """Copy the request body to `dest` in 1 MiB chunks. Enforces the size
        cap and the quota as bytes arrive, not just from Content-Length."""
        written = 0
        next_disk_check = DISK_CHECK_EVERY
        try:
            with open(dest, "xb") as f:
                while True:
                    chunk = stream.read(CHUNK)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > max_bytes or (declared is not None and written > declared):
                        raise too_big
                    if written > held[0]:
                        grow(written - held[0])   # quota check while streaming
                    f.write(chunk)
                    if written >= next_disk_check:
                        self.check_disk(0)
                        next_disk_check += DISK_CHECK_EVERY
        except UploadError:
            raise
        except Exception as e:  # client went away, read error, etc.
            log.info("Upload aborted: %s", e)
            raise UploadError(400, "incomplete", "The upload didn't finish. Try again.") from None
        if written == 0:
            raise UploadError(400, "empty", "That file is empty.")
        if declared is not None and written != declared:
            raise UploadError(400, "incomplete", "The upload didn't finish. Try again.")
        return written

    # ---- cleanup -------------------------------------------------------

    def sweep_unlisted(self, sub: str, names: set[str], min_age_s: float) -> int:
        """Delete files in one subdir that no row lists (older than min_age_s)."""
        if not self.enabled:
            return 0
        removed, now = 0, time.time()
        with self._lock:
            pending = set(self._pending)
        with os.scandir(self.root / sub) as it:
            for entry in it:
                if entry.name in names or entry.name in pending or not _NAME.match(entry.name):
                    continue
                try:
                    if now - entry.stat(follow_symlinks=False).st_mtime >= min_age_s:
                        os.unlink(entry.path)
                        removed += 1
                except FileNotFoundError:
                    pass
        return removed

    def sweep_orphans(self, known: dict[str, set[str]]) -> int:
        """Delete files on disk that no database row refers to (e.g. after a
        crash), and stale partial uploads. Returns how many were removed."""
        if not self.enabled:
            return 0
        removed = 0
        now = time.time()
        with self._lock:
            pending, tmp_in_use = set(self._pending), set(self._tmp_in_use)
        for sub in self.STORED:
            names = known.get(sub, set())
            with os.scandir(self.root / sub) as it:
                for entry in it:
                    if entry.name in names or entry.name in pending:
                        continue
                    try:
                        if not entry.is_file(follow_symlinks=False) and not entry.is_symlink():
                            continue
                        if now - entry.stat(follow_symlinks=False).st_mtime < ORPHAN_MIN_AGE_S:
                            continue
                        os.unlink(entry.path)
                        removed += 1
                    except FileNotFoundError:
                        pass
        with os.scandir(self.root / "tmp") as it:
            for entry in it:
                if entry.name in tmp_in_use:
                    continue
                try:
                    if now - entry.stat(follow_symlinks=False).st_mtime > TMP_MAX_AGE_S:
                        os.unlink(entry.path)
                        removed += 1
                except FileNotFoundError:
                    pass
        if removed:
            log.info("Removed %d orphaned upload file(s)", removed)
        return removed
