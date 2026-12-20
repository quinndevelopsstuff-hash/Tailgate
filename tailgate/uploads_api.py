"""Encrypted uploads: chat attachments, the Files tab and Stories. HTTP
routes for the bytes, Socket.IO for the rest. Since Phase E4 the server never
handles readable media: every upload is ciphertext made on the phone.

HTTP (all behind the same Tailscale identity gate as every page):
  POST /api/attach/start         JSON {group | conv | scope: "story"|"file",
                                 kind, total_ciphertext_size}: reserve an
                                 upload of that many ciphertext bytes -> att id
  PUT  /api/attach/<id>/<i>      raw body = ciphertext chunk i (1 MiB + 16)
  POST /api/attach/<id>/finish   every chunk arrived, the total matches
  GET  /files/<id>/ct, /stories/<id>/ct  a Files-tab file's or a story's
                                 ciphertext (octet-stream), only for its poster
                                 and its audience; anyone else gets a 404
  GET  /a/<attachment id>        the ciphertext, ALWAYS as an octet-stream
                                 download (the server can't tell what it is);
                                 only for CURRENT members of that group or DM
  GET  /v/<token>                a view-once photo's ciphertext, single use
  GET  /admin/report/<id>/attachment  a reported attachment, decrypted with
                                 the key the reporter's phone gave (admin only)

Chunks are raw request bodies, not multipart forms. Uploads must carry
`X-Tailgate: 1` and a matching Origin, so another website can't make a
friend's browser upload (a custom header can't be sent cross-site without a
CORS preflight, which we never approve).

Socket.IO events: file_post, files_state, file_delete, story_post,
stories_state, story_view, story_viewers, story_delete. Sent only to the
poster and the audience: file_added, files_removed, story_added,
stories_removed; story_views goes to the poster only.

Audience (Phase E4): every file and story names the people who may see it
(1 to 50, allowed, no block either way), stored as logins. Listing, the
ciphertext, views and viewers are all checked against it on every request,
and a block between poster and viewer hides it again. Not being in the
audience looks exactly like it not existing.
"""

from __future__ import annotations

import base64
import logging
import os
import re
import secrets
import shutil
import threading
import time
import uuid

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from flask import abort, current_app, g, jsonify, request, send_file

from . import extras
from .uploads import Storage, UploadError, fmt_gb
from .dms import CONV_ID

log = logging.getLogger("tailgate.uploads")

ORPHAN_SWEEP_EVERY_S = 10 * 60
VIEW_TOKEN_TTL_S = 60         # a view token is good for one fetch, within a minute
FILE_CSP = "default-src 'none'; sandbox"
MAX_AUDIENCE = 50             # the same recipient budget as a group
PREVIEW_CSP = "default-src 'none'; img-src 'self'; sandbox"

# ---- encrypted chat attachments (Phase E3) ----
# The phone encrypts in 1 MiB chunks; each ciphertext chunk carries a 16-byte
# AES-GCM tag (see static/js/e2ee.js for the format).
ATT_CHUNK = 1024 * 1024
ATT_CT_CHUNK = ATT_CHUNK + 16
ATT_ID = re.compile(r"^[A-Za-z0-9_-]{22}$")
ATT_KINDS = ("photo", "video", "file", "voice", "doodle", "viewonce")
ATT_MAX_PLAIN = {   # the phone checks the same limits on the plaintext
    "photo": 25 * 1024 * 1024, "viewonce": 25 * 1024 * 1024, "doodle": 4 * 1024 * 1024,
    "voice": 10 * 1024 * 1024,
}
ATT_MAX_PENDING = 8           # uploads in flight per person
ATT_STALE_MS = 3600 * 1000    # unfinished (or never sent) uploads are deleted after an hour
REPORT_FILE_MIN_AGE_S = 60
SHARED_KINDS = {"story": ("photo", "video"), "file": ("file",)}   # what each scope may upload


def sniff_image(head: bytes) -> str | None:
    """Magic-byte check. Only these four raster formats; never SVG."""
    if head.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if head[:6] in (b"GIF87a", b"GIF89a"):
        return "image/gif"
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "image/webp"
    return None


def att_chunks(ct_size: int) -> int:
    return max(1, -(-ct_size // ATT_CT_CHUNK))


def ct_size_for(plain: int) -> int:
    return plain + 16 * max(1, -(-plain // ATT_CHUNK))


def chunk_len(i: int, ct_size: int, n: int) -> int:
    return ATT_CT_CHUNK if i < n - 1 else ct_size - (n - 1) * ATT_CT_CHUNK


def valid_ct_size(ct_size: int, kind: str) -> bool:
    """A size the chunking can produce: every chunk but the last is full, the
    last holds 1 byte or more (only a whole empty file is a single bare tag)."""
    if ct_size < 16:
        return False
    if ct_size == 16:
        return kind == "file"
    n = att_chunks(ct_size)
    return chunk_len(n - 1, ct_size, n) >= 17


def b64url(s, n: int) -> bytes | None:
    if not isinstance(s, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", s):
        return None
    try:
        b = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except ValueError:
        return None
    return b if len(b) == n else None


def install(app, socketio, cfg, db, h):
    storage = Storage(cfg.upload_dir, cfg.upload_dir_explicit, cfg.min_free_disk_bytes)
    att_lock = threading.Lock()   # serializes writes into one upload's file
    state = {"last_orphan_sweep": float("-inf")}   # first sweep runs at startup

    # ---- payloads -------------------------------------------------------

    def shared_payload(r, me: str | None) -> dict:
        """What a client gets for a file or story it may see: who posted it,
        when, the ciphertext's size and chunk count, the upload id (the
        chunks' AAD) and the envelope that carries the key. The poster also
        gets the audience."""
        p = {
            "id": r["id"], "owner": h.uid(r["owner_login"]),
            "owner_name": h.display_name(r["owner_login"], r["display_name"], r["nickname"]),
            "att": r["att_id"], "ct_size": r["size_bytes"], "chunks": r["chunks"],
            "envelope": extras.loads(r["envelope"]),
            "created_at": r["created_at"], "expires_at": r["expires_at"],
        }
        if me is not None and r["owner_login"] == me:
            table = "stories" if "kind" in r.keys() else "files"
            p["audience"] = sorted(h.uid(lg) for lg in db.audience(table, r["id"]))
        return p

    def file_payload(r, me: str | None = None) -> dict:
        return shared_payload(r, me)

    def story_payload(r, me: str | None = None, seen: set | None = None) -> dict:
        p = shared_payload(r, me)
        p["kind"] = r["kind"]
        if me is not None:
            p["seen"] = r["owner_login"] == me or (seen is not None and r["id"] in seen)
            if r["owner_login"] == me:
                p["views"] = r["view_count"]   # only the poster learns view counts
        return p

    def limits(login: str) -> dict:
        return {
            "enabled": storage.enabled,
            "files_used": db.file_usage(login), "files_quota": cfg.file_quota_bytes, "max_file": cfg.max_file_bytes,
            "stories_used": db.story_usage(login), "stories_quota": cfg.story_quota_bytes,
            "story_max": cfg.story_max_bytes,
            "videos_today": db.videos_last_24h(login), "videos_per_day": cfg.story_videos_per_day,
            "video_max_seconds": cfg.story_video_max_seconds,
            "max_audience": MAX_AUDIENCE,
        }

    def quota_error(kind: str) -> UploadError:
        if kind == "file":
            return UploadError(413, "quota", f"That would go over your {fmt_gb(cfg.file_quota_bytes)} of files. "
                                             "Space frees up as your files expire.")
        return UploadError(413, "quota", f"That would go over your {fmt_gb(cfg.story_quota_bytes)} of story media. "
                                         "Space frees up as your stories expire.")

    def video_limit_error() -> UploadError:
        return UploadError(429, "video_limit", f"You've posted {cfg.story_videos_per_day} videos in the last 24 hours. "
                                               "Try again later.")

    def check_origin() -> None:
        """CSRF guard for the upload requests."""
        if request.headers.get("X-Tailgate") != "1":
            raise UploadError(403, "forbidden", "Forbidden.")
        origin = request.headers.get("Origin", "")
        allowed = cfg.public_origins or [f"https://{request.host}", f"http://{request.host}"]
        if origin not in allowed:
            raise UploadError(403, "forbidden", "Forbidden.")

    def error_response(e: UploadError):
        resp = jsonify({"ok": False, "error": e.code, "message": e.message})
        resp.status_code = e.status
        resp.headers["Connection"] = "close"   # we may not have read the whole body
        return resp

    # ---- audience (Phase E4) ---------------------------------------------

    def blocked(a: str, b: str) -> bool:
        x, y = db.dm_block_state(a, b)
        return x or y

    def parse_audience(login: str, uids) -> tuple[list[str] | None, str | None]:
        """A list of 1..50 distinct uids of people on Orbit, not the poster,
        none blocked either way -> (logins, None) or (None, error code)."""
        if not isinstance(uids, list) or not uids:
            return None, "audience_required"
        if len(uids) > MAX_AUDIENCE:
            return None, "audience_too_big"
        out = []
        for u in uids:
            lg = h.login_for_uid(u) if isinstance(u, str) else None
            if lg is None or lg == login or lg in out or blocked(login, lg) or h.is_bot(lg):
                return None, "bad_audience"   # Orbit Bot never sees stories or files
            out.append(lg)
        return out, None

    def can_see(login: str, table: str, row) -> bool:
        """The poster, or someone in the audience with no block either way.
        Checked on every request."""
        if row is None:
            return False
        if row["owner_login"] == login:
            return True
        return login in db.audience(table, row["id"]) and not blocked(login, row["owner_login"])

    def shared_owner(login: str, kind, item_id):
        """Who posted story/file `item_id`, if `login` may see it, else None
        (the same rule as every other read)."""
        table = {"story": "stories", "file": "files"}.get(kind)
        if table is None or not isinstance(item_id, int) or isinstance(item_id, bool):
            return None
        row = (db.get_story if table == "stories" else db.get_file)(item_id)
        return row["owner_login"] if can_see(login, table, row) else None

    def tell(logins, event: str, payload_for) -> None:
        """Send to each of these people's sockets (never a broadcast)."""
        for lg in logins:
            for s_ in h.presence.sids_for(lg):
                socketio.emit(event, payload_for(lg), to=s_)

    # ---- chat attachments ("+" menu), end-to-end encrypted (Phase E3) ------
    # The phone strips metadata, checks durations, decides the type and
    # encrypts BEFORE anything is uploaded. The server only ever holds
    # ciphertext: it checks who may upload where, sizes, chunk counts and
    # quotas, and serves the bytes back as an opaque download.

    def scope_of(data) -> tuple[str, str, str]:
        """(scope, "group"|"dm"|"shared", id) from {group}, {conv} or
        {scope: "story"|"file"}: exactly one."""
        gid, conv, shared = data.get("group"), data.get("conv"), data.get("scope")
        if shared is not None:
            if gid is not None or conv is not None or shared not in SHARED_KINDS:
                raise UploadError(400, "bad_request", "Bad request.")
            return shared, "shared", shared
        if (gid is None) == (conv is None):
            raise UploadError(400, "bad_request", "Pick a group or a DM to send this to.")
        target = gid if gid is not None else conv
        if not isinstance(target, str) or not CONV_ID.fullmatch(target):
            raise UploadError(404, "not_found", "That conversation doesn't exist.")
        return ("g:" + target, "group", target) if gid is not None else (target, "dm", target)

    def check_writer(login: str, scope: str) -> None:
        """The same membership / participant(write=True) checks as a message.
        A story or file upload has no audience yet (that comes with the
        post); anyone who agreed to the rules may upload one."""
        if scope in SHARED_KINDS:
            return
        err = h.group_writer(login, scope[2:]) if scope.startswith("g:") else h.dm_writer(login, scope)
        if err:
            raise UploadError(404 if err == "not_found" else 403, err, "You can't send to this conversation.")

    def can_read_scope(login: str, scope: str) -> bool:
        """May login read an attachment stored under scope? Re-checked on
        every request, so leaving a group or DM cuts access off at once."""
        if scope.startswith("g:"):
            return h.group_reader(login, scope[2:])
        if scope == "main":
            return False   # the everyone room is gone
        return h.dm_reader(login, scope)

    def max_plain(kind: str, scope: str) -> int:
        if scope == "story":
            return cfg.story_max_bytes
        if scope == "file":
            return cfg.max_file_bytes
        return ATT_MAX_PLAIN.get(kind, cfg.max_file_bytes)

    def too_big(kind: str, scope: str) -> UploadError:
        limit = max_plain(kind, scope)
        what = "Stories" if scope == "story" else {"photo": "Photos", "viewonce": "View-once photos", "doodle": "Doodles",
                                                   "voice": "Voice messages"}.get(kind, "Files")
        return UploadError(413, "too_big", f"{what} can be at most {fmt_gb(limit)}.")

    def own_upload(att_id: str, login: str):
        if not ATT_ID.fullmatch(att_id or ""):
            raise UploadError(404, "not_found", "That upload doesn't exist.")
        row = db.att_get(att_id)
        if row is None or row["owner_login"] != login:
            raise UploadError(404, "not_found", "That upload doesn't exist.")   # someone else's: same answer
        return row

    @app.post("/api/attach/start")
    def attach_start():
        login = g.ident.login
        try:
            check_origin()
            if not storage.enabled:
                raise UploadError(503, "uploads_disabled", "Uploads are off: the server's upload folder isn't available.")
            if not h.rules_ok(login):
                raise UploadError(403, "rules", "Please agree to the house rules first.")
            data = request.get_json(silent=True)
            if not isinstance(data, dict):
                raise UploadError(400, "bad_request", "Bad request.")
            scope, _where, _target = scope_of(data)
            check_writer(login, scope)   # before any bytes arrive
            kind, size = data.get("kind"), data.get("total_ciphertext_size")
            if kind not in (SHARED_KINDS[scope] if scope in SHARED_KINDS else ATT_KINDS):
                raise UploadError(400, "bad_request", "Bad request.")
            if not isinstance(size, int) or isinstance(size, bool) or not valid_ct_size(size, kind):
                raise UploadError(400, "bad_size", "Bad request.")
            if size > ct_size_for(max_plain(kind, scope)):
                raise too_big(kind, scope)
            if scope == "story" and kind == "video" and db.videos_last_24h(login) >= cfg.story_videos_per_day:
                raise video_limit_error()
            storage.check_disk(size)
            att_id = secrets.token_urlsafe(16)
            name = uuid.uuid4().hex
            path = storage.path("chat", name)
            storage.hold(name)   # not an orphan while the row is being written
            try:
                with open(path, "xb") as f:
                    f.truncate(size)   # sparse: chunks are written in place
                err = db.att_start(att_id, login, scope, kind, name, size, att_chunks(size),
                                   cfg.story_quota_bytes if scope == "story" else cfg.file_quota_bytes, ATT_MAX_PENDING)
            except Exception:
                storage.unlink("chat", name)
                raise
            if err:
                storage.unlink("chat", name)
                if err == "quota":
                    raise quota_error("story" if scope == "story" else "file")
                raise UploadError(429, err, f"You already have {ATT_MAX_PENDING} uploads in progress.")
            storage.mark_stored(name)
        except UploadError as e:
            return error_response(e)
        return jsonify({"ok": True, "att": att_id, "chunks": att_chunks(size), "chunk_size": ATT_CT_CHUNK})

    @app.put("/api/attach/<att_id>/<int:idx>")
    def attach_chunk(att_id: str, idx: int):
        login = g.ident.login
        try:
            check_origin()
            row = own_upload(att_id, login)
            if row["finished_at"] is not None:
                raise UploadError(409, "finished", "That upload is already finished.")
            check_writer(login, row["scope"])
            n = row["chunks"]
            if not 0 <= idx < n:
                raise UploadError(400, "bad_chunk", "Bad request.")
            want = chunk_len(idx, row["size_bytes"], n)
            if request.content_length != want:
                raise UploadError(400, "bad_chunk", "Bad request.")
            request.max_content_length = ATT_CT_CHUNK + 1
            with storage.slot(login):
                storage.check_disk(want)
                body = request.stream.read(want + 1)
                if len(body) != want:
                    raise UploadError(400, "incomplete", "The upload didn't finish. Try again.")
                with att_lock, open(storage.path("chat", row["storage_name"]), "r+b") as f:
                    f.seek(idx * ATT_CT_CHUNK)
                    f.write(body)
            db.att_chunk_done(att_id, idx)
        except UploadError as e:
            return error_response(e)
        except OSError:
            log.warning("An encrypted chunk couldn't be written")
            return error_response(UploadError(500, "write_failed", "The upload didn't finish. Try again."))
        return jsonify({"ok": True})

    @app.post("/api/attach/<att_id>/finish")
    def attach_finish(att_id: str):
        login = g.ident.login
        try:
            check_origin()
            row = own_upload(att_id, login)
            if row["finished_at"] is not None:
                return jsonify({"ok": True})   # a retried finish
            try:
                on_disk = storage.path("chat", row["storage_name"]).stat().st_size
            except OSError:
                on_disk = -1
            if on_disk != row["size_bytes"] or not db.att_finish(att_id):
                raise UploadError(400, "incomplete", "The upload didn't finish. Try again.")
        except UploadError as e:
            return error_response(e)
        return jsonify({"ok": True})

    def claim(login: str, scope: str, att_id) -> tuple[dict | None, dict | None, str | None]:
        """For g_send / dm_send naming an encrypted upload: (attachment spec
        for the database, server-visible meta, error). The database checks it
        all again atomically when the message is written."""
        if not isinstance(att_id, str) or not ATT_ID.fullmatch(att_id):
            return None, None, "bad_attachment"
        row = db.att_get(att_id)
        if row is None or row["owner_login"] != login or row["scope"] != scope or scope in SHARED_KINDS:
            return None, None, "bad_attachment"   # someone else's, another chat, or already sent
        if row["finished_at"] is None:
            return None, None, "not_finished"
        meta = {"type": "attachment", "kind": row["kind"], "att": att_id,
                "size": row["size_bytes"], "chunks": row["chunks"]}
        return {"id": att_id, "claim": True}, meta, None

    def serve_ciphertext(path, conditional: bool):
        """Never inline: the server can't know what these bytes are."""
        resp = send_file(path, mimetype="application/octet-stream", as_attachment=True,
                         download_name="orbit-attachment.bin", conditional=conditional, max_age=0)
        resp.headers["Content-Security-Policy"] = FILE_CSP
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Cache-Control"] = "no-store, private"
        return resp

    @app.get("/a/<att_id>")
    def attachment_media(att_id: str):
        if not ATT_ID.fullmatch(att_id):
            abort(404)
        row = db.get_attachment(att_id)
        if row is None or row["kind"] == "viewonce":   # view-once photos only via a single-use token
            abort(404)
        if not can_read_scope(g.ident.login, row["scope"]):
            abort(404)   # same answer as "doesn't exist"
        path = storage.path("chat", row["storage_name"])
        if not path.is_file():
            abort(404)
        return serve_ciphertext(path, True)   # Range requests on chunk boundaries

    # ---- view once -----------------------------------------------------
    # Each recipient gets a single-use, short-lived token, bound to their
    # login. The first GET with it serves the (encrypted) photo and records
    # the view; the token is gone after that, and the database refuses a
    # second view for the same person anyway. HEAD and Range get nothing (no
    # partial "peeks"). Once every recipient has opened it, the file is
    # deleted from disk.
    view_tokens: dict[str, dict] = {}
    view_lock = threading.Lock()

    def issue_view_token(login: str, scope: str, key: str, author: str) -> tuple[str | None, str | None]:
        """The caller checked that login may read this message (a current
        group member who was there when it was sent, or a DM participant).
        Returns (token, error)."""
        if login == author:
            return None, "own_viewonce"   # the sender can't reopen it either
        if login in db.viewonce_opened(scope, key):
            return None, "already_opened"
        att = db.attachment_for_message(scope, key)
        if att is None or att["kind"] != "viewonce":
            return None, "not_found"
        token = secrets.token_urlsafe(24)
        t = time.monotonic()
        with view_lock:
            for k in [k for k, v in view_tokens.items() if v["exp"] < t or (v["login"] == login and v["att"] == att["id"])]:
                del view_tokens[k]   # expired ones, and this person's earlier token for it
            view_tokens[token] = {"att": att["id"], "login": login, "scope": scope, "key": key, "exp": t + VIEW_TOKEN_TTL_S}
        return token, None

    @app.route("/v/<token>", methods=["GET", "HEAD"])
    def viewonce_media(token: str):
        if request.method != "GET" or request.headers.get("Range"):
            abort(404)   # never a peek, a partial fetch or a probe
        with view_lock:
            entry = view_tokens.pop(token, None)   # single use, whatever happens next
        if entry is None or entry["exp"] < time.monotonic() or entry["login"] != g.ident.login:
            abort(404)
        login, scope, key = entry["login"], entry["scope"], entry["key"]
        if not can_read_scope(login, scope):
            abort(404)
        att = db.get_attachment(entry["att"])
        if att is None:
            abort(404)
        path = storage.path("chat", att["storage_name"])
        try:
            body = path.read_bytes()   # a re-encoded JPEG's ciphertext: 25 MB at most
        except OSError:
            abort(404)
        if not db.viewonce_mark(scope, key, login):
            abort(404)   # already opened: refreshes and second tabs get nothing
        opened = db.viewonce_opened(scope, key)
        if h.viewonce_recipients(scope, key, att["owner_login"]) <= set(opened):
            storage.unlink("chat", att["storage_name"])   # everyone has seen it: gone from disk
            db.delete_attachment_rows([att["id"]])
        h.viewonce_opened(scope, key, opened)
        resp = current_app.response_class(body, mimetype="application/octet-stream")
        resp.headers["Cache-Control"] = "no-store, private"
        resp.headers["Content-Disposition"] = 'attachment; filename="orbit-attachment.bin"'
        resp.headers["Content-Security-Policy"] = FILE_CSP
        resp.headers["X-Content-Type-Options"] = "nosniff"
        return resp

    # ---- reports of encrypted attachments --------------------------------

    def report_attachment(scope: str, msg, data) -> tuple[dict | None, str | None]:
        """For g_report / dm_report on an encrypted attachment: the reporter's
        phone sends the key to THAT ONE attachment ({key, nonce, chunks}).
        The ciphertext is hard-linked into reports/ so it lives exactly as
        long as the report. Returns (att fields for the report, error); (None,
        None) when it isn't an attachment or its bytes already left the
        server (a view-once photo everyone opened): then only the reporter's
        description is kept."""
        meta = extras.loads(msg["data"]) if msg["kind"] == "enc" else None
        if not isinstance(meta, dict) or meta.get("type") != "attachment":
            return None, None
        att = db.attachment_for_message(scope, msg["id"])
        if att is None or not storage.path("chat", att["storage_name"]).is_file():
            return None, None
        k = data.get("att_key") if isinstance(data, dict) else None
        if not isinstance(k, dict) or set(k) != {"key", "nonce", "chunks"}:
            return None, "key_required"
        key, nonce = b64url(k.get("key"), 32), b64url(k.get("nonce"), 12)
        if key is None or nonce is None or k.get("chunks") != att_chunks(att["size_bytes"]):
            return None, "bad_request"
        name = uuid.uuid4().hex
        dst = storage.path("reports", name)   # unlisted for a minute at most: the report row follows
        try:
            os.link(storage.path("chat", att["storage_name"]), dst)
        except OSError:
            shutil.copyfile(storage.path("chat", att["storage_name"]), dst)
        return {"kind": att["kind"], "id": att["id"], "key": k["key"], "nonce": k["nonce"],
                "chunks": k["chunks"], "size": att["size_bytes"], "storage": name}, None

    def decrypt_reported(r, dst) -> bool:
        """Decrypt a reported attachment with the reporter's key, chunk by
        chunk (the same format as e2ee.js), into dst. False if it fails."""
        key, base = b64url(r["att_key"], 32), b64url(r["att_nonce"], 12)
        if key is None or base is None:
            return False
        aes, n, size = AESGCM(key), r["att_chunks"], r["att_size"]
        try:
            with open(storage.path("reports", r["att_storage"]), "rb") as f, open(dst, "xb") as out:
                for i in range(n):
                    ct = f.read(chunk_len(i, size, n))
                    nonce = base[:4] + bytes(a ^ b for a, b in zip(base[4:], i.to_bytes(8, "big")))
                    aad = b"orbit/v1/att" + r["att_id"].encode() + i.to_bytes(8, "big") + bytes([1 if i == n - 1 else 0])
                    out.write(aes.decrypt(nonce, ct, aad))
                if f.read(1):
                    return False
        except Exception:
            return False
        return True

    @app.get("/admin/report/<int:report_id>/attachment")
    def admin_report_attachment(report_id: int):
        if not h.is_admin(g.ident.login):
            abort(404)
        r = db.dm_get_report(report_id)
        if r is None or not r["att_storage"] or r["expires_at"] <= int(time.time() * 1000):
            abort(404)
        tmp = storage.new_tmp()
        if not decrypt_reported(r, tmp):
            storage.release_tmp(tmp)
            resp = current_app.response_class("Couldn't decrypt it with the key the reporter provided.",
                                              status=422, mimetype="text/plain")
            resp.headers["X-Content-Type-Options"] = "nosniff"
            return resp
        with open(tmp, "rb") as f:
            mime = sniff_image(f.read(32))
        # images inline (magic bytes, never SVG); anything else a download.
        # The decrypted copy is removed as soon as the response is done.
        resp = send_file(tmp, mimetype=mime or "application/octet-stream", as_attachment=not mime,
                         download_name="reported-attachment.bin", max_age=0)
        if mime:
            resp.headers["Content-Disposition"] = "inline"
        resp.call_on_close(lambda: storage.release_tmp(tmp))
        resp.headers["Content-Security-Policy"] = PREVIEW_CSP
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Cache-Control"] = "no-store, private"
        return resp

    # ---- Files tab and Stories: ciphertext (Phase E4) ----------------------

    def shared_ciphertext(table: str, row_id: int):
        row = db.get_file(row_id) if table == "files" else db.get_story(row_id)
        if not can_see(g.ident.login, table, row):
            abort(404)   # not in the audience: the same answer as "doesn't exist"
        path = storage.path("chat", row["storage_name"])
        if not path.is_file():
            abort(404)
        return serve_ciphertext(path, True)   # Range requests on chunk boundaries

    @app.get("/files/<int:file_id>/ct")
    def file_ciphertext(file_id: int):
        return shared_ciphertext("files", file_id)

    @app.get("/stories/<int:story_id>/ct")
    def story_ciphertext(story_id: int):
        return shared_ciphertext("stories", story_id)

    # ---- socket events --------------------------------------------------

    def int_arg(data, key="id"):
        v = data.get(key) if isinstance(data, dict) else None
        return v if isinstance(v, int) and not isinstance(v, bool) else None

    def post_shared(table: str, data) -> dict:
        """file_post / story_post: {att, audience: [uid], envelope}. The
        upload must be the caller's finished "file" / "story" upload; the
        envelope must be addressed to exactly the audience's and the poster's
        current devices (E3.5 rules) and bound to this upload."""
        login = h.current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        if not isinstance(data, dict):
            return {"ok": False, "error": "bad_request"}
        if not storage.enabled:
            return {"ok": False, "error": "uploads_disabled"}
        if not h.rules_ok(login):
            return {"ok": False, "error": "rules"}
        if not h.limiter.allow(login):
            return {"ok": False, "error": "rate_limited"}
        scope = "file" if table == "files" else "story"
        att_id = data.get("att")
        if not isinstance(att_id, str) or not ATT_ID.fullmatch(att_id):
            return {"ok": False, "error": "bad_attachment"}
        up = db.att_get(att_id)
        if up is None or up["owner_login"] != login or up["scope"] != scope:
            return {"ok": False, "error": "bad_attachment"}
        if up["finished_at"] is None:
            return {"ok": False, "error": "not_finished"}
        audience, err = parse_audience(login, data.get("audience"))
        if err:
            return {"ok": False, "error": err, "max": MAX_AUDIENCE}
        text, err = h.check_audience_envelope(data.get("envelope"), att_id, login, audience, scope)
        if err:
            return {"ok": False, "error": err}
        row, err = db.add_shared(table, login, att_id, text, audience, cfg.message_lifetime_seconds,
                                 cfg.story_videos_per_day if table == "stories" else None)
        if err:
            if err == "video_limit":
                e = video_limit_error()
                return {"ok": False, "error": err, "message": e.message}
            return {"ok": False, "error": err}
        storage.mark_stored(row["storage_name"])
        if table == "files":
            tell(audience, "file_added", lambda lg: file_payload(row, lg))
            for s_ in h.presence.sids_for(login):
                socketio.emit("file_added", file_payload(row, login), to=s_)
            return {"ok": True, "file": file_payload(row, login), "limits": limits(login)}
        tell(audience, "story_added", lambda lg: story_payload(row, lg, set()))
        for s_ in h.presence.sids_for(login):
            socketio.emit("story_added", story_payload(row, login), to=s_)
        h.notify_story(login, audience)   # zero-content push; prefs/blocks checked server-side
        return {"ok": True, "story": story_payload(row, login), "limits": limits(login)}

    def remove_upload(table: str, row_id: int, login: str) -> dict:
        row = db.get_file(row_id) if table == "files" else db.get_story(row_id)
        if row is None or not (can_see(login, table, row) or h.is_admin(login)):
            return {"ok": False, "error": "not_found"}
        if row["owner_login"] != login and not h.is_admin(login):
            return {"ok": False, "error": "forbidden"}
        removed(table, [row])
        return {"ok": True}

    def removed(table: str, rows, reason: str | None = None) -> None:
        """Bytes first, then the rows; then tell the poster, the audience and
        any admin (they may have it open on the admin page)."""
        ids = [r["id"] for r in rows]
        who = db.audiences(table, ids)
        for r in rows:
            storage.unlink("chat", r["storage_name"])
        db.delete_upload_rows(table, ids)
        event = "files_removed" if table == "files" else "stories_removed"
        per: dict[str, list[int]] = {}
        for i in ids:
            for lg in who.get(i, set()):
                per.setdefault(lg, []).append(i)
        for lg, its in per.items():
            for s_ in h.presence.sids_for(lg):
                socketio.emit(event, {"ids": its, **({"reason": reason} if reason else {})}, to=s_)

    @socketio.on("audience_candidates")
    def on_audience_candidates(*_args):
        """Who a story or file can be shared with: everyone on Orbit except
        the caller and anyone with a block either way (the same rule
        parse_audience applies when posting)."""
        login = h.current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        people = []
        for r in db.all_users():
            lg = r["login"]
            if lg == login or h.login_for_uid(h.uid(lg)) != lg or blocked(login, lg) or h.is_bot(lg):
                continue
            people.append({"uid": h.uid(lg), "name": h.display_name(lg, r["display_name"], r["nickname"])})
        people.sort(key=lambda p: p["name"].lower())
        return {"ok": True, "people": people, "max": MAX_AUDIENCE}

    @socketio.on("file_post")
    def on_file_post(data):
        return post_shared("files", data)

    @socketio.on("story_post")
    def on_story_post(data):
        return post_shared("stories", data)

    @socketio.on("files_state")
    def on_files_state(*_args):
        login = h.current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        rows = [r for r in db.list_files(login) if r["owner_login"] == login or not blocked(login, r["owner_login"])]
        return {"ok": True, "files": [file_payload(r, login) for r in rows], "limits": limits(login)}

    @socketio.on("file_delete")
    def on_file_delete(data):
        login = h.current_login()
        fid = int_arg(data)
        if not login or fid is None:
            return {"ok": False, "error": "bad_request"}
        return remove_upload("files", fid, login)

    @socketio.on("stories_state")
    def on_stories_state(*_args):
        login = h.current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        seen = db.stories_seen_by(login)
        rows = [r for r in db.list_stories(login) if r["owner_login"] == login or not blocked(login, r["owner_login"])]
        return {"ok": True, "stories": [story_payload(r, login, seen) for r in rows], "limits": limits(login)}

    @socketio.on("story_view")
    def on_story_view(data):
        login = h.current_login()
        sid_ = int_arg(data)
        if not login or sid_ is None:
            return {"ok": False, "error": "bad_request"}
        row = db.get_story(sid_)
        if not can_see(login, "stories", row):
            return {"ok": False, "error": "not_found"}
        if db.add_story_view(sid_, login):
            row = db.get_story(sid_)
            if row:
                for s in h.presence.sids_for(row["owner_login"]):
                    socketio.emit("story_views", {"id": sid_, "views": row["view_count"]}, to=s)
        return {"ok": True}

    @socketio.on("story_viewers")
    def on_story_viewers(data):
        login = h.current_login()
        sid_ = int_arg(data)
        row = db.get_story(sid_) if sid_ is not None else None
        if not login or not can_see(login, "stories", row):
            return {"ok": False, "error": "not_found"}
        if row["owner_login"] != login:
            return {"ok": False, "error": "forbidden"}   # only the poster sees who viewed
        return {"ok": True, "viewers": [
            {"name": h.display_name(v["login"], v["display_name"], v["nickname"]), "at": v["viewed_at"]}
            for v in db.story_viewers(sid_)
        ]}

    @socketio.on("story_delete")
    def on_story_delete(data):
        login = h.current_login()
        sid_ = int_arg(data)
        if not login or sid_ is None:
            return {"ok": False, "error": "bad_request"}
        return remove_upload("stories", sid_, login)

    # ---- sweeping + admin -----------------------------------------------

    def sweep() -> None:
        """Expired uploads: delete the bytes on disk first, then the rows.
        Every ORPHAN_SWEEP_EVERY_S also removes files no row refers to."""
        for table in ("files", "stories"):
            rows = db.expired_uploads(table)
            if not rows:
                continue
            removed(table, rows, "expired")
            log.info("Expired %d %s", len(rows), table)
        dead = db.dead_attachments()   # expired, or their message was deleted
        if dead:
            for r in dead:
                storage.unlink("chat", r["storage_name"])
            db.delete_attachment_rows([r["id"] for r in dead])
            log.info("Removed %d chat attachment(s)", len(dead))
            db.prune_viewonce()
        stale = db.att_stale(ATT_STALE_MS)   # never finished, or finished but never sent
        if stale:
            for r in stale:
                storage.unlink("chat", r["storage_name"])
            db.att_delete([r["id"] for r in stale])
            log.info("Removed %d unfinished upload(s)", len(stale))
        # a reported attachment's ciphertext goes with its report
        storage.sweep_unlisted("reports", db.report_att_names(), REPORT_FILE_MIN_AGE_S)
        if time.monotonic() - state["last_orphan_sweep"] >= ORPHAN_SWEEP_EVERY_S:
            state["last_orphan_sweep"] = time.monotonic()
            # Phase E4: files and stories are ciphertext in chat/ like any
            # attachment; the files/ and stories/ folders only ever held the
            # old plaintext ones, which nothing refers to any more.
            storage.sweep_orphans({"files": set(), "stories": set(),
                                   "chat": db.all_attachment_names() | db.att_upload_names()
                                   | db.all_storage_names("files") | db.all_storage_names("stories"),
                                   "reports": db.report_att_names()})
            db.prune_upload_events()

    def admin_item(r) -> dict:
        """The admin page sees only what the server knows: who, when, how
        big, and for how many people. Never the envelope (it can't be read
        anyway)."""
        table = "stories" if "kind" in r.keys() else "files"
        return {"id": r["id"], "owner": h.uid(r["owner_login"]),
                "owner_name": h.display_name(r["owner_login"], r["display_name"], r["nickname"]),
                "kind": r["kind"] if table == "stories" else "file", "size": r["size_bytes"],
                "audience": len(db.audience(table, r["id"])),
                "created_at": r["created_at"], "expires_at": r["expires_at"]}

    def admin_payload() -> dict:
        return {
            "files": [admin_item(r) for r in db.list_files()],
            "stories": [admin_item(r) for r in db.list_stories()],
            "uploads_enabled": storage.enabled,
            "uploads_error": storage.error,
        }

    return type("Uploads", (), {"sweep": staticmethod(sweep), "admin_payload": staticmethod(admin_payload),
                                "storage": storage, "issue_view_token": staticmethod(issue_view_token),
                                "claim": staticmethod(claim), "report_attachment": staticmethod(report_attachment),
                                "parse_audience": staticmethod(parse_audience),
                                "shared_owner": staticmethod(shared_owner)})()
