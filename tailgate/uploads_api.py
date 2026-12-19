"""Files tab and Stories: HTTP routes for the bytes, Socket.IO for the rest.

HTTP (all behind the same Tailscale identity gate as every page):
  POST /api/files                raw body = the file, X-Filename header
  POST /api/stories              raw body = photo/video, X-Filename header
  GET  /files/<id>/download      always Content-Disposition: attachment
  GET  /files/<id>/preview       inline, only for JPEG/PNG/GIF/WebP (magic bytes)
  GET  /stories/<id>/media       inline (media we produced ourselves)
  POST /api/attach               a photo/video/file sent IN a chat ("+" menu);
                                 X-Group header = group id, X-Conv = DM id
  GET  /a/<attachment id>        photos/videos inline, other files as downloads;
                                 only for CURRENT members of that group or DM

Uploads are raw request bodies, not multipart forms, so nothing parses or
buffers them: they're streamed straight to disk. Uploads must carry
`X-Tailgate: 1` and a matching Origin, so another website can't make a
friend's browser upload (a custom header can't be sent cross-site without a
CORS preflight, which we never approve).

Socket.IO events: files_state, file_delete, stories_state, story_view,
story_viewers, story_delete, upload_check. Broadcasts: file_added,
files_removed, story_added, stories_removed, and story_views (owner only).
"""

from __future__ import annotations

import logging
import secrets
import threading
import time
from urllib.parse import unquote

from flask import abort, current_app, g, jsonify, request, send_file

from . import media
from .uploads import Storage, UploadError, clean_filename, fmt_gb
from .dms import CONV_ID

log = logging.getLogger("tailgate.uploads")

ORPHAN_SWEEP_EVERY_S = 10 * 60
CHAT_VIDEO_TIMEOUT_S = 600    # stream copy of up to 1 GB on a Pi's disk
ATT_ID_LEN = 12
VOICE_MAX_SECONDS = 120
VIEW_TOKEN_TTL_S = 60         # a view token is good for one fetch, within a minute
FILE_CSP = "default-src 'none'; sandbox"
PREVIEW_CSP = "default-src 'none'; img-src 'self'; sandbox"


def install(app, socketio, cfg, db, h):
    storage = Storage(cfg.upload_dir, cfg.upload_dir_explicit, cfg.min_free_disk_bytes)
    media_lock = threading.Lock()   # one Pillow/ffmpeg job at a time: bounded memory/CPU
    state = {"last_orphan_sweep": float("-inf")}   # first sweep runs at startup
    if not media.FFPROBE or not media.FFMPEG:
        log.warning("ffprobe/ffmpeg not found: video stories are disabled (sudo apt install ffmpeg)")

    # ---- payloads -------------------------------------------------------

    def file_payload(r) -> dict:
        return {
            "id": r["id"], "name": r["original_name"], "size": r["size_bytes"],
            "owner": h.uid(r["owner_login"]), "owner_name": h.display_name(r["owner_login"], r["display_name"], r["nickname"]),
            "preview": bool(r["preview_mime"]), "created_at": r["created_at"], "expires_at": r["expires_at"],
        }

    def story_payload(r, me: str | None = None, seen: set | None = None) -> dict:
        p = {
            "id": r["id"], "owner": h.uid(r["owner_login"]),
            "owner_name": h.display_name(r["owner_login"], r["display_name"], r["nickname"]),
            "kind": r["kind"], "duration_ms": r["duration_ms"],
            "created_at": r["created_at"], "expires_at": r["expires_at"],
        }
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
            "video_ok": bool(media.FFPROBE and media.FFMPEG),
        }

    # ---- shared checks (used before the body is read, and by upload_check) ----

    def precheck(kind: str, login: str, size: int | None, is_video: bool) -> None:
        if not storage.enabled:
            raise UploadError(503, "uploads_disabled", "Uploads are off: the server's upload folder isn't available.")
        if not h.rules_ok(login):
            raise UploadError(403, "rules", "Please agree to the house rules first.")
        if kind == "file":
            if size is not None and size > cfg.max_file_bytes:
                raise UploadError(413, "too_big", f"Files can be at most {fmt_gb(cfg.max_file_bytes)}.")
            if size is not None and db.file_usage(login) + size > cfg.file_quota_bytes:
                raise quota_error("file")
        else:
            if size is not None and size > cfg.story_max_bytes:
                raise UploadError(413, "too_big", f"Stories can be at most {fmt_gb(cfg.story_max_bytes)}.")
            if size is not None and db.story_usage(login) + size > cfg.story_quota_bytes:
                raise quota_error("story")
            if is_video:
                if not (media.FFPROBE and media.FFMPEG):
                    raise UploadError(503, "no_ffprobe", "Video stories are unavailable on this server right now.")
                if db.videos_last_24h(login) >= cfg.story_videos_per_day:
                    raise video_limit_error()
        if size is not None:
            storage.check_disk(size)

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
        """CSRF guard for the upload POSTs."""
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

    def declared_length() -> int | None:
        if request.content_length is not None:
            return request.content_length
        return None

    # ---- upload routes --------------------------------------------------

    @app.post("/api/files")
    def upload_file():
        login = g.ident.login
        try:
            check_origin()
            declared = declared_length()
            precheck("file", login, declared, False)
            name = clean_filename(unquote(request.headers.get("X-Filename", "")))
            # This route's own limit (the global one is 64 KB). +1 so a chunked body
            # of exactly the limit can still read its EOF; receive() enforces the exact cap.
            request.max_content_length = cfg.max_file_bytes + 1
            too_big = UploadError(413, "too_big", f"Files can be at most {fmt_gb(cfg.max_file_bytes)}.")
            with storage.slot(login), storage.reservation(
                ("files", login), db.file_usage(login), cfg.file_quota_bytes, declared or 0, quota_error("file")
            ) as (grow, held):
                tmp = storage.new_tmp()
                try:
                    size = storage.receive(request.stream, tmp, cfg.max_file_bytes, declared, grow, held, too_big)
                    preview = media.preview_mime(tmp)   # magic bytes only; the file is never processed
                    stored = storage.finalize(tmp, "files")
                finally:
                    storage.release_tmp(tmp)
                try:
                    row = db.add_file(login, stored, name, size, preview, cfg.message_lifetime_seconds)
                except Exception:
                    storage.unlink("files", stored)
                    raise
                storage.mark_stored(stored)
        except UploadError as e:
            return error_response(e)
        payload = file_payload(row)
        socketio.emit("file_added", payload)
        return jsonify({"ok": True, "file": payload, "limits": limits(login)})

    @app.post("/api/stories")
    def upload_story():
        login = g.ident.login
        try:
            check_origin()
            declared = declared_length()
            hinted_video = request.headers.get("X-Media-Kind") == "video"
            precheck("story", login, declared, hinted_video)
            request.max_content_length = cfg.story_max_bytes + 1
            too_big = UploadError(413, "too_big", f"Stories can be at most {fmt_gb(cfg.story_max_bytes)}.")
            with storage.slot(login), storage.reservation(
                ("stories", login), db.story_usage(login), cfg.story_quota_bytes, declared or 0, quota_error("story")
            ) as (grow, held):
                raw = storage.new_tmp()
                out = storage.new_tmp()
                try:
                    storage.receive(request.stream, raw, cfg.story_max_bytes, declared, grow, held, too_big)
                    kind = media.detect_story_kind(raw)
                    with media_lock:
                        duration_ms = None
                        if kind == "video":
                            if not (media.FFPROBE and media.FFMPEG):
                                raise UploadError(503, "no_ffprobe", "Video stories are unavailable on this server right now.")
                            if db.videos_last_24h(login) >= cfg.story_videos_per_day:
                                raise video_limit_error()
                            info = media.probe_video(raw)
                            media.check_duration(info, cfg.story_video_max_seconds)
                            mime = media.strip_video(raw, out, info)
                            check = media.probe_video(out)          # verify what we produced
                            media.check_duration(check, cfg.story_video_max_seconds)
                            duration_ms = int(check.duration * 1000)
                        else:
                            media.process_photo(raw, out)
                            mime = "image/jpeg"
                        storage.release_tmp(raw)                     # raw input (with GPS) gone now
                        size = out.stat().st_size
                        if db.story_usage(login) + size > cfg.story_quota_bytes:
                            raise quota_error("story")
                        stored = storage.finalize(out, "stories")
                        try:
                            row = db.add_story(login, kind, stored, mime, size, duration_ms, cfg.message_lifetime_seconds)
                        except Exception:
                            storage.unlink("stories", stored)
                            raise
                        storage.mark_stored(stored)
                finally:
                    storage.release_tmp(raw)
                    storage.release_tmp(out)
        except UploadError as e:
            return error_response(e)
        socketio.emit("story_added", story_payload(row))
        h.notify_story(login)   # zero-content push; prefs/blocks/visibility checked server-side
        return jsonify({"ok": True, "story": story_payload(row, login), "limits": limits(login)})

    # ---- chat attachments ("+" menu: Attach file / Camera) ----------------

    def attach_target(login: str) -> tuple[str, str]:
        """("group", id) or ("dm", id) that the login may post in RIGHT NOW:
        the same membership / participant(write=True) checks as a text message.
        There is no everyone room any more, so a request naming neither is refused."""
        gid, conv = request.headers.get("X-Group"), request.headers.get("X-Conv")
        if (gid is None) == (conv is None):
            raise UploadError(410, "gone", "Pick a group or a DM to send this to.")
        target = gid if gid is not None else conv
        if not CONV_ID.fullmatch(target):
            raise UploadError(404, "not_found", "That conversation doesn't exist.")
        err = h.group_writer(login, gid) if gid is not None else h.dm_writer(login, conv)
        if err:
            raise UploadError(404 if err == "not_found" else 403, err, "You can't send to this conversation.")
        return ("group", gid) if gid is not None else ("dm", conv)

    def can_read_scope(login: str, scope: str) -> bool:
        """May login read an attachment stored under scope? Re-checked on
        every request, so leaving a group or DM cuts access off at once."""
        if scope.startswith("g:"):
            return h.group_reader(login, scope[2:])
        if scope == "main":
            return False   # the everyone room is gone
        return h.dm_reader(login, scope)

    # X-Kind picks what the "+" menu is sending; anything else is a normal attachment.
    MODES = {"viewonce", "voice", "doodle"}

    def mode_limit(mode: str) -> tuple[int, str]:
        if mode == "voice":
            return media.VOICE_MAX_BYTES, "Voice messages can be at most 10 MB."
        if mode == "doodle":
            return media.DOODLE_MAX_BYTES, "Doodles can be at most 4 MB."
        return cfg.max_file_bytes, f"Files can be at most {fmt_gb(cfg.max_file_bytes)}."

    def process(mode: str, raw, out):
        """Returns (message kind, mime, source path, extra data). Runs under media_lock."""
        if mode == "viewonce":
            if media.detect_attachment_kind(raw) != "photo":
                raise UploadError(415, "not_photo", "View once is for photos only (JPEG, PNG, WebP, GIF).")
            media.process_photo(raw, out)   # same stripping as stories; bomb guard on
            return "viewonce", "image/jpeg", out, {}
        if mode == "voice":
            info = media.probe_audio(raw)
            if info.duration is not None:
                media.check_voice_duration(info, VOICE_MAX_SECONDS)   # reject early when we can
            mime = media.strip_audio(raw, out, info)
            check = media.probe_audio(out)    # verify what we produced (WebM gets its duration here)
            media.check_voice_duration(check, VOICE_MAX_SECONDS)
            return "voice", mime, out, {"duration_ms": int(check.duration * 1000)}
        if mode == "doodle":
            w, hgt = media.process_doodle(raw, out)
            return "doodle", "image/png", out, {"w": w, "h": hgt}
        kind = media.detect_attachment_kind(raw)
        if kind == "photo":
            media.process_photo(raw, out)   # strips EXIF/GPS; bomb guard on
            size_px = media.image_size(out)
            return "photo", "image/jpeg", out, ({"w": size_px[0], "h": size_px[1]} if size_px else {})
        if kind == "video":
            try:
                info = media.probe_video(raw)
            except UploadError:
                info = None   # not a video we can clean: it's just a file
            if info is not None and media.FFMPEG:
                mime = media.strip_video(raw, out, info, timeout=CHAT_VIDEO_TIMEOUT_S)
                return "video", mime, out, {"duration_ms": int(info.duration * 1000)}
        return "file", "application/octet-stream", raw, {}   # stored untouched, served as a download

    @app.post("/api/attach")
    def upload_attachment():
        login = g.ident.login
        try:
            check_origin()
            declared = declared_length()
            mode = request.headers.get("X-Kind", "")
            if mode and mode not in MODES:
                raise UploadError(400, "bad_request", "Bad request.")
            limit, limit_msg = mode_limit(mode)
            too_big = UploadError(413, "too_big", limit_msg)
            if declared is not None and declared > limit:
                raise too_big
            where, target = attach_target(login)
            precheck("file", login, declared, False)   # same 1 GB limit and 1.5 GB quota as Files
            if mode == "voice" and not (media.FFPROBE and media.FFMPEG):
                raise UploadError(503, "no_ffprobe", "Voice messages are unavailable on this server right now.")
            if not h.limiter.allow(login):             # counts like a message
                raise UploadError(429, "rate_limited", "You're sending too fast. Wait a moment.")
            name = clean_filename(unquote(request.headers.get("X-Filename", "")))
            request.max_content_length = limit + 1
            with storage.slot(login), storage.reservation(
                ("files", login), db.file_usage(login), cfg.file_quota_bytes, declared or 0, quota_error("file")
            ) as (grow, held):
                raw = storage.new_tmp()
                out = storage.new_tmp()
                try:
                    storage.receive(request.stream, raw, limit, declared, grow, held, too_big)
                    with media_lock:
                        kind, mime, src, extra = process(mode, raw, out)
                    if src is out:
                        storage.release_tmp(raw)   # the original (with its metadata) is gone now
                    size = src.stat().st_size
                    if db.file_usage(login) + size > cfg.file_quota_bytes:
                        raise quota_error("file")
                    stored = storage.finalize(src, "chat")
                finally:
                    storage.release_tmp(raw)
                    storage.release_tmp(out)
                att_id = secrets.token_urlsafe(9)
                if kind in ("photo", "video"):
                    name = name.rsplit(".", 1)[0] + (".jpg" if kind == "photo" else ".mp4" if mime == "video/mp4" else ".webm")
                elif kind in ("voice", "doodle", "viewonce"):
                    name = {"voice": "voice." + ("m4a" if mime == "audio/mp4" else "webm"),
                            "doodle": "doodle.png", "viewonce": "photo.jpg"}[kind]
                if kind == "viewonce":
                    # no id, no size, no preview: the bubble says "Photo, tap to view" and that's all
                    data = {"type": "viewonce"}
                    body = "\U0001F4F7 Photo \u00B7 view once"
                else:
                    data = {"att": att_id, "type": kind, "name": name, "size": size, **extra}
                    if kind == "voice":
                        secs = round(extra["duration_ms"] / 1000)
                        body = f"\U0001F3A4 Voice message ({secs // 60}:{secs % 60:02d})"
                    else:
                        body = {"photo": "\U0001F4F7 Photo", "video": "\U0001F3AC Video",
                                "doodle": "\U0001F58D Doodle"}.get(kind, "\U0001F4CE " + name)
                attachment = {"id": att_id, "kind": kind, "storage_name": stored, "mime": mime, "name": name, "size": size}
                try:
                    post = h.post_group if where == "group" else h.post_dm
                    row, err = post(login, target, kind, body, data, attachment)   # re-checks membership
                except Exception:
                    storage.unlink("chat", stored)
                    raise
                if err:
                    storage.unlink("chat", stored)
                    raise UploadError(403, err, "You can't send to this conversation.")
                storage.mark_stored(stored)
        except UploadError as e:
            return error_response(e)
        return jsonify({"ok": True, "id": row["id"], "limits": limits(login)})

    @app.get("/a/<att_id>")
    def attachment_media(att_id: str):
        if len(att_id) != ATT_ID_LEN:
            abort(404)
        row = db.get_attachment(att_id)
        if row is None or row["kind"] == "viewonce":   # view-once photos only via a single-use token
            abort(404)
        if not can_read_scope(g.ident.login, row["scope"]):
            abort(404)   # same answer as "doesn't exist"
        path = storage.path("chat", row["storage_name"])
        if not path.is_file():
            abort(404)
        if row["kind"] == "file":
            resp = send_file(path, mimetype="application/octet-stream", as_attachment=True,
                             download_name=row["original_name"], conditional=True, max_age=0)
            resp.headers["Content-Security-Policy"] = FILE_CSP
        else:
            resp = send_file(path, mimetype=row["mime"], conditional=True, max_age=0)   # Range for iOS video
            resp.headers["Content-Disposition"] = "inline"
            resp.headers["Content-Security-Policy"] = PREVIEW_CSP
        resp.headers["X-Content-Type-Options"] = "nosniff"
        return resp

    # ---- view once -----------------------------------------------------
    # Each recipient gets a single-use, short-lived token, bound to their
    # login. The first GET with it serves the photo and records the view; the
    # token is gone after that, and the database refuses a second view for
    # the same person anyway. HEAD and Range get nothing (no partial "peeks").
    # Once every recipient has opened it, the file is deleted from disk.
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
            body = path.read_bytes()   # a processed JPEG: a few MB at most
        except OSError:
            abort(404)
        if not db.viewonce_mark(scope, key, login):
            abort(404)   # already opened: refreshes and second tabs get nothing
        opened = db.viewonce_opened(scope, key)
        if h.viewonce_recipients(scope, key, att["owner_login"]) <= set(opened):
            storage.unlink("chat", att["storage_name"])   # everyone has seen it: gone from disk
            db.delete_attachment_rows([att["id"]])
        h.viewonce_opened(scope, key, opened)
        resp = current_app.response_class(body, mimetype="image/jpeg")
        resp.headers["Cache-Control"] = "no-store, private"
        resp.headers["Content-Disposition"] = "inline"
        resp.headers["Content-Security-Policy"] = PREVIEW_CSP
        resp.headers["X-Content-Type-Options"] = "nosniff"
        return resp

    # ---- serving --------------------------------------------------------

    @app.get("/files/<int:file_id>/download")
    def download_file(file_id: int):
        row = db.get_file(file_id)
        if row is None:
            abort(404)
        path = storage.path("files", row["storage_name"])
        if not path.is_file():
            abort(404)
        resp = send_file(path, mimetype="application/octet-stream", as_attachment=True,
                         download_name=row["original_name"], conditional=True, max_age=0)
        resp.headers["Content-Security-Policy"] = FILE_CSP
        resp.headers["X-Content-Type-Options"] = "nosniff"
        return resp

    @app.get("/files/<int:file_id>/preview")
    def preview_file(file_id: int):
        row = db.get_file(file_id)
        if row is None or row["preview_mime"] not in media.PREVIEW_MIMES:
            abort(404)
        path = storage.path("files", row["storage_name"])
        if not path.is_file():
            abort(404)
        resp = send_file(path, mimetype=row["preview_mime"], conditional=True, max_age=0)
        resp.headers["Content-Disposition"] = "inline"
        resp.headers["Content-Security-Policy"] = PREVIEW_CSP
        resp.headers["X-Content-Type-Options"] = "nosniff"
        return resp

    @app.get("/stories/<int:story_id>/media")
    def story_media(story_id: int):
        row = db.get_story(story_id)
        if row is None:
            abort(404)
        path = storage.path("stories", row["storage_name"])
        if not path.is_file():
            abort(404)
        resp = send_file(path, mimetype=row["mime"], conditional=True, max_age=0)  # Range support for iOS video
        resp.headers["Content-Disposition"] = "inline"
        resp.headers["Content-Security-Policy"] = PREVIEW_CSP
        resp.headers["X-Content-Type-Options"] = "nosniff"
        return resp

    # ---- socket events --------------------------------------------------

    def remove_upload(table: str, sub: str, row_id: int, login: str) -> dict:
        row = db.upload_row(table, row_id)
        if row is None:
            return {"ok": False, "error": "not_found"}
        if row["owner_login"] != login and not h.is_admin(login):
            return {"ok": False, "error": "forbidden"}
        storage.unlink(sub, row["storage_name"])      # bytes first...
        db.delete_upload_rows(table, [row_id])        # ...then the row
        socketio.emit("files_removed" if table == "files" else "stories_removed", {"ids": [row_id]})
        return {"ok": True}

    def int_arg(data, key="id"):
        v = data.get(key) if isinstance(data, dict) else None
        return v if isinstance(v, int) and not isinstance(v, bool) else None

    @socketio.on("files_state")
    def on_files_state(*_args):
        login = h.current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        return {"ok": True, "files": [file_payload(r) for r in db.list_files()], "limits": limits(login)}

    @socketio.on("file_delete")
    def on_file_delete(data):
        login = h.current_login()
        fid = int_arg(data)
        if not login or fid is None:
            return {"ok": False, "error": "bad_request"}
        return remove_upload("files", "files", fid, login)

    @socketio.on("stories_state")
    def on_stories_state(*_args):
        login = h.current_login()
        if not login:
            return {"ok": False, "error": "not_invited"}
        seen = db.stories_seen_by(login)
        return {"ok": True, "stories": [story_payload(r, login, seen) for r in db.list_stories()], "limits": limits(login)}

    @socketio.on("story_view")
    def on_story_view(data):
        login = h.current_login()
        sid_ = int_arg(data)
        if not login or sid_ is None:
            return {"ok": False}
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
        if not login or row is None:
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
        return remove_upload("stories", "stories", sid_, login)

    @socketio.on("upload_check")
    def on_upload_check(data):
        """Lets the client show a clear message before sending a big body."""
        login = h.current_login()
        if not login or not isinstance(data, dict):
            return {"ok": False, "error": "bad_request", "message": "Bad request."}
        kind = "story" if data.get("kind") == "story" else "file"
        size = int_arg(data, "size")
        try:
            precheck(kind, login, size, bool(data.get("video")))
        except UploadError as e:
            return {"ok": False, "error": e.code, "message": e.message}
        return {"ok": True}

    # ---- sweeping + admin -----------------------------------------------

    def sweep() -> None:
        """Expired uploads: delete the bytes on disk first, then the rows.
        Every ORPHAN_SWEEP_EVERY_S also removes files no row refers to."""
        for table, event in (("files", "files_removed"), ("stories", "stories_removed")):
            rows = db.expired_uploads(table)
            if not rows:
                continue
            for r in rows:
                storage.unlink(table, r["storage_name"])
            ids = [r["id"] for r in rows]
            db.delete_upload_rows(table, ids)
            log.info("Expired %d %s", len(ids), table)
            socketio.emit(event, {"ids": ids, "reason": "expired"})
        dead = db.dead_attachments()   # expired, or their message was deleted
        if dead:
            for r in dead:
                storage.unlink("chat", r["storage_name"])
            db.delete_attachment_rows([r["id"] for r in dead])
            log.info("Removed %d chat attachment(s)", len(dead))
            db.prune_viewonce()
        if time.monotonic() - state["last_orphan_sweep"] >= ORPHAN_SWEEP_EVERY_S:
            state["last_orphan_sweep"] = time.monotonic()
            storage.sweep_orphans({"files": db.all_storage_names("files"),
                                   "stories": db.all_storage_names("stories"),
                                   "chat": db.all_attachment_names()})
            db.prune_upload_events()

    def admin_payload() -> dict:
        return {
            "files": [file_payload(r) for r in db.list_files()],
            "stories": [story_payload(r) for r in db.list_stories()],
            "uploads_enabled": storage.enabled,
            "uploads_error": storage.error,
        }

    return type("Uploads", (), {"sweep": staticmethod(sweep), "admin_payload": staticmethod(admin_payload),
                                "storage": storage, "issue_view_token": staticmethod(issue_view_token)})()
