"""Inspecting uploads and making story media safe to share.

Files tab uploads are NEVER processed: the only thing we do is read the first
few bytes to decide whether an inline image preview is allowed.

Stories are the exception, because they must be stripped of location data:
  * photos: decoded with Pillow (decompression-bomb protection left ON and
    tightened to an error), auto-rotated, re-saved as JPEG with no EXIF/XMP.
  * videos: ffprobe reads metadata only, then `ffmpeg -c copy` remuxes the
    first video + audio stream with all metadata dropped. No re-encoding.
ffprobe/ffmpeg only get to use the local file protocol and a short list of
container formats, so a crafted "video" (say, a playlist pointing elsewhere)
can't make them read other files or reach the network.
"""

from __future__ import annotations

import json
import math
import shutil
import subprocess
import warnings
from dataclasses import dataclass
from pathlib import Path

from .uploads import UploadError

PREVIEW_MIMES = {"image/jpeg", "image/png", "image/gif", "image/webp"}
PHOTO_MAX_EDGE = 2560          # stories are viewed full-screen on phones
PHOTO_MAX_PIXELS_NON_JPEG = 40_000_000   # PNG/WebP can't be draft-decoded; bound memory
FFPROBE = shutil.which("ffprobe")
FFMPEG = shutil.which("ffmpeg")
FF_SAFE = ["-protocol_whitelist", "file", "-format_whitelist", "mov,mp4,matroska,webm"]
MP4_VIDEO = {"h264", "hevc", "av1"}
MP4_AUDIO = {"aac", "mp3", "alac", "ac3", "eac3", "opus", "flac"}
WEBM_VIDEO = {"vp8", "vp9", "av1"}
WEBM_AUDIO = {"opus", "vorbis"}
DURATION_TOLERANCE_S = 0.25    # phones often record 15.03s for "15s"


def _head(path: Path, n: int = 32) -> bytes:
    with open(path, "rb") as f:
        return f.read(n)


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


def preview_mime(path: Path) -> str | None:
    return sniff_image(_head(path))


def image_size(path: Path) -> tuple[int, int] | None:
    """Width/height of an image we produced ourselves (header read only)."""
    from PIL import Image
    try:
        with Image.open(path) as im:
            return im.size
    except Exception:
        return None


def detect_attachment_kind(path: Path) -> str:
    """'photo', 'video' or 'file' for a chat attachment, by magic bytes only.
    Anything that isn't a photo or video we can clean is just a file."""
    head = _head(path)
    if sniff_image(head):
        return "photo"
    if head[4:8] == b"ftyp" and head[8:12] not in (b"heic", b"heix", b"hevc", b"heim", b"heis", b"mif1",
                                                    b"msf1", b"avif"):
        return "video"
    if head[:4] == b"\x1a\x45\xdf\xa3":
        return "video"
    return "file"


def detect_story_kind(path: Path) -> str:
    head = _head(path)
    if sniff_image(head):
        return "photo"
    if head[4:8] == b"ftyp":
        brand = head[8:12]
        if brand in (b"heic", b"heix", b"hevc", b"heim", b"heis", b"mif1", b"msf1", b"avif"):
            raise UploadError(415, "heic", "HEIC/AVIF photos aren't supported. Share the photo as a JPEG "
                                           "(iPhone Settings > Camera > Formats > Most Compatible).")
        return "video"
    if head[:4] == b"\x1a\x45\xdf\xa3":   # EBML: WebM / Matroska
        return "video"
    raise UploadError(415, "not_media", "Stories must be a photo (JPEG, PNG, WebP, GIF) or a video (MP4, MOV, WebM).")


# ---- photos --------------------------------------------------------------

def process_photo(src: Path, dst: Path) -> None:
    """Decode, auto-rotate, downscale and re-save as JPEG without EXIF/XMP
    (so no GPS). Keeps only the ICC color profile so colors stay right."""
    from PIL import Image, ImageOps, UnidentifiedImageError

    try:
        with warnings.catch_warnings():
            # Pillow warns past MAX_IMAGE_PIXELS and errors at 2x. We treat
            # the warning as an error too, and never raise the limit.
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(src) as im:
                if im.format not in ("JPEG", "MPO", "PNG", "WEBP", "GIF"):
                    raise UploadError(415, "not_media", "That photo format isn't supported.")
                if im.format in ("JPEG", "MPO"):
                    im.draft("RGB", (PHOTO_MAX_EDGE, PHOTO_MAX_EDGE))  # decode at reduced size: low memory
                elif im.width * im.height > PHOTO_MAX_PIXELS_NON_JPEG:
                    raise UploadError(413, "image_too_large", "That image is too large to process.")
                icc = im.info.get("icc_profile")
                im.load()
                out = ImageOps.exif_transpose(im)   # apply rotation before the EXIF goes away
                if out.mode in ("RGBA", "LA", "PA") or (out.mode == "P" and "transparency" in out.info):
                    rgba = out.convert("RGBA")
                    bg = Image.new("RGB", rgba.size, (0x1C, 0x1C, 0x1E))
                    bg.paste(rgba, mask=rgba.getchannel("A"))
                    out = bg
                else:
                    out = out.convert("RGB")
                out.thumbnail((PHOTO_MAX_EDGE, PHOTO_MAX_EDGE))
                out.info = {}   # drop everything carried over (exif, xmp, comments, ...)
                save = {"quality": 88, "optimize": True, "progressive": True}
                if icc:
                    save["icc_profile"] = icc
                out.save(dst, "JPEG", **save)
    except UploadError:
        raise
    except (Image.DecompressionBombError, Image.DecompressionBombWarning):
        raise UploadError(413, "image_too_large", "That image is too large to process.") from None
    except (UnidentifiedImageError, OSError, ValueError, SyntaxError):
        raise UploadError(415, "bad_image", "That photo couldn't be read.") from None


# ---- videos --------------------------------------------------------------

@dataclass
class VideoInfo:
    duration: float
    container: str     # "mp4" or "webm"
    vcodec: str
    acodec: str | None


def _run(cmd: list[str], timeout: int) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout, check=False)


def probe_video(path: Path) -> VideoInfo:
    if not FFPROBE:
        raise UploadError(503, "no_ffprobe", "Video stories are unavailable: ffprobe isn't installed on the server.")
    try:
        r = _run([FFPROBE, "-v", "error", *FF_SAFE, "-print_format", "json",
                  "-show_format", "-show_streams", f"file:{path}"], timeout=30)
        data = json.loads(r.stdout or b"{}")
    except (subprocess.TimeoutExpired, ValueError):
        data = {}
    fmt = data.get("format") or {}
    streams = data.get("streams") or []
    video = next((s for s in streams if s.get("codec_type") == "video"
                  and not (s.get("disposition") or {}).get("attached_pic")), None)
    if not fmt or video is None:
        raise UploadError(415, "bad_video", "That video couldn't be read.")
    audio = next((s for s in streams if s.get("codec_type") == "audio"), None)
    names = set((fmt.get("format_name") or "").split(","))
    container = "mp4" if "mov" in names or "mp4" in names else "webm" if names & {"matroska", "webm"} else ""
    vcodec = video.get("codec_name", "")
    acodec = audio.get("codec_name") if audio else None
    ok_v, ok_a = (MP4_VIDEO, MP4_AUDIO) if container == "mp4" else (WEBM_VIDEO, WEBM_AUDIO)
    if not container or vcodec not in ok_v or (acodec and acodec not in ok_a):
        raise UploadError(415, "bad_video", "That video format isn't supported. Use MP4/MOV (H.264 or HEVC) or WebM.")
    durations = []
    for v in [fmt.get("duration"), video.get("duration"), audio.get("duration") if audio else None]:
        try:
            d = float(v)
            if math.isfinite(d):   # a "nan"/"inf" duration would slip past the length check
                durations.append(d)
        except (TypeError, ValueError):
            pass
    if not durations:
        raise UploadError(415, "bad_video", "Couldn't tell how long that video is.")
    return VideoInfo(duration=max(durations), container=container, vcodec=vcodec, acodec=acodec)


def check_duration(info: VideoInfo, max_seconds: float) -> None:
    if info.duration > max_seconds + DURATION_TOLERANCE_S:
        raise UploadError(422, "video_too_long",
                          f"Videos can be at most {max_seconds:g} seconds. This one is {info.duration:.1f} seconds.")


def strip_video(src: Path, dst: Path, info: VideoInfo, timeout: int = 180) -> str:
    """Stream-copy the first video (+ first audio) stream into a fresh
    container with all metadata, chapters and data/subtitle tracks dropped.
    Returns the output MIME type."""
    if not FFMPEG:
        raise UploadError(503, "no_ffprobe", "Video stories are unavailable: ffmpeg isn't installed on the server.")
    cmd = [FFMPEG, "-nostdin", "-v", "error", *FF_SAFE, "-i", f"file:{src}",
           "-map", "0:v:0", "-map", "0:a:0?",
           "-c", "copy",
           "-map_metadata", "-1", "-map_metadata:s:v", "-1", "-map_metadata:s:a", "-1",
           "-map_chapters", "-1", "-dn", "-sn",
           "-fflags", "+bitexact"]
    if info.container == "mp4":
        if info.vcodec == "hevc":
            cmd += ["-tag:v", "hvc1"]       # Safari needs hvc1 to play HEVC in MP4
        cmd += ["-movflags", "+faststart", "-f", "mp4"]
        mime = "video/mp4"
    else:
        cmd += ["-f", "webm"]
        mime = "video/webm"
    cmd.append(f"file:{dst}")
    try:
        r = _run(cmd, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise UploadError(422, "bad_video", "That video took too long to process.") from None
    if r.returncode != 0 or not dst.exists() or dst.stat().st_size == 0:
        raise UploadError(415, "bad_video", "That video couldn't be processed.")
    return mime


# ---- voice messages --------------------------------------------------------

VOICE_MAX_BYTES = 10 * 1024 * 1024    # 2 minutes of phone audio is ~1-4 MB; anything bigger isn't a voice note
VOICE_AUDIO = {"aac", "opus", "mp3", "vorbis"}


@dataclass
class AudioInfo:
    duration: float | None     # Chrome's WebM recordings carry none until remuxed
    container: str             # "mp4" or "webm"
    acodec: str


def probe_audio(path: Path) -> AudioInfo:
    """ffprobe an audio-only recording (MediaRecorder: MP4/AAC on iOS, WebM/Opus elsewhere)."""
    if not FFPROBE:
        raise UploadError(503, "no_ffprobe", "Voice messages are unavailable: ffprobe isn't installed on the server.")
    try:
        r = _run([FFPROBE, "-v", "error", *FF_SAFE, "-print_format", "json",
                  "-show_format", "-show_streams", f"file:{path}"], timeout=30)
        data = json.loads(r.stdout or b"{}")
    except (subprocess.TimeoutExpired, ValueError):
        data = {}
    fmt = data.get("format") or {}
    streams = data.get("streams") or []
    audio = next((s for s in streams if s.get("codec_type") == "audio"), None)
    if not fmt or audio is None:
        raise UploadError(415, "bad_audio", "That recording couldn't be read.")
    names = set((fmt.get("format_name") or "").split(","))
    container = "mp4" if "mov" in names or "mp4" in names else "webm" if names & {"matroska", "webm"} else ""
    acodec = audio.get("codec_name", "")
    if not container or acodec not in VOICE_AUDIO:
        raise UploadError(415, "bad_audio", "That recording format isn't supported.")
    durations = []
    for v in (fmt.get("duration"), audio.get("duration")):
        try:
            d = float(v)
            if math.isfinite(d) and d > 0:
                durations.append(d)
        except (TypeError, ValueError):
            pass
    return AudioInfo(duration=max(durations) if durations else None, container=container, acodec=acodec)


def check_voice_duration(info: AudioInfo, max_seconds: float) -> None:
    if info.duration is None:
        raise UploadError(415, "bad_audio", "Couldn't tell how long that recording is.")
    if info.duration > max_seconds + DURATION_TOLERANCE_S:
        raise UploadError(422, "voice_too_long",
                          f"Voice messages can be at most {max_seconds / 60:g} minutes. This one is {info.duration:.0f} seconds.")


def strip_audio(src: Path, dst: Path, info: AudioInfo) -> str:
    """Stream-copy the first audio stream into a fresh container with all
    metadata dropped (no re-encode). Returns the output MIME type."""
    if not FFMPEG:
        raise UploadError(503, "no_ffprobe", "Voice messages are unavailable: ffmpeg isn't installed on the server.")
    mp4 = info.container == "mp4" and info.acodec in ("aac", "mp3")
    cmd = [FFMPEG, "-nostdin", "-v", "error", *FF_SAFE, "-i", f"file:{src}",
           "-map", "0:a:0", "-vn", "-c", "copy",
           "-map_metadata", "-1", "-map_metadata:s:a", "-1", "-map_chapters", "-1", "-dn", "-sn",
           "-fflags", "+bitexact"]
    if mp4:
        cmd += ["-movflags", "+faststart", "-f", "mp4"]
        mime = "audio/mp4"
    else:
        cmd += ["-f", "webm"]
        mime = "audio/webm"
    cmd.append(f"file:{dst}")
    try:
        r = _run(cmd, timeout=60)
    except subprocess.TimeoutExpired:
        raise UploadError(422, "bad_audio", "That recording took too long to process.") from None
    if r.returncode != 0 or not dst.exists() or dst.stat().st_size == 0:
        raise UploadError(415, "bad_audio", "That recording couldn't be processed.")
    return mime


# ---- doodles ------------------------------------------------------------------

DOODLE_MAX_BYTES = 4 * 1024 * 1024
DOODLE_MAX_EDGE = 2048


def process_doodle(src: Path, dst: Path) -> tuple[int, int]:
    """Re-encode a client-made PNG doodle with Pillow (decompression-bomb
    guard on, at most 2048x2048). Returns (width, height)."""
    from PIL import Image, UnidentifiedImageError

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(src) as im:
                if im.format != "PNG":
                    raise UploadError(415, "not_media", "A doodle has to be a PNG.")
                if im.width > DOODLE_MAX_EDGE or im.height > DOODLE_MAX_EDGE:
                    raise UploadError(413, "image_too_large", "That doodle is too large.")
                im.load()
                out = im.convert("RGBA")
                bg = Image.new("RGB", out.size, (0x1C, 0x1C, 0x1E))
                bg.paste(out, mask=out.getchannel("A"))
                bg.info = {}
                bg.save(dst, "PNG", optimize=True)
                return bg.size
    except UploadError:
        raise
    except (Image.DecompressionBombError, Image.DecompressionBombWarning):
        raise UploadError(413, "image_too_large", "That doodle is too large to process.") from None
    except (UnidentifiedImageError, OSError, ValueError, SyntaxError):
        raise UploadError(415, "bad_image", "That doodle couldn't be read.") from None

