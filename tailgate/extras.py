"""The "+" menu's message types: polls, plans, dice & coin, short fuse.

Pure validation and construction, shared by the group chat (app.py) and DMs
(dms.py). Whoever calls these has already done the authorization (group:
allowlisted socket; DM: dms.participant()). Every value that ends up in a
message's `data` is built here from checked input, never copied from the
client as-is, so `data` is always server-shaped JSON.

A message is (kind, body, data):
  kind  'text' | 'poll' | 'plan' | 'dice' | 'photo' | 'video' | 'file'
  body  a plain-text summary: what DM previews, reply quotes, Copy, DM
        reports and the admin page show (always rendered with textContent)
  data  JSON with the details the client renders
"""

from __future__ import annotations

import json
import math
import re
import secrets
from datetime import datetime

POLL_QUESTION_MAX = 200
POLL_OPTION_MAX = 80
POLL_MIN_OPTIONS, POLL_MAX_OPTIONS = 2, 6
PLAN_TITLE_MAX = 120
PLAN_PLACE_MAX = 120
PLAN_CHOICES = ("in", "maybe", "out")
DICE = {"d6": "1 die", "2d6": "2 dice", "d20": "a d20", "coin": "a coin"}
FUSE_CHOICES = (600, 3600, 6 * 3600)   # what the menu offers; the server clamps anything else
FUSE_MIN_S = 60
VOTABLE = ("poll", "plan")

_CTRL = re.compile(r"[\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069]")
_WS = re.compile(r"\s+")
_WHEN = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$")   # <input type="datetime-local"> value


class Invalid(Exception):
    """Bad input: the message is the error code sent back to the client."""


def one_line(value, max_len: int, *, required: bool = True) -> str:
    if value is None and not required:
        return ""
    if not isinstance(value, str):
        raise Invalid("bad_request")
    text = _WS.sub(" ", _CTRL.sub("", value)).strip()
    if required and not text:
        raise Invalid("empty")
    if len(text) > max_len:
        raise Invalid("too_long")
    return text


def build(kind, data: dict) -> tuple[str, str, dict]:
    """Validate a "post" request. Returns (kind, body, data) or raises Invalid."""
    if kind == "poll":
        return build_poll(data)
    if kind == "plan":
        return build_plan(data)
    if kind == "dice":
        return build_dice(data)
    raise Invalid("bad_request")


def build_poll(d: dict) -> tuple[str, str, dict]:
    question = one_line(d.get("question"), POLL_QUESTION_MAX)
    raw = d.get("options")
    if not isinstance(raw, list):
        raise Invalid("bad_request")
    options = [one_line(o, POLL_OPTION_MAX, required=False) for o in raw[:POLL_MAX_OPTIONS + 1]]
    options = [o for o in options if o]
    if len(raw) > POLL_MAX_OPTIONS or len(options) > POLL_MAX_OPTIONS:
        raise Invalid("too_many_options")
    if len(options) < POLL_MIN_OPTIONS:
        raise Invalid("too_few_options")
    if len({o.casefold() for o in options}) != len(options):
        raise Invalid("duplicate_options")
    multi = d.get("multi") is True
    return "poll", "\U0001F4CA Poll: " + question, {"question": question, "options": options, "multi": multi, "closed": False}


def build_plan(d: dict) -> tuple[str, str, dict]:
    title = one_line(d.get("title"), PLAN_TITLE_MAX)
    place = one_line(d.get("place"), PLAN_PLACE_MAX, required=False)
    when = d.get("when")
    if when in (None, ""):
        when = None
    else:
        if not isinstance(when, str) or not _WHEN.fullmatch(when):
            raise Invalid("bad_time")
        try:
            datetime.strptime(when, "%Y-%m-%dT%H:%M")
        except ValueError:
            raise Invalid("bad_time") from None
    return "plan", "\U0001F4C5 Plan: " + title, {"title": title, "when": when, "place": place or None}


def build_dice(d: dict) -> tuple[str, str, dict]:
    """The result comes from the server's CSPRNG and is stored once: there's
    no event that edits a message, so nobody can re-roll quietly."""
    what = d.get("dice")
    if what not in DICE:
        raise Invalid("bad_request")
    if what == "coin":
        result = ["heads" if secrets.randbelow(2) == 0 else "tails"]
        body = "\U0001FA99 Flipped a coin: " + result[0]
    else:
        sides = 20 if what == "d20" else 6
        result = [secrets.randbelow(sides) + 1 for _ in range(2 if what == "2d6" else 1)]
        shown = " + ".join(map(str, result)) + (f" = {sum(result)}" if len(result) > 1 else "")
        body = f"\U0001F3B2 Rolled {DICE[what]}: {shown}"
    return "dice", body, {"dice": what, "result": result}


def fuse_seconds(value, lifetime_s: int) -> int | None:
    """None for a normal message, else the short-fuse lifetime in seconds,
    clamped to [1 minute, the normal lifetime]. The client only picks."""
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise Invalid("bad_request")
    if isinstance(value, float) and not math.isfinite(value):   # NaN / ±Infinity: int() would crash
        raise Invalid("bad_request")
    return int(max(FUSE_MIN_S, min(int(value), lifetime_s)))


def check_vote(kind: str, data: dict, choice) -> str:
    """Validate a vote against the message it's for. Returns the stored choice."""
    if kind == "poll":
        if data.get("closed"):
            raise Invalid("closed")
        if isinstance(choice, bool) or not isinstance(choice, int) or not 0 <= choice < len(data.get("options", [])):
            raise Invalid("bad_request")
        return str(choice)
    if kind == "plan":
        if choice not in PLAN_CHOICES:
            raise Invalid("bad_request")
        return choice
    raise Invalid("not_votable")


def dumps(data: dict | None) -> str | None:
    return None if data is None else json.dumps(data, ensure_ascii=False, separators=(",", ":"))


def loads(raw: str | None) -> dict | None:
    if not raw:
        return None
    try:
        v = json.loads(raw)
    except ValueError:
        return None
    return v if isinstance(v, dict) else None


def vote_checker(choice):
    """For Database.vote/dm_vote: (kind, raw data) -> (stored choice, multi)."""
    def check(kind: str, raw: str | None):
        data = loads(raw) or {}
        stored = check_vote(kind, data, choice)
        return stored, kind == "poll" and bool(data.get("multi"))
    return check


def closed_poll(kind: str, raw: str | None) -> str | None:
    """The data of a poll marked closed, or None if it isn't an open poll."""
    data = loads(raw)
    is_poll = kind == "poll" or (kind == "enc" and bool(data) and data.get("type") == "poll")
    if not is_poll or not data or data.get("closed"):
        return None
    data["closed"] = True
    return dumps(data)


# ---- Phase E2: encrypted polls, plans, votes and reactions -------------------
# The server can't read what's inside; it only knows whether an encrypted
# message is text, a poll or a plan (data.type) and whether a poll is closed.

def enc_type(row) -> str | None:
    """'text' | 'poll' | 'plan' for an encrypted message, else None."""
    if row["kind"] != "enc":
        return None
    return (loads(row["data"]) or {}).get("type", "text")   # E1 DM text has no type


def att_kind(row) -> str | None:
    """Phase E3: an encrypted attachment's kind (photo, video, file, voice,
    doodle, viewonce): the one thing about it the server knows, for quotas,
    view once and wording. None for anything else."""
    if row["kind"] != "enc":
        return None
    d = loads(row["data"]) or {}
    return d.get("kind") if d.get("type") == "attachment" else None


def vote_target_check(row) -> str | None:
    """For Database.g_put_extra/dm_put_extra: may this message take a vote?"""
    t = enc_type(row)
    if t not in VOTABLE:
        return "not_votable"
    if t == "poll" and (loads(row["data"]) or {}).get("closed"):
        return "closed"
    return None


def react_target_check(row) -> str | None:
    return "not_found" if row["kind"] == "system" else None
