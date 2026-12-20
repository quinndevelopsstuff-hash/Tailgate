"""Text the app shows about itself: the changelog ("What's new") and the
README's encryption section ("What Orbit can and can't see").

Both are read once at startup from files in the repository and served as
data, never as HTML: the page renders them with textContent.

CHANGELOG.md is parsed strictly. Only two kinds of line mean anything:

    ## Version <N> — <YYYY-MM-DD>      (an em dash, or a plain "-")
    - <one bullet>

Everything else (a title, blank lines, prose, nested lists, HTML) is
ignored. A bullet before the first heading is ignored too.
"""

from __future__ import annotations

import datetime
import logging
import re
from pathlib import Path

log = logging.getLogger("tailgate")

ROOT = Path(__file__).resolve().parent.parent
HEADING = re.compile(r"^## Version (\d{1,6}) (?:\u2014|-) (\d{4}-\d{2}-\d{2})\s*$")
BULLET = re.compile(r"^- (\S.*?)\s*$")
MAX_ITEM = 500
MAX_ITEMS = 50
MAX_VERSIONS = 200
CTRL = re.compile(r"[\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069]")


def parse_changelog(text: str) -> list[dict]:
    """-> [{version, date, items}] newest first (as written; duplicates and
    impossible dates are dropped)."""
    out: list[dict] = []
    seen: set[int] = set()
    cur = None
    for line in text.splitlines():
        m = HEADING.match(line)
        if m:
            cur = None
            version, date = int(m.group(1)), m.group(2)
            try:
                datetime.date.fromisoformat(date)
            except ValueError:
                continue
            if version in seen or len(out) >= MAX_VERSIONS:
                continue
            seen.add(version)
            cur = {"version": version, "date": date, "items": []}
            out.append(cur)
            continue
        m = BULLET.match(line)
        if m and cur is not None and len(cur["items"]) < MAX_ITEMS:
            item = CTRL.sub("", m.group(1)).strip()[:MAX_ITEM]
            if item:
                cur["items"].append(item)
    return out


def load_changelog(path: Path | None = None) -> list[dict]:
    try:
        return parse_changelog((path or ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))
    except OSError:
        log.warning("CHANGELOG.md not found: What's new will be empty")
        return []


def readme_section(text: str, heading: str) -> str:
    """The text of one "## " section (its heading line excluded), up to the
    next "## " heading. Empty if it isn't there."""
    lines = text.splitlines()
    try:
        start = lines.index("## " + heading) + 1
    except ValueError:
        return ""
    end = next((i for i in range(start, len(lines)) if lines[i].startswith("## ")), len(lines))
    return "\n".join(lines[start:end]).strip() + "\n"


def load_about(path: Path | None = None) -> str:
    try:
        return readme_section((path or ROOT / "README.md").read_text(encoding="utf-8"), "End-to-end encryption")
    except OSError:
        return ""
