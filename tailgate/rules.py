"""House rules, loaded from a small Markdown file you can edit freely.

Supported Markdown (deliberately tiny): `#` headings, `1.` numbered lists,
`-`/`*` bullet lists, and paragraphs. The result is a list of plain-text
blocks that the template renders with autoescaping, so the file can never
inject HTML. The file is re-read when it changes; no restart needed.
Bump [rules] version in config.toml to make everyone agree again.
"""

from __future__ import annotations

import re
import threading
from pathlib import Path

_OL = re.compile(r"^\s*\d+[.)]\s+(.*)$")
_UL = re.compile(r"^\s*[-*]\s+(.*)$")
_H = re.compile(r"^(#{1,3})\s+(.*)$")

FALLBACK = [{"type": "p", "text": "Be kind. Everything disappears after 24 hours."}]


def parse(text: str) -> list[dict]:
    blocks: list[dict] = []
    para: list[str] = []

    def flush_para():
        if para:
            blocks.append({"type": "p", "text": " ".join(para)})
            para.clear()

    for raw in text.splitlines():
        line = raw.rstrip()
        if not line.strip():
            flush_para()
            continue
        if m := _H.match(line):
            flush_para()
            blocks.append({"type": "h", "text": m.group(2).strip()})
        elif (m := _OL.match(line)) or (m2 := _UL.match(line)):
            flush_para()
            kind = "ol" if m else "ul"
            item = (m or m2).group(1).strip()
            if blocks and blocks[-1]["type"] == kind:
                blocks[-1]["items"].append(item)
            else:
                blocks.append({"type": kind, "items": [item]})
        elif raw[:1].isspace() and blocks and blocks[-1]["type"] in ("ol", "ul") and not para:
            blocks[-1]["items"][-1] += " " + line.strip()   # continuation of a list item
        else:
            para.append(line.strip())
    flush_para()
    return blocks or FALLBACK


class Rules:
    def __init__(self, path: Path, fallback_path: Path | None = None):
        self.path = path
        self.fallback_path = fallback_path
        self._lock = threading.Lock()
        self._key: tuple | None = None
        self._blocks: list[dict] = FALLBACK

    def blocks(self) -> list[dict]:
        src = self.path if self.path.exists() else self.fallback_path
        try:
            key = (str(src), src.stat().st_mtime) if src else None
        except OSError:
            key = None
        with self._lock:
            if key != self._key:
                try:
                    self._blocks = parse(src.read_text(encoding="utf-8")) if key else FALLBACK
                except OSError:
                    self._blocks = FALLBACK
                self._key = key
            return self._blocks
