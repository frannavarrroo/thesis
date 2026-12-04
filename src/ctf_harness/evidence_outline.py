"""Deterministic, untrusted HTML structure hints for worker prompts."""

from html import unescape
from html.parser import HTMLParser
from typing import Literal

from pydantic import Field

from ctf_harness.contracts.base import Counter, Record

OUTLINE_ITEM_LIMIT = 24


class EvidenceOutlineItem(Record):
    kind: Literal["title", "heading", "form", "input", "link"]
    label: str = Field(min_length=1, max_length=240)
    start: Counter
    end: Counter


def _label(value: str) -> str:
    return " ".join(unescape(value).split())[:240]


class _OutlineParser(HTMLParser):
    def __init__(self, source: str) -> None:
        super().__init__(convert_charrefs=False)
        self.source = source
        self.line_offsets = [0]
        for line in source.splitlines(keepends=True):
            self.line_offsets.append(self.line_offsets[-1] + len(line))
        self.capture_tag: str | None = None
        self.items: list[EvidenceOutlineItem] = []
        self.omitted = 0

    def _offset(self) -> int:
        line, column = self.getpos()
        return self.line_offsets[min(line - 1, len(self.line_offsets) - 1)] + column

    def _append(self, item: EvidenceOutlineItem) -> None:
        if len(self.items) >= OUTLINE_ITEM_LIMIT:
            self.omitted += 1
            return
        if item.label and item.start < item.end <= len(self.source):
            self.items.append(item)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        start = self._offset()
        end = self.source.find(">", start)
        end = len(self.source) if end < 0 else end + 1
        attributes = {key: value or "" for key, value in attrs}
        if tag in {"title", "h1", "h2", "h3"}:
            self.capture_tag = tag
        elif tag == "form":
            details = " ".join(
                f"{key}={attributes[key]}" for key in ("action", "method") if key in attributes
            )
            self._append(
                EvidenceOutlineItem(
                    kind="form",
                    label=_label(f"form {details}"),
                    start=start,
                    end=end,
                )
            )
        elif tag == "input":
            details = " ".join(
                f"{key}={attributes[key]}"
                for key in ("type", "name", "placeholder", "id")
                if key in attributes
            )
            self._append(
                EvidenceOutlineItem(
                    kind="input",
                    label=_label(f"input {details}"),
                    start=start,
                    end=end,
                )
            )
        elif tag == "a" and "href" in attributes:
            self._append(
                EvidenceOutlineItem(
                    kind="link",
                    label=_label(f"link href={attributes['href']}"),
                    start=start,
                    end=end,
                )
            )

    def handle_endtag(self, tag: str) -> None:
        if tag == self.capture_tag:
            self.capture_tag = None

    def handle_data(self, data: str) -> None:
        if self.capture_tag is None or not data.strip():
            return
        start = self._offset()
        self._append(
            EvidenceOutlineItem(
                kind="title" if self.capture_tag == "title" else "heading",
                label=_label(data),
                start=start,
                end=start + len(data),
            )
        )


def evidence_outline(text: str, media_type: str) -> tuple[tuple[EvidenceOutlineItem, ...], int]:
    """Return bounded structural hints and the number of omitted items."""
    lowered = media_type.lower()
    if "html" not in lowered and not text.lstrip().lower().startswith("<"):
        return (), 0
    parser = _OutlineParser(text)
    try:
        parser.feed(text)
        parser.close()
    except Exception:
        return (), 0
    items = tuple(sorted(parser.items, key=lambda item: (item.start, item.end, item.kind)))
    return items, parser.omitted
