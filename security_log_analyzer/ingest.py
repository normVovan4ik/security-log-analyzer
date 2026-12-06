"""Read SSH log files within fixed byte limits and summarize skipped lines."""

from collections import Counter
from dataclasses import dataclass
from datetime import timezone
from pathlib import Path

from .models import Event
from .parser import SkippedLine, parse_line

MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_LINE_BYTES = 16 * 1024


class FileLimitError(Exception):
    """The input exceeded the configured file size limit."""


@dataclass(frozen=True)
class ImportResult:
    events: list[Event]
    unsupported_lines: int
    malformed_lines: int
    oversized_lines: int

    @property
    def total_lines(self) -> int:
        return (
            len(self.events)
            + self.unsupported_lines
            + self.malformed_lines
            + self.oversized_lines
        )


def read_log(
    path: Path, *, year: int | None = None, utc_offset: timezone | None = None
) -> ImportResult:
    events = []
    skipped: Counter[SkippedLine] = Counter()
    total_bytes = oversized = line_number = 0

    with path.open("rb") as log:
        while raw_line := log.readline(MAX_FILE_BYTES - total_bytes + 1):
            total_bytes += len(raw_line)
            if total_bytes > MAX_FILE_BYTES:
                raise FileLimitError(
                    f"input exceeds the {MAX_FILE_BYTES}-byte file limit"
                )

            line_number += 1
            if raw_line.endswith(b"\n"):
                raw_line = raw_line.removesuffix(b"\n").removesuffix(b"\r")
            if len(raw_line) > MAX_LINE_BYTES:
                oversized += 1
                continue

            encoding = "utf-8-sig" if line_number == 1 else "utf-8"
            try:
                line = raw_line.decode(encoding)
            except UnicodeDecodeError:
                skipped[SkippedLine.MALFORMED] += 1
                continue

            parsed = parse_line(
                line, line_number, year=year, utc_offset=utc_offset
            )
            if isinstance(parsed, Event):
                events.append(parsed)
            else:
                skipped[parsed] += 1

    return ImportResult(
        events=events,
        unsupported_lines=skipped[SkippedLine.UNSUPPORTED],
        malformed_lines=skipped[SkippedLine.MALFORMED],
        oversized_lines=oversized,
    )
