"""Parse an SSH authentication record without performing file I/O."""

import re
from datetime import UTC, datetime, timezone
from enum import StrEnum
from ipaddress import ip_address

from .models import Event, EventType, Outcome

HEADER = re.compile(
    r"(?P<timestamp>[A-Z][a-z]{2}[ \t]+\d{1,2}[ \t]+\S+"
    r"|\d{4}-\d{2}-\d{2}[Tt]\S+)"
    r"[ \t]+\S+[ \t]+sshd(?:-session)?(?:\[\d+\])?:[ \t]*(?P<message>.*)"
)
LEGACY_TIMESTAMP = re.compile(
    r"(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})"
)
MONTH_NUMBERS = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}
LOGIN = re.compile(
    r"(?P<status>Accepted|Failed) \S+ for (?P<invalid>invalid user )?"
    r"(?P<username>\S+) from (?P<ip>\S+) port \d+(?:\s+.*)?"
)
INVALID_USER = re.compile(
    r"Invalid user (?P<username>\S+) from (?P<ip>\S+)(?: port \d+)?"
)


class SkippedLine(StrEnum):
    UNSUPPORTED = "unsupported"
    MALFORMED = "malformed"


class LegacyTimestampError(Exception):
    """Legacy syslog input requires a year and UTC offset."""


def _parse_timestamp(
    value: str, year: int | None, utc_offset: timezone | None
) -> datetime:
    legacy = LEGACY_TIMESTAMP.fullmatch(value)
    if legacy is None:
        timestamp = datetime.fromisoformat(value)
        if timestamp.utcoffset() is None:
            raise ValueError("timestamp requires a UTC offset")
        return timestamp.astimezone(UTC)

    month = MONTH_NUMBERS[legacy["month"]]
    # Use a leap year to check the calendar before asking for settings.
    timestamp = datetime(
        2000 if year is None else year,
        month,
        int(legacy["day"]),
        int(legacy["hour"]),
        int(legacy["minute"]),
        int(legacy["second"]),
        tzinfo=utc_offset,
    )
    if year is None or utc_offset is None:
        raise LegacyTimestampError(
            "legacy SSH records require --year and --utc-offset"
        )
    return timestamp.astimezone(UTC)


def parse_line(
    raw_line: str,
    line_number: int,
    *,
    year: int | None = None,
    utc_offset: timezone | None = None,
) -> Event | SkippedLine:
    header = HEADER.fullmatch(raw_line.strip())
    if header is None:
        return SkippedLine.UNSUPPORTED

    message = header["message"]
    if message.split(" ", maxsplit=1)[0] in {"Accepted", "Failed"}:
        record = LOGIN.fullmatch(message)
        if record is None:
            return SkippedLine.MALFORMED
        succeeded = record["status"] == "Accepted"
        event_type = (
            EventType.LOGIN_SUCCESS if succeeded else EventType.LOGIN_FAILURE
        )
        outcome = Outcome.SUCCESS if succeeded else Outcome.FAILURE
        invalid_user = record["invalid"] is not None
        if succeeded and invalid_user:
            return SkippedLine.MALFORMED
    elif message.startswith("Invalid user ") or message == "Invalid user":
        record = INVALID_USER.fullmatch(message)
        if record is None:
            return SkippedLine.MALFORMED
        event_type = EventType.INVALID_USER
        outcome = Outcome.UNKNOWN
        invalid_user = True
    else:
        return SkippedLine.UNSUPPORTED

    try:
        if "%" in record["ip"]:
            return SkippedLine.MALFORMED
        source_ip = ip_address(record["ip"])
        timestamp = _parse_timestamp(header["timestamp"], year, utc_offset)
    except (ValueError, KeyError, OverflowError):
        return SkippedLine.MALFORMED

    return Event(
        line_number=line_number,
        timestamp=timestamp,
        source_ip=source_ip,
        username=record["username"],
        event_type=event_type,
        outcome=outcome,
        invalid_user=invalid_user,
        raw_line=raw_line,
    )
