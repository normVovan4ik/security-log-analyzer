from datetime import UTC, datetime, timedelta, timezone

import pytest

from security_log_analyzer.models import Event, EventType, Outcome
from security_log_analyzer.parser import (
    LegacyTimestampError,
    SkippedLine,
    parse_line,
)

LEGACY_LINE = (
    "Jan  1 01:00:00 lab sshd[15]: Accepted publickey for analyst "
    "from 2001:0db8::20 port 50200 ssh2: ED25519"
)


def test_legacy_time_normalization_preserves_the_original_line() -> None:
    raw_line = f"{LEGACY_LINE}  "
    event = parse_line(
        raw_line, 3, year=2026, utc_offset=timezone(timedelta(hours=5))
    )

    assert isinstance(event, Event)
    assert event.timestamp == datetime(2025, 12, 31, 20, tzinfo=UTC)
    assert str(event.source_ip) == "2001:db8::20"
    assert event.username == "analyst"
    assert event.event_type == EventType.LOGIN_SUCCESS
    assert event.outcome == Outcome.SUCCESS
    assert event.line_number == 3
    assert event.raw_line == raw_line


@pytest.mark.parametrize(
    ("message", "event_type", "outcome", "invalid_user"),
    [
        (
            "Failed password for analyst from 192.0.2.10 port 50 ssh2",
            EventType.LOGIN_FAILURE,
            Outcome.FAILURE,
            False,
        ),
        (
            "Failed password for invalid user analyst "
            "from 192.0.2.10 port 50 ssh2",
            EventType.LOGIN_FAILURE,
            Outcome.FAILURE,
            True,
        ),
        (
            "Invalid user analyst from 192.0.2.10",
            EventType.INVALID_USER,
            Outcome.UNKNOWN,
            True,
        ),
    ],
)
def test_iso_ssh_outcomes(
    message: str, event_type: EventType, outcome: Outcome, invalid_user: bool
) -> None:
    line = f"2026-12-06T12:03:04.123Z lab sshd-session: {message}"
    event = parse_line(line, 1)

    assert isinstance(event, Event)
    expected_time = datetime(2026, 12, 6, 12, 3, 4, 123000, tzinfo=UTC)
    assert event.timestamp == expected_time
    assert str(event.source_ip) == "192.0.2.10"
    assert (event.event_type, event.outcome, event.invalid_user) == (
        event_type,
        outcome,
        invalid_user,
    )


@pytest.mark.parametrize(
    "line",
    [
        LEGACY_LINE.replace("Jan  1", "Jan 32"),
        LEGACY_LINE.replace("Jan", "Abc"),
        LEGACY_LINE.replace("01:00:00", "25:00:00"),
        LEGACY_LINE.replace("Jan  1 01:00:00", "2026-12-06T12:03:04"),
        LEGACY_LINE.replace("2001:0db8::20", "999.0.2.10"),
        LEGACY_LINE.replace("2001:0db8::20", "fe80::1%scope"),
        LEGACY_LINE.replace(" port 50200 ssh2: ED25519", ""),
        LEGACY_LINE.replace("for analyst", "for invalid user analyst"),
    ],
)
def test_malformed_records_are_skipped(line: str) -> None:
    result = parse_line(line, 1, year=2026, utc_offset=UTC)
    assert result == SkippedLine.MALFORMED


@pytest.mark.parametrize(
    "line",
    [
        "",
        "free text",
        "Dec  6 10:00:00 lab sshd[8]: Connection closed by 192.0.2.10",
    ],
)
def test_unrecognized_records_are_skipped(line: str) -> None:
    assert parse_line(line, 1) == SkippedLine.UNSUPPORTED


def test_legacy_timestamp_requires_settings() -> None:
    with pytest.raises(LegacyTimestampError, match="--year and --utc-offset"):
        parse_line(LEGACY_LINE, 1)
