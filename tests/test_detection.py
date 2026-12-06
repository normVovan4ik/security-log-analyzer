from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from security_log_analyzer.detection import detect_alerts
from security_log_analyzer.models import (
    AlertType,
    Event,
    EventType,
    Outcome,
    RuleConfig,
    Severity,
    WindowRule,
)

START = datetime(2026, 12, 6, tzinfo=UTC)
EVENT_TYPES = {
    Outcome.FAILURE: EventType.LOGIN_FAILURE,
    Outcome.SUCCESS: EventType.LOGIN_SUCCESS,
    Outcome.UNKNOWN: EventType.INVALID_USER,
}


def event(
    line: int,
    second: int,
    user: str = "analyst",
    ip: str = "192.0.2.10",
    outcome: Outcome = Outcome.FAILURE,
) -> Event:
    return Event(
        line_number=line,
        timestamp=START + timedelta(seconds=second),
        source_ip=ip,
        username=user,
        event_type=EVENT_TYPES[outcome],
        outcome=outcome,
        invalid_user=outcome == Outcome.UNKNOWN,
        raw_line="synthetic record",
    )


def test_brute_force_merges_windows_and_keeps_separate_episodes() -> None:
    seconds = [0, 100, 200, 250, 300, 400, 801, 802, 803, 804, 805]
    events = [
        event(line, second) for line, second in enumerate(seconds, start=1)
    ]

    alerts = detect_alerts(reversed(events))

    assert len(alerts) == 2
    assert all(alert.alert_type == AlertType.BRUTE_FORCE for alert in alerts)
    assert alerts[0].line_numbers == (1, 2, 3, 4, 5, 6)
    assert alerts[0].started_at == START
    assert alerts[0].ended_at == START + timedelta(seconds=400)
    assert alerts[0].event_count == 6
    assert alerts[0].severity == Severity.MEDIUM
    assert alerts[1].line_numbers == (7, 8, 9, 10, 11)


def test_brute_force_excludes_outside_events_and_other_ips() -> None:
    seconds = [0, 100, 200, 250, 301]
    events = [event(line, second) for line, second in enumerate(seconds, 1)]
    events.append(event(6, 300, ip="192.0.2.11"))

    assert detect_alerts(events) == []


def test_spraying_counts_distinct_usernames() -> None:
    events = [
        event(1, 0, "admin", outcome=Outcome.UNKNOWN),
        event(2, 1, "admin"),
        event(3, 100, "guest", outcome=Outcome.UNKNOWN),
        event(4, 200, "support"),
        event(5, 300, "deploy", outcome=Outcome.UNKNOWN),
        event(6, 600, "oracle"),
    ]

    assert detect_alerts(events[:-1]) == []
    [alert] = detect_alerts(events)
    assert alert.alert_type == AlertType.POSSIBLE_PASSWORD_SPRAYING
    assert alert.event_count == 6
    assert "5 distinct usernames" in alert.reason


def test_spraying_expires_usernames_beyond_the_window() -> None:
    events = [event(1, 0, "expired", outcome=Outcome.UNKNOWN)]
    events.extend(
        event(line, line * 100, f"user{line}", outcome=Outcome.UNKNOWN)
        for line in range(2, 5)
    )
    events.append(event(5, 601, "user5"))

    assert detect_alerts(events) == []


def test_suspicious_success_uses_matching_failures_once() -> None:
    events = [
        event(1, 0),
        event(2, 10, "other"),
        event(3, 20, ip="192.0.2.11"),
        event(4, 50),
        event(5, 200, outcome=Outcome.UNKNOWN),
        event(6, 300),
        event(7, 300, outcome=Outcome.SUCCESS),
        event(8, 301, outcome=Outcome.SUCCESS),
    ]

    [alert] = detect_alerts(reversed(events))

    assert alert.alert_type == AlertType.SUSPICIOUS_SUCCESS
    assert alert.severity == Severity.HIGH
    assert alert.line_numbers == (1, 4, 6, 7)


def test_success_clears_a_subthreshold_series() -> None:
    events = [
        event(1, 0),
        event(2, 10),
        event(3, 20, outcome=Outcome.SUCCESS),
        event(4, 30),
        event(5, 40, outcome=Outcome.SUCCESS),
    ]

    assert detect_alerts(events) == []


def test_thresholds_and_windows_can_be_overridden() -> None:
    events = [event(1, 0), event(2, 10)]
    rules = RuleConfig(brute_force=WindowRule(threshold=2, window_seconds=10))

    assert len(detect_alerts(events, rules)) == 1
    shorter = RuleConfig(brute_force=WindowRule(threshold=2, window_seconds=9))
    assert detect_alerts(events, shorter) == []


@pytest.mark.parametrize(("threshold", "window_seconds"), [(0, 10), (2, -1)])
def test_rule_settings_validate_positive_values(
    threshold: int, window_seconds: int
) -> None:
    with pytest.raises(ValidationError):
        WindowRule(threshold=threshold, window_seconds=window_seconds)
