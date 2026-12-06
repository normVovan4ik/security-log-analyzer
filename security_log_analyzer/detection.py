"""Detect suspicious patterns in parsed SSH events."""

from collections import Counter, defaultdict, deque
from collections.abc import Iterable, Iterator

from pydantic import IPvAnyAddress

from .models import (
    Alert,
    AlertType,
    Event,
    EventType,
    Outcome,
    RuleConfig,
    Severity,
    WindowRule,
)


def _failure_episodes(
    events: list[Event], rule: WindowRule, *, distinct_users: bool = False
) -> Iterator[list[Event]]:
    left = 0
    usernames: Counter[str] = Counter()
    episode: tuple[int, int] | None = None

    for right, event in enumerate(events):
        usernames[event.username] += 1
        while (
            event.timestamp - events[left].timestamp
        ).total_seconds() > rule.window_seconds:
            expired_user = events[left].username
            usernames[expired_user] -= 1
            if usernames[expired_user] == 0:
                del usernames[expired_user]
            left += 1

        count = len(usernames) if distinct_users else right - left + 1
        if count < rule.threshold:
            continue

        # Qualifying windows belong to one episode while they share evidence.
        if episode is not None and left <= episode[1]:
            episode = (episode[0], right)
        else:
            if episode is not None:
                yield events[episode[0] : episode[1] + 1]
            episode = (left, right)

    if episode is not None:
        yield events[episode[0] : episode[1] + 1]


def _alert(
    evidence: list[Event],
    alert_type: AlertType,
    severity: Severity,
    reason: str,
) -> Alert:
    return Alert(
        alert_type=alert_type,
        severity=severity,
        source_ip=evidence[0].source_ip,
        started_at=evidence[0].timestamp,
        ended_at=evidence[-1].timestamp,
        line_numbers=tuple(event.line_number for event in evidence),
        reason=reason,
    )


def _success_alerts(events: list[Event], rule: WindowRule) -> Iterator[Alert]:
    failures_by_user: defaultdict[str, deque[Event]] = defaultdict(deque)
    for event in events:
        if event.outcome == Outcome.FAILURE:
            failures_by_user[event.username].append(event)
        elif event.outcome == Outcome.SUCCESS:
            failures = failures_by_user.pop(event.username, None)
            if not failures:
                continue
            while failures and (
                event.timestamp - failures[0].timestamp
            ).total_seconds() > rule.window_seconds:
                failures.popleft()
            if len(failures) >= rule.threshold:
                yield _alert(
                    [*failures, event],
                    AlertType.SUSPICIOUS_SUCCESS,
                    Severity.HIGH,
                    f"Successful login after {len(failures)} failures for the "
                    f"same account and source IP within "
                    f"{rule.window_seconds} seconds.",
                )


def detect_alerts(
    events: Iterable[Event], rules: RuleConfig = RuleConfig()
) -> list[Alert]:
    ordered = sorted(
        events, key=lambda event: (event.timestamp, event.line_number)
    )
    by_ip: defaultdict[IPvAnyAddress, list[Event]] = defaultdict(list)
    for event in ordered:
        by_ip[event.source_ip].append(event)

    alerts = []
    for source_events in by_ip.values():
        failures = [
            event
            for event in source_events
            if event.outcome == Outcome.FAILURE
        ]
        for evidence in _failure_episodes(failures, rules.brute_force):
            alerts.append(
                _alert(
                    evidence,
                    AlertType.BRUTE_FORCE,
                    Severity.MEDIUM,
                    f"At least {rules.brute_force.threshold} failed logins "
                    f"from one source IP within "
                    f"{rules.brute_force.window_seconds} seconds.",
                )
            )

        user_observations = [
            event
            for event in source_events
            if event.outcome == Outcome.FAILURE
            or event.event_type == EventType.INVALID_USER
        ]
        for evidence in _failure_episodes(
            user_observations, rules.password_spraying, distinct_users=True
        ):
            alerts.append(
                _alert(
                    evidence,
                    AlertType.POSSIBLE_PASSWORD_SPRAYING,
                    Severity.MEDIUM,
                    f"At least {rules.password_spraying.threshold} distinct "
                    f"usernames in failed logins or invalid-user observations "
                    f"from one IP within "
                    f"{rules.password_spraying.window_seconds} seconds.",
                )
            )

        alerts.extend(_success_alerts(source_events, rules.suspicious_success))

    return sorted(
        alerts,
        key=lambda alert: (alert.started_at, alert.ended_at, alert.alert_type),
    )
