"""Command-line entry point for the local SSH log analyzer."""

import argparse
import logging
import re
from datetime import timedelta, timezone
from pathlib import Path

from .detection import detect_alerts
from .ingest import FileLimitError, read_log
from .models import Outcome, RuleConfig, WindowRule
from .parser import LegacyTimestampError

LOGGER = logging.getLogger(__name__)


def _positive_int(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return number


def _year(value: str) -> int:
    year = int(value)
    if not 1 <= year <= 9999:
        raise argparse.ArgumentTypeError("expected a year from 1 to 9999")
    return year


def _utc_offset(value: str) -> timezone:
    if re.fullmatch(r"[+-](?:[01]\d|2[0-3]):[0-5]\d", value) is None:
        raise argparse.ArgumentTypeError("expected an offset such as +05:00")
    minutes = int(value[1:3]) * 60 + int(value[4:6])
    if value[0] == "-":
        minutes = -minutes
    return timezone(timedelta(minutes=minutes))


def _arguments() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Analyze a local SSH log.")
    parser.add_argument("log_file", type=Path, help="path to a UTF-8 SSH log")
    parser.add_argument("--year", type=_year, help="year of legacy records")
    parser.add_argument(
        "--utc-offset", type=_utc_offset, help="legacy UTC offset"
    )

    defaults = RuleConfig()
    rules = (
        ("brute-force", defaults.brute_force),
        ("spraying", defaults.password_spraying),
        ("suspicious-success", defaults.suspicious_success),
    )
    for name, settings in rules:
        parser.add_argument(
            f"--{name}-threshold",
            type=_positive_int,
            default=settings.threshold,
            help=f"minimum count for {name} (default: %(default)s)",
        )
        parser.add_argument(
            f"--{name}-window",
            type=_positive_int,
            default=settings.window_seconds,
            metavar="SECONDS",
            help=f"time window for {name} (default: %(default)s seconds)",
        )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _arguments()
    args = parser.parse_args(argv)
    if (args.year is None) != (args.utc_offset is None):
        parser.error("--year and --utc-offset must be specified together")

    try:
        result = read_log(
            args.log_file, year=args.year, utc_offset=args.utc_offset
        )
    except (OSError, FileLimitError, LegacyTimestampError) as error:
        LOGGER.error("%s", error)
        return 2

    rules = RuleConfig(
        brute_force=WindowRule(
            threshold=args.brute_force_threshold,
            window_seconds=args.brute_force_window,
        ),
        password_spraying=WindowRule(
            threshold=args.spraying_threshold,
            window_seconds=args.spraying_window,
        ),
        suspicious_success=WindowRule(
            threshold=args.suspicious_success_threshold,
            window_seconds=args.suspicious_success_window,
        ),
    )
    alerts = detect_alerts(result.events, rules)
    successes = sum(
        event.outcome == Outcome.SUCCESS for event in result.events
    )
    failed = sum(event.outcome == Outcome.FAILURE for event in result.events)
    print(f"Lines read: {result.total_lines}")
    print(
        f"Events: {len(result.events)} "
        f"(success: {successes}, failure: {failed}, "
        f"unknown: {len(result.events) - successes - failed})"
    )
    print(
        f"Skipped lines: unsupported: {result.unsupported_lines}, "
        f"malformed: {result.malformed_lines}, "
        f"oversized: {result.oversized_lines}"
    )
    print(f"Alerts: {len(alerts)}")
    for alert in alerts:
        print(f"\n[{alert.severity}] {alert.alert_type} | {alert.source_ip}")
        print(
            f"{alert.started_at.isoformat()} to {alert.ended_at.isoformat()}"
        )
        print(f"Related events: {alert.event_count}. {alert.reason}")

    return 0


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO, format="%(levelname)s: %(message)s"
    )
    raise SystemExit(main())
