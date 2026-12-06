# Worklog

## 2026-12-06 — Day 1

- Reused the existing empty Git repository and recorded the agreed architecture, contribution rules, and three-day roadmap.
- Set up CPython 3.12.16 and `.venv` within the project directory. The Windows launcher could not find Python 3.12. PyPI's file server timed out, so dependencies were installed through the Tsinghua PyPI mirror. The project retains standard PyPI installation commands.
- Implemented file ingestion, Pydantic models, the SSH parser, and the CLI. Preserved raw lines and accounted for malformed, unsupported, and oversized input. Required an explicit year and offset for legacy timestamps.
- Added all three detection rules with configurable thresholds and windows. Tests cover sorting and merging overlapping windows, distinct usernames, successful-login resets, and linked evidence.
- Ran `python -m pytest -q` under Python 3.12.16. All 38 tests passed. The CLI processed the 16-line synthetic sample into 13 events, 3 skipped lines, and 3 alerts.
- Prepared the public portfolio README with a verified sample output, setup commands for Windows and POSIX shells, an architecture diagram, and a summary of planned features.
