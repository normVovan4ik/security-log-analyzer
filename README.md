# Security Log Analyzer

Security Log Analyzer is a local, educational SSH log analyzer. The Day 1 CLI reads a UTF-8 Linux authentication log, normalizes its events, and reports suspicious login patterns.

## Quick start

Create a virtual environment with Python 3.12. Run these commands from the repository root in PowerShell.

~~~powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m security_log_analyzer samples/demo_auth.log --year 2026 --utc-offset=+05:00
~~~

On Linux or macOS, create the environment with `python3.12 -m venv .venv` and use `.venv/bin/python` in the last two commands. If `.venv` already exists with Python 3.12, start with dependency installation.

The synthetic sample contains 16 lines. It produces 13 events (2 successes, 8 failures, and 3 unknown outcomes), skips 3 lines, and raises one alert for each of the three rules.

## Input

- The parser reads `sshd` and `sshd-session` messages in traditional syslog records (`Dec  6 10:00:00 lab sshd[201]: …`) and records with offset-aware ISO timestamps (`2026-12-06T10:00:00+05:00`). It accepts IPv4 and IPv6 addresses.
- Traditional records share the `--year` and `--utc-offset` supplied on the command line. Analyze separate files for different years or offsets, including across daylight saving transitions. A file containing only offset-aware timestamps can omit both options.
- Successful and failed authentication records carry the reported outcome. A standalone `Invalid user` observation has outcome `unknown`. An explicit `Failed … for invalid user …` record counts as a failure.
- The analyzer accepts up to 5 MiB of input. A line may contain up to 16 KiB before its newline. The summary counts unsupported, malformed, and oversized lines separately. An empty file produces zero events and alerts. Invalid arguments, file access errors, and files over the size limit produce exit code `2`.

## Detection

| Rule | Default | Severity | Rationale |
| --- | --- | --- | --- |
| Brute force | 5 failures from one IP in 300 seconds | MEDIUM | Looks for repeated failures after a few ordinary retries. |
| Possible password spraying or account enumeration | 5 distinct usernames from one IP in 600 seconds | MEDIUM | Flags broad account activity even at one observation per name. |
| Suspicious successful login | A success after at least 3 failures from the same IP for the same username in 300 seconds | HIGH | Prior failures and a subsequent success are worth reviewing together. |

Use `--help` for the six overrides. The `--brute-force-window`, `--spraying-window`, and `--suspicious-success-window` options take seconds. Each has a corresponding `--*-threshold` option.

Events are sorted by UTC time and then by source line number. A boundary exactly one window apart is included. The first two rules merge qualifying windows that share evidence. The resulting alert can cover a longer interval than an individual qualifying window. A successful login closes the failure sequence for its IP and username. Each alert records the rule, severity, source IP, reason, and linked source line numbers. The CLI reports the count of linked log records, so multiple observations of one username can appear in a single alert. The severity model also supports LOW and CRITICAL.

## Architecture

`__main__.py` runs the CLI and calls `ingest.py` to read a bounded file. `parser.py` converts each supported line into an event. `models.py` defines the Pydantic models and rule settings. `detection.py` takes parsed events and settings, sorts the input, and applies the rules independently of the CLI.

## Tests

~~~powershell
.\.venv\Scripts\python.exe -m pytest -q
~~~

Tests use synthetic records and cover parsing, file limits, CLI execution, time windows, and related events.

## Limitations

The rules produce indicators for investigation. Shared IPs, automated tasks, and ordinary password mistakes can cause alerts. An attempt spread across several IPs or outside the configured time windows can be missed. The recorded authentication outcome and account name provide limited context about who used the account or how a credential was obtained. Records with the same timestamp are ordered by file position. This version analyzes one file in memory and supports selected SSH authentication messages in UTF-8 text logs.

See [ROADMAP.md](ROADMAP.md) for the API, database, and dashboard stages.
