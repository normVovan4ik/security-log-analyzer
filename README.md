# Security Log Analyzer

**Find SSH logins worth investigating in a Linux authentication log.**

The Python 3.12 CLI reads a log file and flags repeated failures, activity across multiple accounts, and successful logins after a series of failures. Each alert explains which rule fired, the source IP, the time range, and how many log records it used. The analyzer runs locally.

[Quick start](#quick-start) · [Detection rules](#detection-rules) · [Architecture](#architecture) · [Roadmap](ROADMAP.md)

## Demo

One source IP fails to log in as `operator` five times and then logs in successfully. A second source tries five different usernames. The [synthetic sample](samples/demo_auth.log) produces these results:

~~~text
Lines read: 16
Events: 13 (success: 2, failure: 8, unknown: 3)
Skipped lines: unsupported: 2, malformed: 1, oversized: 0
Alerts: 3

[MEDIUM] brute_force | 192.0.2.10
[HIGH] suspicious_successful_login | 192.0.2.10
[MEDIUM] possible_password_spraying | 198.51.100.23
~~~

The excerpt shows the summary and alert titles. The CLI also prints the UTC interval and reason beneath each alert.

## Quick start

Clone the repository and run the sample with Python 3.12.

### Windows PowerShell

~~~powershell
git clone https://github.com/normVovan4ik/security-log-analyzer.git
cd security-log-analyzer
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m security_log_analyzer samples/demo_auth.log --year 2026 --utc-offset=+05:00
~~~

### Linux and macOS

~~~sh
git clone https://github.com/normVovan4ik/security-log-analyzer.git
cd security-log-analyzer
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m security_log_analyzer samples/demo_auth.log --year 2026 --utc-offset=+05:00
~~~

## Input

- The parser reads `sshd` and `sshd-session` messages in traditional syslog records (`Dec  6 10:00:00 lab sshd[201]: …`) and records with offset-aware ISO timestamps (`2026-12-06T10:00:00+05:00`). It accepts IPv4 and IPv6 addresses.
- Traditional records share the `--year` and `--utc-offset` supplied on the command line. Analyze separate files for different years or offsets, including across daylight saving transitions. A file containing only offset-aware timestamps can omit both options.
- Successful and failed authentication records carry the reported outcome. A standalone `Invalid user` observation has outcome `unknown`. An explicit `Failed … for invalid user …` record counts as a failure.
- The analyzer accepts up to 5 MiB of input. A line may contain up to 16 KiB before its newline. The summary counts unsupported, malformed, and oversized lines separately. An empty file produces zero events and alerts. Invalid arguments, file access errors, and files over the size limit produce exit code `2`.

## Detection rules

| Rule | Default | Severity | Rationale |
| --- | --- | --- | --- |
| Brute force | 5 failures from one IP in 300 seconds | MEDIUM | Looks for repeated failures after a few ordinary retries. |
| Possible password spraying or account enumeration | 5 distinct usernames from one IP in 600 seconds | MEDIUM | Flags broad account activity even at one observation per name. |
| Suspicious successful login | A success after at least 3 failures from the same IP for the same username in 300 seconds | HIGH | Prior failures and a subsequent success are worth reviewing together. |

Use `--help` for the six overrides. The `--brute-force-window`, `--spraying-window`, and `--suspicious-success-window` options take seconds. Each has a corresponding `--*-threshold` option.

Events are sorted by UTC time and then by source line number. A boundary exactly one window apart is included. The first two rules merge qualifying windows that share evidence. The resulting alert can cover a longer interval than an individual qualifying window. A successful login closes the failure sequence for its IP and username. Each alert records the rule, severity, source IP, reason, and linked source line numbers. The CLI reports the count of linked log records, so multiple observations of one username can appear in a single alert. The severity model also supports LOW and CRITICAL.

## Architecture

~~~mermaid
flowchart LR
    A["SSH log file"] --> B["Read within file limits"]
    B --> C["Parse and validate events"]
    C --> D["Apply rules in UTC order"]
    D --> E["Print alert summary"]
~~~

| Component | Responsibility |
| --- | --- |
| [Ingestion](security_log_analyzer/ingest.py) | Enforce file and line limits and count skipped records. |
| [Parser](security_log_analyzer/parser.py) | Extract authentication facts and normalize timestamps. |
| [Models](security_log_analyzer/models.py) | Validate events, alerts, and rule settings with Pydantic. |
| [Detection](security_log_analyzer/detection.py) | Group related events and attach evidence to alerts. |
| [CLI](security_log_analyzer/__main__.py) | Read options and present results with reasons. |

## Tests

~~~powershell
.\.venv\Scripts\python.exe -m pytest -q
~~~

On Linux or macOS, run `.venv/bin/python -m pytest -q`. Tests use synthetic records and cover parsing, file limits, CLI execution, time windows, and related events.

## Limitations

The rules produce indicators for investigation. Shared IPs, automated tasks, and ordinary password mistakes can cause alerts. An attempt spread across several IPs or outside the configured time windows can be missed. The recorded authentication outcome and account name provide limited context about who used the account or how a credential was obtained. Records with the same timestamp are ordered by file position. This version analyzes one file in memory and supports selected SSH authentication messages in UTF-8 text logs.

## Project status

The CLI and its test suite are available now. SQLite persistence, a FastAPI endpoint layer, CSV export, and the web dashboard are planned. See the [roadmap](ROADMAP.md) for milestones.
