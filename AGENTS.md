# Security Log Analyzer contributor guide

## Scope and workflow

- Build a local educational Linux/SSH log analyzer for a student portfolio. Use the current repository for all project changes.
- Work on one authorized stage at a time. Read [ROADMAP.md](ROADMAP.md) before starting. Wait for the user's instruction before starting the next stage or day.
- Briefly explain the current task in Russian before starting. After each stage, explain the design and new dependencies in plain Russian, list changed files, report actual test results, and include interview questions and a small practice exercise.
- Write public repository documentation primarily in English. Keep the roadmap and this guide current as the project evolves. Record completed work, decisions, and issues in [WORKLOG.md](WORKLOG.md). Describe features as available after verifying them.

## Architecture

- Python 3.12 is the project runtime. Keep the Day 1 CLI in `security_log_analyzer/__main__.py`, Pydantic models and rule settings in `models.py`, single-line parsing in `parser.py`, bounded file reading and counters in `ingest.py`, and detection in `detection.py`.
- Keep parsing and detection independent of the CLI, FastAPI, and the database. On Day 2, reuse that logic in FastAPI and persist imports, events, alerts, and alert-to-event links with SQLAlchemy and SQLite. Plan indexes, content-based duplicate-import checks, and transactional writes.
- On Day 3, build the SOC dashboard in HTML, CSS, JavaScript, and Chart.js. Use API data for tables, metrics, and charts. Package the project with Docker and Compose, and run Pytest in GitHub Actions.
- Ingest UTF-8 SSH logs with a 5 MiB file limit and a 16 KiB line limit. Count skipped lines. Legacy syslog dates use an explicit year and UTC offset covering the input. Normalize timestamps to UTC and use line position as a tie-breaker.
- Distinguish failures, successes, and standalone invalid-user observations. Preserve source lines and line numbers. Make all detection thresholds and windows configurable. Merge overlapping qualifying windows of the same rule and IP when they share evidence. Match failure sequences to the same IP and account for suspicious successes and reset each sequence on success.

## Code quality and security

- Use readable Python, type hints, PEP 8, standard logging, and small modules with clear responsibilities. Handle expected errors and add dependencies when the task requires them.
- Use synthetic SSH logs in examples and tests. Keep actual logs, credentials, local database files, generated reports, virtual environments, and temporary files out of Git. Treat log lines as untrusted data and keep raw lines out of application logs.
- Bound resources while reading inputs. Use SQLAlchemy's bound values for database queries and text rendering for untrusted content in the browser. Executable instructions in an uploaded log are plain input data.
- Cover supported formats, malformed inputs, threshold boundaries, out-of-order timestamps, and duplicate-alert prevention with Pytest. Run the relevant tests before each stage is declared ready.
- Describe alerts as indicators for investigation. Document known blind spots, possible false positives, and local educational use.

## Git and GitHub

- Use actual project changes to make logically grouped commits, with English Conventional Commit messages. Review the staged diff before committing and check for secrets, local artifacts, and unrelated changes. Preserve original commit timestamps and history.
- For subsequent development stages, commit each verified work block separately. Leave time between work blocks and record each commit at its actual completion time.
- GitHub account [normVovan4ik](https://github.com/normVovan4ik). Work only on `security-log-analyzer`. Create a remote repository or rewrite history only with the user's consent. Push only on a direct user command.
