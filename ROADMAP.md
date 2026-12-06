# Roadmap

## Day 1 — CLI and detection

- [x] Verify Git, prepare Python 3.12 and `.venv`, and establish the package and dependencies.
- [x] Define event, alert, severity, and rule settings models.
- [x] Parse Linux SSH authentication records and handle empty files, malformed records, unsupported lines, and input limits.
- [x] Provide a CLI and a synthetic `auth.log` sample.
- [x] Detect brute force, possible password spraying or account enumeration, and a success after repeated failures.
- [x] Validate thresholds, ordering, and duplicate-alert prevention with Pytest.
- [x] Document usage, defaults, false positives, and limitations in the README and summarize completed work in the worklog.

Verified with Python 3.12.16. The demo produced 13 events and 3 alerts, and all 38 tests passed.

## Day 2 — Backend and storage

- [ ] Model log imports, parsed events, alerts, and alert-to-event links in SQLite with SQLAlchemy. Add indexes and reject duplicate imports.
- [ ] Build FastAPI routes for health, upload, event and alert lists, alert detail, and summary statistics. Expose Swagger UI.
- [ ] Support IP, username, time, and severity filters where applicable. Add CSV export.
- [ ] Enforce upload limits, validate input, and return appropriate HTTP status codes.
- [ ] Test persistence, duplicate imports, filters, validation, and CSV export. Update the README and worklog.

The backend is ready when the API can import the demo file, query persisted results, and export a CSV report.

## Day 3 — Dashboard and release preparation

- [ ] Build Dashboard, Events, Alerts, Import, and Reports views in HTML, CSS, and JavaScript.
- [ ] Connect the views to REST API data and render activity and severity charts with Chart.js.
- [ ] Verify the workflow from file upload through alert detail and CSV download.
- [ ] Add Docker and Docker Compose, and configure GitHub Actions to run tests.
- [ ] Capture application screenshots, finish the public README, and prepare release `v1.0.0`.

The project is ready when the full demo can run locally or through Docker with tests passing and reproducible setup instructions.
