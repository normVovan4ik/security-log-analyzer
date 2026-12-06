import subprocess
import sys
from pathlib import Path

import pytest

from security_log_analyzer.__main__ import main

DEMO = Path(__file__).resolve().parents[1] / "samples" / "demo_auth.log"


def test_module_entry_point_runs_the_demo() -> None:
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "security_log_analyzer",
            str(DEMO),
            "--year",
            "2026",
            "--utc-offset=+05:00",
        ],
        capture_output=True,
        text=True,
        check=True,
    )

    assert completed.stderr == ""
    output = completed.stdout.splitlines()
    expected_lines = [
        "Lines read: 16",
        "Events: 13 (success: 2, failure: 8, unknown: 3)",
        "Skipped lines: unsupported: 2, malformed: 1, oversized: 0",
        "Alerts: 3",
        "[MEDIUM] brute_force | 192.0.2.10",
        "[MEDIUM] possible_password_spraying | 198.51.100.23",
        "[HIGH] suspicious_successful_login | 192.0.2.10",
    ]
    for expected_line in expected_lines:
        assert expected_line in output


def test_cli_overrides_defaults(capsys: pytest.CaptureFixture[str]) -> None:
    options = [
        str(DEMO),
        "--year",
        "2026",
        "--utc-offset=+05:00",
        "--brute-force-threshold",
        "99",
        "--spraying-window",
        "60",
        "--suspicious-success-threshold",
        "99",
    ]

    assert main(options) == 0
    assert "Alerts: 0" in capsys.readouterr().out


def test_cli_reports_missing_file(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    assert main([str(tmp_path / "missing.log")]) == 2
    assert "missing.log" in caplog.text


def test_cli_needs_legacy_time(caplog: pytest.LogCaptureFixture) -> None:
    assert main([str(DEMO)]) == 2
    assert "--year and --utc-offset" in caplog.text


@pytest.mark.parametrize(
    "options",
    [
        ["--year", "2026"],
        ["--year", "2026", "--utc-offset=+05:99"],
        ["--brute-force-threshold", "0"],
    ],
)
def test_cli_rejects_invalid_arguments(options: list[str]) -> None:
    with pytest.raises(SystemExit) as error:
        main([str(DEMO), *options])
    assert error.value.code == 2
