from pathlib import Path

import pytest

from security_log_analyzer.ingest import (
    MAX_FILE_BYTES,
    MAX_LINE_BYTES,
    FileLimitError,
    read_log,
)

VALID_LINE = (
    b"2026-12-06T12:03:04Z lab sshd[15]: Accepted password for analyst "
    b"from 192.0.2.10 port 50"
)


def test_empty_file(tmp_path: Path) -> None:
    path = tmp_path / "empty.log"
    path.touch()

    result = read_log(path)

    assert result.total_lines == 0
    assert result.events == []


def test_ingest_recovers_from_skipped_lines(tmp_path: Path) -> None:
    path = tmp_path / "test.log"
    path.write_bytes(
        b"\xef\xbb\xbf"
        + VALID_LINE
        + b"\r\n\n\xff\n"
        + b"X" * (MAX_LINE_BYTES + 1)
        + b"\n"
        + VALID_LINE
    )

    result = read_log(path)

    assert result.total_lines == 5
    assert [event.line_number for event in result.events] == [1, 5]
    assert result.events[0].raw_line == VALID_LINE.decode()
    assert result.unsupported_lines == 1
    assert result.malformed_lines == 1
    assert result.oversized_lines == 1


@pytest.mark.parametrize("ending", [b"", b"\n", b"\r\n"])
def test_line_limit_excludes_terminator(tmp_path: Path, ending: bytes) -> None:
    path = tmp_path / "test.log"
    path.write_bytes(b"X" * MAX_LINE_BYTES + ending)

    result = read_log(path)

    assert result.total_lines == 1
    assert result.unsupported_lines == 1
    assert result.oversized_lines == 0


def test_rejects_file_beyond_exact_byte_limit(tmp_path: Path) -> None:
    path = tmp_path / "test.log"
    path.write_bytes(b"X" * MAX_FILE_BYTES)

    assert read_log(path).oversized_lines == 1

    with path.open("ab") as log:
        log.write(b"\n")
    with pytest.raises(FileLimitError, match="file limit"):
        read_log(path)
