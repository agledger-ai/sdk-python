"""``agledger-verify ... | head``: a reader that closes the pipe early ends the
output quietly, with no traceback, and the run keeps the exit code it earned."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

CONFORMANCE = Path(__file__).parent.parent / "testdata" / "conformance"


def _run_into_a_closed_pipe(args: list[str]) -> tuple[int, str]:
    """Run the console-script entry point with stdout a pipe whose reader has
    already gone, and return its exit code and stderr."""
    proc = subprocess.Popen(
        [sys.executable, "-c", "from agledger.verify.cli import main; main()", *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert proc.stdout is not None and proc.stderr is not None
    proc.stdout.close()
    err = proc.stderr.read().decode()
    proc.stderr.close()
    return proc.wait(timeout=60), err


@pytest.mark.parametrize("report_format", ["text", "json"])
def test_a_large_report_into_a_closed_pipe_exits_quietly_with_the_code_it_earned(
    report_format: str, tmp_path: Path
) -> None:
    # 1500 copies of one record's entries: a report far larger than a pipe
    # buffer, and a chain that fails, so the earned exit code is 1.
    doc = json.loads((CONFORMANCE / "export" / "valid.json").read_text())
    doc["entries"] = doc["entries"] * 1500
    target = tmp_path / "big.json"
    target.write_text(json.dumps(doc))
    code, err = _run_into_a_closed_pipe([str(target), "--report-format", report_format])
    assert err == ""
    assert code == 1


def test_a_passing_run_into_a_closed_pipe_still_exits_0() -> None:
    code, err = _run_into_a_closed_pipe([str(CONFORMANCE / "export" / "valid.json"), "--report-format", "json"])
    assert err == ""
    assert code == 0
