import os
import subprocess
import sys
from pathlib import Path

from noticer_core.notification_release_contract import FILES

ROOT = Path(__file__).resolve().parents[1]


def run(verb, directory):
    result = subprocess.run(
        [sys.executable, str(ROOT / "tools/notification_release.py"), verb, str(directory)],
        env={**os.environ, "PYTHONPATH": str(ROOT / "src")},
        capture_output=True,
        text=True,
        check=False,
    )
    return result.returncode, result.stdout.strip()


def test_missing_outcome_is_not_reported_as_digest_mismatch(tmp_path):
    assert run("check", tmp_path) == (2, "invalid")
    for name, _ in FILES:
        (tmp_path / name).write_text("one", encoding="utf-8")
    assert run("build", tmp_path) == (0, "consistent")
    (tmp_path / "report.json").write_text("two", encoding="utf-8")
    assert run("check", tmp_path) == (3, "mismatch")
