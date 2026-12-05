import json
import subprocess
import sys
from pathlib import Path

from noticer_core.receipt_support_bundle import dump_support
from noticer_core.receipt_support_cases import fixture
from noticer_core.receipt_support_construct import construct

CHECKER = Path(__file__).resolve().parents[1] / "tools" / "check_receipt_support.py"


def test_cli_keeps_verified_rejected_invalid_and_inconclusive_separate(tmp_path):
    scope = "eight-3", "visible", False
    raw = dump_support(*scope, construct(fixture(*scope)))
    path = tmp_path / "evidence.json"
    path.write_bytes(raw)

    def run(*args: str) -> tuple[int, dict]:
        call = subprocess.run([sys.executable, str(CHECKER), str(path), *args],
                              check=False, text=True, capture_output=True)
        return call.returncode, json.loads(call.stdout)

    code, out = run()
    assert code == 0 and out["status"] == "verified" and out["minimum_size"] == 4
    assert run("--max-subsets", "254") == (3, {"status": "inconclusive"})
    assert run("--max-subsets", "0") == (2, {"status": "invalid"})
    data = json.loads(raw)
    data["cores"].pop()
    path.write_text(json.dumps(data), encoding="utf-8")
    assert run() == (2, {"status": "rejected"})
    data["cores"][0][0] = True
    path.write_text(json.dumps(data), encoding="utf-8")
    assert run() == (2, {"status": "invalid"})
