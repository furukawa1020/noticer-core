import json
import os
import subprocess
import sys
from pathlib import Path


def test_checker_handles_both_exported_examples_and_a_work_cut(tmp_path):
    root = Path(__file__).resolve().parents[1]
    env = {**os.environ, "PYTHONPATH": str(root / "src")}
    path = tmp_path / "proof.json"
    writer = [sys.executable, str(root / "tools/write_receipt_glue_proof.py"), str(path)]
    check = [sys.executable, str(root / "tools/check_receipt_glue_proof.py"), str(path)]
    for expected, flags in (("3/4", []), ("0", ["--joint"])):
        subprocess.run([*writer, *flags], env=env, check=True)
        assert json.loads(subprocess.check_output(check, env=env))["value"] == expected
    cut = subprocess.run([*check, "--max-work", "1"], env=env, capture_output=True)
    assert cut.returncode == 3 and json.loads(cut.stdout)["status"] == "inconclusive"
