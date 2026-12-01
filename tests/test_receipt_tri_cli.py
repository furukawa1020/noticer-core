import json
import os
import subprocess
import sys
from pathlib import Path


def test_checker_separates_verified_claim_and_incomplete_check(tmp_path):
    root = Path(__file__).resolve().parents[1]
    env = {**os.environ, "PYTHONPATH": str(root / "src")}
    file = tmp_path / "proof.json"
    writer = [sys.executable, str(root / "tools/write_receipt_tri_proof.py"), str(file)]
    checker = [sys.executable, str(root / "tools/check_receipt_tri_proof.py"), str(file)]
    subprocess.run(writer, env=env, check=True)
    assert json.loads(subprocess.check_output(checker, env=env))["value"] == "3/4"
    cutoff = subprocess.run([*checker, "--max-work", "1"], env=env, capture_output=True)
    assert cutoff.returncode == 3 and json.loads(cutoff.stdout)["status"] == "inconclusive"
