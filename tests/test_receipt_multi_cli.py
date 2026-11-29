import json
import os
import subprocess
import sys
from pathlib import Path


def test_portable_checker_reports_incomplete_and_forged_results_separately(tmp_path):
    root = Path(__file__).resolve().parents[1]
    env = {**os.environ, "PYTHONPATH": str(root / "src")}
    path = tmp_path / "certificate.json"
    writer = [sys.executable, str(root / "tools/write_receipt_multi_proof.py"), str(path)]
    check = [sys.executable, str(root / "tools/check_receipt_multi_proof.py"), str(path)]
    subprocess.run(writer, env=env, check=True)
    accepted = subprocess.check_output(check, env=env)
    assert json.loads(accepted)["value"] == "2/3"
    incomplete = subprocess.run([*check, "--max-work", "1"], env=env, capture_output=True)
    assert incomplete.returncode == 3
    assert json.loads(incomplete.stdout)["status"] == "inconclusive"
    item = json.loads(path.read_bytes())
    item["value"] = "1"
    path.write_text(json.dumps(item), encoding="utf-8")
    reject = subprocess.run(check, env=env, capture_output=True)
    assert reject.returncode == 2 and json.loads(reject.stdout)["status"] == "rejected"
