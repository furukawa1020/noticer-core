import json
import os
import subprocess
import sys
from pathlib import Path


def test_checker_distinguishes_false_claim_and_incomplete_search(tmp_path):
    root = Path(__file__).resolve().parents[1]
    env = {**os.environ, "PYTHONPATH": str(root / "src")}
    file = tmp_path / "certificate.json"
    writer = [sys.executable, str(root / "tools/write_receipt_online_proof.py"), str(file)]
    check = [sys.executable, str(root / "tools/check_receipt_online_proof.py"), str(file)]
    subprocess.run(writer, env=env, check=True)
    assert json.loads(subprocess.check_output(check, env=env))["value"] == "1"
    cutoff = subprocess.run([*check, "--max-work", "1"], env=env, capture_output=True)
    assert cutoff.returncode == 3 and json.loads(cutoff.stdout)["status"] == "inconclusive"
    proof = json.loads(file.read_bytes())
    proof["seedwise"] = True
    file.write_text(json.dumps(proof), encoding="utf-8")
    forged = subprocess.run(check, env=env, capture_output=True)
    assert forged.returncode == 2 and json.loads(forged.stdout)["status"] == "rejected"
