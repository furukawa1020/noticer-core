import json
import os
import subprocess
import sys
from pathlib import Path


def test_eight_distinct_histories_report_both_certificates_and_a_cutoff(tmp_path):
    root = Path(__file__).resolve().parents[1]
    env = {**os.environ, "PYTHONPATH": str(root / "src")}
    report = tmp_path / "stress.json"
    proof = tmp_path / "eight.json"
    subprocess.run([
        sys.executable, str(root / "tools/run_receipt_glue_stress.py"),
        str(report), "--proof", str(proof),
    ], env=env, check=True)
    rows = json.loads(report.read_bytes())["cases"]
    assert [row["distinct_histories"] for row in rows] == [8, 8, 8]
    assert [row["value"] for row in rows] == ["3/4", "3/4", None]
    assert [row["status"] for row in rows] == ["verified", "verified", "inconclusive"]
    assert rows[0]["local_count"] == 1484
    assert rows[0]["raw_product_not_enumerated"] == "1314150796503418896"
    result = subprocess.check_output([
        sys.executable, str(root / "tools/check_receipt_glue_proof.py"), str(proof)
    ], env=env)
    assert json.loads(result)["value"] == "3/4"
