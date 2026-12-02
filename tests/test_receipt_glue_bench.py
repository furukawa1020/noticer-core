import json
import os
import subprocess
import sys
from pathlib import Path


def test_benchmark_does_not_claim_to_have_run_the_four_world_product(tmp_path):
    root = Path(__file__).resolve().parents[1]
    tool = root / "tools/receipt_glue_bench.py"
    env = {**os.environ, "PYTHONPATH": str(root / "src")}
    result = subprocess.check_output(
        [sys.executable, str(tool), "--rounds", "1"], cwd=tmp_path, env=env
    )
    report = json.loads(result)
    assert report["counts"]["four"]["raw_product"] == 688_747_536
    assert set(report["median_ms"]) == {"local_k28", "tuple_k28", "local_four"}
