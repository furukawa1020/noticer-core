import json
import os
import subprocess
import sys
from pathlib import Path


def test_matrix_bound_expands_coverage_without_claiming_schedule_replay(tmp_path):
    root = Path(__file__).resolve().parents[1]
    env = {**os.environ, "PYTHONPATH": str(root / "src")}
    output = tmp_path / "matrix.json"
    script = root / "tools" / "receipt_multi_incidence_grid.py"
    subprocess.run([sys.executable, str(script), str(output)], env=env, check=True)
    data = json.loads(output.read_bytes())
    assert data["scope"] == "matrix_only_not_schedule_replay"
    assert data["results"] == {
        "cases": 1365, "overestimates": 200, "ties": 1165,
        "all_pairs_one_but_full_lower": 91, "max_gap": "2/5",
    }
