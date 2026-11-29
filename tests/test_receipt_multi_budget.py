import json
import os
import subprocess
import sys
from pathlib import Path


def test_work_counts_scale_across_histories_not_search_rank(tmp_path):
    repo = Path(__file__).resolve().parents[1]
    env = {**os.environ, "PYTHONPATH": str(repo / "src")}
    command = [sys.executable, str(repo / "tools/receipt_multi_work_budget.py")]
    rows = json.loads(subprocess.check_output(command, env=env, cwd=tmp_path))
    assert [row["histories"] for row in rows] == [3, 4, 6, 8]
    assert {row["just_below"] for row in rows} == {"inconclusive"}
    assert {row["at_bound"] for row in rows} == {"verified"}
    assert rows[-1]["candidate_count_total"] > rows[0]["candidate_count_total"]
