import json
import os
import subprocess
import sys
from pathlib import Path


def test_budget_tool_reports_both_controls_and_three_explicit_cutoffs(tmp_path):
    root = Path(__file__).resolve().parents[1]
    env = {**os.environ, "PYTHONPATH": str(root / "src")}
    script = root / "tools/receipt_online_budget.py"
    rows = json.loads(subprocess.check_output([sys.executable, str(script)], env=env, cwd=tmp_path))
    assert set(rows) == {"foresight", "trace_swap"}
    assert all(set(row) == {"pairs", "cycles", "check"} for row in rows.values())
    assert all(min(row.values()) > 1 for row in rows.values())
