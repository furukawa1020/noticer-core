import json
import shutil
import subprocess
from pathlib import Path

import pytest

from noticer_core.receipt_glue_report import build_report


def test_visible_values_match_both_the_plan_counts_and_exact_guarantees():
    node = shutil.which("node")
    if node is None:
        pytest.skip("node unavailable")
    root = Path(__file__).resolve().parents[1]
    code = (
        'import {fixtures} from "./studio/src/scripts/receipt-glue-demo.mjs";'
        'console.log(JSON.stringify(fixtures));'
    )
    given = json.loads(subprocess.check_output([node, "--input-type=module", "-e", code], cwd=root))
    for key, row in build_report()["cases"].items():
        assert given[key] == {
            "rate": row["value"], "local": row["local_scan"], "product": row["raw_product"],
            "columns": row["lp_columns"], "state": row["status"],
        }
