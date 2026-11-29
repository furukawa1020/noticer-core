import json
import shutil
import subprocess
from pathlib import Path

import pytest

from noticer_core.receipt_multi_report import build_report


def test_studio_hierarchy_and_observer_values_match_exact_report():
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node required for cross-language parity")
    root = Path(__file__).resolve().parents[1]
    command = (
        'import {hierarchy, observers} from "./studio/src/scripts/receipt-multi-demo.mjs";'
        'console.log(JSON.stringify({hierarchy, observers}));'
    )
    raw = subprocess.check_output([node, "--input-type=module", "-e", command], cwd=root)
    got = json.loads(raw)
    report = build_report()
    assert got["hierarchy"] == report["hierarchy"]
    assert got["observers"] == report["observer"]
