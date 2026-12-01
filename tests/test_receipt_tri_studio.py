import json
import shutil
import subprocess
from pathlib import Path

import pytest

from noticer_core.receipt_tri_report import build_report


def test_visible_numbers_and_cutoff_match_the_exact_fixture():
    node = shutil.which("node")
    if node is None:
        pytest.skip("node unavailable")
    root = Path(__file__).resolve().parents[1]
    script = (
        'import {values} from "./studio/src/scripts/receipt-tri-demo.mjs";'
        'console.log(JSON.stringify(values));'
    )
    values = json.loads(subprocess.check_output(
        [node, "--input-type=module", "-e", script], cwd=root
    ))
    fixture = build_report()["fixture"]
    projection = fixture["modes"]
    assert values["pair"] == min(fixture["pairs"])
    assert values["offline"] == fixture["offline"]
    assert values["unrestricted"] == fixture["unrestricted"]
    assert values["common"] == projection["causal_distribution"]["value"]
    assert values["seedwise"] == projection["seedwise"]["value"]
    assert values["failure"] == projection["failure_visible"]["value"]
    assert values["coalition"] == projection["coalition"]["status"]
