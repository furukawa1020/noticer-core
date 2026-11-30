import json
import shutil
import subprocess
from fractions import Fraction
from pathlib import Path

import pytest

from noticer_core.receipt_online_fixtures import SINGLE, swapped_traces
from noticer_core.receipt_online_outcome import make_edge
from noticer_core.receipt_online_report import build_report
from noticer_core.receipt_online_solve import solve_online


def test_studio_examples_and_edges_match_checked_results():
    node = shutil.which("node")
    if node is None:
        pytest.skip("node unavailable")
    root = Path(__file__).resolve().parents[1]
    code = (
        'import { situations, seeds } from "./studio/src/scripts/receipt-online-demo.mjs";'
        'console.log(JSON.stringify({situations,seeds}));'
    )
    raw = subprocess.check_output([node, "--input-type=module", "-e", code], cwd=root)
    got = json.loads(raw)
    assert got["situations"] == build_report()["examples"]
    game = swapped_traces()
    proof = solve_online(game, SINGLE).certificate
    assert proof is not None
    observed = set()
    for plan, mass in proof.law:
        assert mass == Fraction(1, 2)
        edge = make_edge(game, SINGLE, plan)
        observed.add((f"slot {edge.left[0][0]}", f"slot {edge.right[0][0]}"))
    assert observed == {tuple(pair) for pair in got["seeds"]}
