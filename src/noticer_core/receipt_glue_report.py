"""Record certified work counts separately from the wall-time benchmark."""

from itertools import combinations
from typing import Any

from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_glue_counts import counts
from noticer_core.receipt_glue_family import same_receipt
from noticer_core.receipt_glue_grid import compare_grid
from noticer_core.receipt_glue_solve import solve
from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.receipt_tri_fixtures import JOINT, VISIBLE, ternary_gap
from noticer_core.receipt_tri_solve import solve as tuple_solve


def build_report(*, grid: bool = False) -> dict[str, Any]:
    """Keep verification results and the unrun product baseline distinct."""
    base = ternary_gap()
    cases = {}
    for name, game in (
        ("k28", GlueGame(base.problem, VISIBLE)), ("joint", GlueGame(base.problem, JOINT)),
        ("three", same_receipt(3)), ("four", same_receipt(4)),
    ):
        outcome = solve(game)
        if outcome.proof is None:
            raise RuntimeError("missing required local certificate")
        cases[name] = {"status": outcome.status, "value": str(outcome.proof.value), **counts(game)}
        if name in ("three", "four"):
            bounds = []
            for worlds in combinations(game.problem.worlds, len(game.problem.worlds) - 1):
                reduced = GlueGame(MultiProblem(worlds, game.problem.recipients), game.observer)
                checked = solve(reduced)
                if checked.proof is None:
                    raise RuntimeError("missing proper subset certificate")
                bounds.append(checked.proof.value)
            cases[name]["proper_subset_min"] = str(min(bounds))
    data: dict[str, Any] = {
        "schema": "synthetic-prefix-gluing-study.v1", "empirical": False, "cases": cases,
        "tuple_joint_status": tuple_solve(base, JOINT).status,
        "controls": {
            "too_little_work": solve(same_receipt(3), check=1).status,
            "invalid": solve(same_receipt(3), work=0).status,
        },
    }
    if grid:
        data["fixed_grid"] = compare_grid()
    return data
