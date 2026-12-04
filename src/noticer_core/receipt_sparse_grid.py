"""Differential scan of the fixed K28 readiness grid against the full local LP."""

from itertools import combinations, product
from typing import Any

from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_glue_solve import solve
from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.receipt_sparse_limits import Limits
from noticer_core.receipt_sparse_solve import solve_sparse
from noticer_core.receipt_tri_fixtures import READY_SETS, RECIPIENTS, VISIBLE, tape


def compare_grid() -> dict[str, Any]:
    """Use all 84 cases; report any mismatch or incomplete evaluation."""
    tapes = tuple(tape(b, c) for b, c in product(READY_SETS[1:], repeat=2))
    counts = dict(cases=0, agreements=0, discrepancies=0, incomplete=0, smaller=0)
    rows = []
    for indices in combinations(range(len(tapes)), 3):
        worlds = tuple(tapes[i] for i in indices)
        case = GlueGame(MultiProblem(worlds, RECIPIENTS), VISIBLE)
        direct = solve(case)
        sparse = solve_sparse(case, Limits(batch=2))
        counts["cases"] += 1
        rows.append({
            "tape_indices": indices,
            "all_columns_status": direct.status,
            "all_columns_value": None if direct.proof is None else str(direct.proof.value),
            "sparse_status": sparse.status,
            "sparse_value": None if sparse.proof is None else str(sparse.proof.value),
            "sparse_rounds": sparse.rounds,
            "sparse_peak_columns": sparse.peak_columns,
            "full_columns": sparse.full_columns,
        })
        if direct.proof is None or sparse.proof is None:
            if direct.status in ("invalid", "rejected") or sparse.status in ("invalid", "rejected"):
                raise RuntimeError("a registered comparison failed validation")
            counts["incomplete"] += 1
            continue
        counts["agreements" if direct.proof.value == sparse.proof.value else "discrepancies"] += 1
        counts["smaller"] += sparse.peak_columns < sparse.full_columns
    return {**counts, "rows": rows}
