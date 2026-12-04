"""Deterministic study of column generation and certified history extension."""

from typing import Any

from noticer_core.receipt_glue_bundle import dump
from noticer_core.receipt_glue_catalog import catalog
from noticer_core.receipt_glue_solve import solve
from noticer_core.receipt_glue_tree import prefix_tree
from noticer_core.receipt_limit_enumerate import MAX_STEPS
from noticer_core.receipt_sparse_bundle import dump_extension
from noticer_core.receipt_sparse_extension import extension_proof
from noticer_core.receipt_sparse_fixture import eight_histories
from noticer_core.receipt_sparse_grid import compare_grid
from noticer_core.receipt_sparse_limits import Limits
from noticer_core.receipt_sparse_metrics import metric
from noticer_core.receipt_sparse_solve import solve_sparse


def study(*, grid: bool = False) -> tuple[dict[str, Any], bytes | None, bytes | None]:
    """Report non-results explicitly and keep the separate exact methods distinct."""
    rows = []
    late_price = None
    for reveal, batch in ((1, 4), (2, 4), (3, 1)):
        game = eight_histories(reveal)
        dense = solve(game)
        sparse = solve_sparse(game, Limits(batch=batch))
        if reveal == 3 and sparse.proof is not None:
            late_price = dump(game, sparse.proof)
        rows.append({
            "reveal": reveal,
            "batch": batch,
            "all_columns_status": dense.status,
            "all_columns_value": None if dense.proof is None else str(dense.proof.value),
            **metric(sparse),
        })
    game = eight_histories(3)
    dense = solve(game)
    transfer = extension_proof(3)
    result = {
        "schema": "synthetic-receipt-sparse-study.v1",
        "empirical": False,
        "column_generation": rows,
        "history_extension": {
            "reveal": 3,
            "histories": 8,
            "upper_histories": 4,
            "full_columns": 1 + sum(map(len, catalog(game, prefix_tree(game), MAX_STEPS))),
            "all_columns_status": dense.status,
            "status": "inconclusive" if transfer is None else "verified",
            "value": None if transfer is None else str(transfer.upper.value),
        },
    }
    if grid:
        result["grid"] = compare_grid()
    extension = None if transfer is None else dump_extension(3, transfer)
    return result, extension, late_price
