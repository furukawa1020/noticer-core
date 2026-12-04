"""Keep master dimensions, full dimensions, and repeated work distinct."""

from typing import Any

from noticer_core.receipt_sparse_solve import SparseResult


def metric(result: SparseResult) -> dict[str, Any]:
    """Do not promote an unsuccessful restricted answer to a certified value."""
    return {
        "status": result.status,
        "value": None if result.proof is None else str(result.proof.value),
        "full_columns": result.full_columns,
        "master_peak_columns": result.peak_columns,
        "master_peak_rows": result.peak_rows,
        "master_rounds": result.rounds,
    }
