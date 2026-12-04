from noticer_core.receipt_glue_family import same_receipt
from noticer_core.receipt_sparse_limits import Limits
from noticer_core.receipt_sparse_solve import solve_sparse


def test_budget_exhaustion_has_no_proof():
    game = same_receipt(3)
    for limit in (Limits(rounds=1), Limits(work=1), Limits(check=1), Limits(pivots=1)):
        result = solve_sparse(game, limit)
        assert result.status == "inconclusive" and result.proof is None
