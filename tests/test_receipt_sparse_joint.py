from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_sparse_limits import Limits
from noticer_core.receipt_sparse_solve import solve_sparse
from noticer_core.receipt_tri_fixtures import JOINT, ternary_gap


def test_coalition_upper_bound_is_rechecked_on_inactive_columns():
    case = GlueGame(ternary_gap().problem, JOINT)
    result = solve_sparse(case, Limits(batch=2))
    assert result.proof is not None and result.proof.value == 0
