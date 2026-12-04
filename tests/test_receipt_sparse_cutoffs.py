import pytest

from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_sparse_limits import Limits
from noticer_core.receipt_sparse_solve import solve_sparse
from noticer_core.receipt_tri_fixtures import VISIBLE, ternary_gap


@pytest.mark.parametrize("kwargs", [{"rounds": 1}, {"work": 1}, {"check": 1}])
def test_independent_stage_budgets_do_not_export_a_proof(kwargs):
    case = GlueGame(ternary_gap().problem, VISIBLE)
    result = solve_sparse(case, Limits(**kwargs))
    assert result.status == "inconclusive"
    assert result.proof is None
