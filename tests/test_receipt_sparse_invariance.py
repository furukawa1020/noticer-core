from fractions import Fraction

from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.receipt_sparse_limits import Limits
from noticer_core.receipt_sparse_solve import solve_sparse
from noticer_core.receipt_tri_fixtures import VISIBLE, ternary_gap


def test_batch_size_and_reference_history_do_not_change_the_verified_value():
    before = ternary_gap().problem
    changed = MultiProblem(before.worlds[::-1], before.recipients)
    for problem, batch in ((before, 1), (changed, 4)):
        outcome = solve_sparse(GlueGame(problem, VISIBLE), Limits(batch=batch))
        assert outcome.proof is not None and outcome.proof.value == Fraction(3, 4)
