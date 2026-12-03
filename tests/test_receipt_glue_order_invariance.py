from fractions import Fraction

from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_glue_solve import solve
from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.receipt_tri_fixtures import VISIBLE, ternary_gap


def test_reordering_histories_preserves_the_exact_value():
    game = ternary_gap().problem
    changed = MultiProblem(game.worlds[::-1], game.recipients)
    proof = solve(GlueGame(changed, VISIBLE)).proof
    assert proof is not None and proof.value == Fraction(3, 4)
