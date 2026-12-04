from dataclasses import replace
from fractions import Fraction

from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_sparse_check import independently_checked
from noticer_core.receipt_sparse_solve import solve_sparse
from noticer_core.receipt_tri_fixtures import VISIBLE, ternary_gap


def test_removing_dual_prices_does_not_turn_a_guessed_optimum_into_proof():
    case = GlueGame(ternary_gap().problem, VISIBLE)
    proof = solve_sparse(case).proof
    assert proof is not None and proof.prices
    assert not independently_checked(case, replace(proof, prices=()), 20000)
    assert not independently_checked(case, replace(proof, value=Fraction(1)), 20000)
