from dataclasses import replace
from fractions import Fraction

from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_glue_solve import solve, verify
from noticer_core.receipt_tri_fixtures import VISIBLE, ternary_gap


def test_forged_dual_and_local_masses_are_not_accepted():
    game = GlueGame(ternary_gap().problem, VISIBLE)
    proof = solve(game).proof
    assert proof is not None and proof.prices
    assert not verify(game, replace(proof, prices=()))
    assert not verify(game, replace(proof, prices=(*proof.prices, proof.prices[0])))
    assert not verify(game, replace(proof, laws=(((((), Fraction(1)),)), *proof.laws[1:])))
    assert not verify(game, replace(proof, value=Fraction(1)))
