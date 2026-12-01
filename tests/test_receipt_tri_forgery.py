from dataclasses import replace
from fractions import Fraction

from noticer_core.receipt_tri_fixtures import VISIBLE, ternary_gap
from noticer_core.receipt_tri_solve import solve, verify_proof


def test_reported_upper_is_not_accepted_after_potential_or_law_is_removed():
    game = ternary_gap()
    proof = solve(game, VISIBLE).proof
    assert proof is not None
    assert not verify_proof(game, VISIBLE, replace(proof, law=proof.law[:1]))
    assert not verify_proof(game, VISIBLE, replace(proof, value=Fraction(1)))
    stripped = tuple(tuple((trace, Fraction()) for trace, _ in row)
                     for row in proof.potentials)
    assert not verify_proof(game, VISIBLE, replace(proof, potentials=stripped))
