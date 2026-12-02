from fractions import Fraction

from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_glue_solve import solve
from noticer_core.receipt_tri_fixtures import VISIBLE, ternary_gap
from noticer_core.receipt_tri_solve import solve as tuple_solve


def test_local_and_global_formulations_agree_exactly():
    fixture = ternary_gap()
    primary = solve(GlueGame(fixture.problem, VISIBLE))
    reference = tuple_solve(fixture, VISIBLE)
    assert primary.proof is not None and reference.proof is not None
    assert primary.proof.value == reference.proof.value == Fraction(3, 4)
