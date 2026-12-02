from fractions import Fraction

from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_glue_dual import GlueProof
from noticer_core.receipt_glue_upper import upper_bound
from noticer_core.receipt_multi_fixture import VISIBLE, missing_one


def test_no_potentials_upper_bounds_by_independent_full_delivery():
    game = GlueGame(missing_one(3), VISIBLE)
    proof = GlueProof(Fraction(1), (), (Fraction(1, 3),) * 3, ())
    assert upper_bound(game, proof, 1000) == 1
