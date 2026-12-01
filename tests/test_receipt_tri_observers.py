from fractions import Fraction

from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_tri_fixtures import JOINT, VISIBLE, ternary_gap
from noticer_core.receipt_tri_solve import solve


def test_more_observation_does_not_increase_the_optimum():
    game = ternary_gap()
    outcome = solve(game, Observer(VISIBLE.receivers, True))
    assert outcome.proof is not None and outcome.proof.value == Fraction(1, 2)
    joint = solve(game, JOINT)
    assert joint.status == "inconclusive" and joint.proof is None
