from fractions import Fraction

from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.receipt_multi_fixture import VISIBLE
from noticer_core.receipt_multi_support_gap import support_gap
from noticer_core.receipt_multi_upper import independent_upper


def test_zero_weight_histories_still_constrain_common_trace_availability():
    game = support_gap()
    weights = (Fraction(1), Fraction(), Fraction())
    assert independent_upper(game, VISIBLE, weights, 100) == 0
    reduced = MultiProblem(game.worlds[:2], game.recipients)
    assert independent_upper(reduced, VISIBLE, weights[:2], 100) == 1
