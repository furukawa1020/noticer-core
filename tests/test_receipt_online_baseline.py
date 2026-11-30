from fractions import Fraction

from noticer_core.receipt_online_baseline import offline_value, unrestricted_value
from noticer_core.receipt_online_fixtures import JOINT, SINGLE, swapped_traces, unseen_future


def test_controls_use_same_game_without_masking_failures():
    assert offline_value(unseen_future(), SINGLE) == 1
    assert unrestricted_value(unseen_future()) == Fraction(1, 2)
    assert unrestricted_value(swapped_traces()) == 1
    assert offline_value(swapped_traces(), JOINT) == 0
