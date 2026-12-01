from fractions import Fraction

from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.receipt_tri_contract import TripleGame
from noticer_core.receipt_tri_replay import lower_value
from noticer_core.shared_slot_contract import SharedSlotCase


def test_empty_demand_still_replays_a_full_success():
    tape = SharedSlotCase((1,), ())
    game = TripleGame(MultiProblem((tape,) * 3, ()))
    assert lower_value(game, Observer(frozenset()), ((((), (), ()), Fraction(1)),)) == 1
