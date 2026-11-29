from fractions import Fraction

from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.receipt_multi_replay import replay_law
from noticer_core.shared_slot_contract import SharedAction, SharedSlotCase


def test_replay_does_not_condition_away_failed_worlds():
    tape = SharedSlotCase((1,), (SharedAction("a", 0, (0,)),))
    game = MultiProblem((tape,) * 3, (("a", "one"),))
    half = Fraction(1, 2)
    law = (((), half), ((("a", 0),), half))
    assert replay_law(game, Observer(frozenset()), 2, law) == ({(): 1}, half)
