from fractions import Fraction

from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_glue_replay import attained
from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.shared_slot_contract import SharedAction, SharedSlotCase


def test_unrecognized_receipts_need_not_force_equal_full_plans():
    left = SharedSlotCase((1, 1), (SharedAction("a", 1, (1,)),))
    right = SharedSlotCase((1, 1), (SharedAction("a", 1, (0,)),))
    problem = MultiProblem((left, right), (("a", "hidden"),))
    game = GlueGame(problem, Observer(frozenset()))
    laws = ((((("a", 1),), Fraction(1)),), (((("a", 0),), Fraction(1)),))
    assert attained(game, laws) == 1
