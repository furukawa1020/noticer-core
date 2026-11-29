from fractions import Fraction

from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.receipt_multi_upper import independent_upper
from noticer_core.shared_slot_contract import SharedAction, SharedSlotCase


def test_bound_never_uses_a_trace_unavailable_in_one_history():
    early = SharedSlotCase((1, 1), (SharedAction("a", 1, (0,)),))
    late = SharedSlotCase((1, 1), (SharedAction("a", 1, (1,)),))
    game = MultiProblem((early, early, late), (("a", "one"),))
    assert independent_upper(
        game, Observer(frozenset({"one"})), (Fraction(1), Fraction(), Fraction()), 50
    ) == 0
