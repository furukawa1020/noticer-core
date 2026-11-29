import pytest

from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.receipt_multi_schedule import checked_delivery
from noticer_core.shared_slot_contract import SharedAction, SharedSlotCase


def test_empty_plan_is_not_the_same_as_an_invalid_world():
    tape = SharedSlotCase((1,), (SharedAction("a", 0, (0,)),))
    problem = MultiProblem((tape,) * 3, (("a", "one"),))
    assert not checked_delivery(problem, 2, ())
    with pytest.raises(ValueError):
        checked_delivery(problem, -1, ())
