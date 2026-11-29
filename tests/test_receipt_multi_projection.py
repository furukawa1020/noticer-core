from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.receipt_multi_projection import project_plan
from noticer_core.shared_slot_contract import SharedAction, SharedSlotCase


def test_status_is_observed_only_when_declared():
    tape = SharedSlotCase((1,), (SharedAction("a", 0, (0,)),))
    game = MultiProblem((tape,) * 3, (("a", "one"),))
    assert project_plan(game, Observer(frozenset()), 0, ()) == ((), False)
    assert project_plan(game, Observer(frozenset(), True), 0, ()) == (
        ((1, "", "failure"),), False
    )
