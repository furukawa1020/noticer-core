from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.receipt_tri_contract import TripleGame
from noticer_core.receipt_tri_edges import edges_for
from noticer_core.shared_slot_contract import SharedAction, SharedSlotCase


def test_empty_observation_does_not_discard_the_full_success_bit():
    tape = SharedSlotCase((1,), (SharedAction("a", 0, (0,)),))
    game = TripleGame(MultiProblem((tape,) * 3, (("a", "one"),)))
    (edge,) = edges_for(game, Observer(frozenset()), 10)
    assert edge.traces == ((), (), ()) and edge.mask == 7
