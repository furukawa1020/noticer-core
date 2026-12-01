from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.receipt_tri_causality import joint_causal
from noticer_core.receipt_tri_contract import TripleGame
from noticer_core.shared_slot_contract import SharedAction, SharedSlotCase


def test_hidden_tape_cannot_change_the_common_first_send():
    worlds = tuple(SharedSlotCase((1, 1), (SharedAction("a", 1, slots),))
                   for slots in ((0, 1), (0,), (0, 1)))
    game = TripleGame(MultiProblem(worlds, (("a", "one"),)))
    assert joint_causal(game, ((("a", 1),), (), (("a", 1),)))
    assert not joint_causal(game, ((("a", 1),), (), (("a", 0),)))
