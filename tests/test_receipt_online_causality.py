from noticer_core.receipt_limit_contract import ReceiptProblem
from noticer_core.receipt_online_causality import is_causal
from noticer_core.receipt_online_contract import OnlineGame
from noticer_core.shared_slot_contract import SharedAction, SharedSlotCase


def test_readiness_difference_enables_branch_only_when_revealed():
    early = SharedSlotCase((1, 1), (SharedAction("a", 1, (0,)),))
    later = SharedSlotCase((1, 1), (SharedAction("a", 1, (0, 1)),))
    game = OnlineGame(ReceiptProblem((early, later), (("a", "one"),)))
    assert not is_causal(game, ((("a", 0),), (("a", 1),)))
    assert is_causal(game, ((), (("a", 1),)))
