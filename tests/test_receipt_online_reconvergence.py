from noticer_core.receipt_limit_contract import ReceiptProblem
from noticer_core.receipt_online_causality import is_causal
from noticer_core.receipt_online_contract import OnlineGame
from noticer_core.shared_slot_contract import SharedAction, SharedSlotCase


def test_reconverging_current_inputs_do_not_erase_private_prefix_memory():
    early = SharedSlotCase((1, 1, 1), (SharedAction("a", 2, (1, 2)),))
    late = SharedSlotCase((1, 1, 1), (SharedAction("a", 2, (2,)),))
    game = OnlineGame(ReceiptProblem((early, late), (("a", "one"),)))
    assert is_causal(game, ((("a", 2),), ()))
