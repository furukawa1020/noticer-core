from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.receipt_tri_causality import joint_causal
from noticer_core.receipt_tri_contract import TripleGame
from noticer_core.shared_slot_contract import SharedAction, SharedSlotCase


def test_known_prefix_can_matter_after_current_eligibility_reconverges():
    a = SharedSlotCase((1, 1, 1), (SharedAction("a", 2, (1, 2)),))
    b = SharedSlotCase((1, 1, 1), (SharedAction("a", 2, (2,)),))
    case = TripleGame(MultiProblem((a, b, a), (("a", "one"),)))
    assert joint_causal(case, ((("a", 2),), (), (("a", 2),)))
    assert not joint_causal(case, ((("a", 2),), (), ()))
