import pytest

from noticer_core.receipt_limit_enumerate import ReceiptCutoff
from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.receipt_tri_contract import TripleGame
from noticer_core.receipt_tri_enumerate import path_tuples
from noticer_core.shared_slot_contract import SharedAction, SharedSlotCase


def test_identical_histories_share_all_choices():
    tape = SharedSlotCase((1,), (SharedAction("a", 0, (0,)),))
    game = TripleGame(MultiProblem((tape,) * 3, (("a", "one"),)))
    assert tuple(path_tuples(game, 10)) == (((), (), ()), ((("a", 0),),) * 3)
    with pytest.raises(ReceiptCutoff):
        list(path_tuples(game, 1))
