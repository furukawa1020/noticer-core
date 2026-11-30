import pytest

from noticer_core.receipt_limit_contract import ReceiptProblem
from noticer_core.receipt_online_contract import OnlineGame
from noticer_core.shared_slot_contract import SharedSlotCase


def test_online_horizon_is_smaller_than_offline():
    world = SharedSlotCase((1, 1, 1, 1), ())
    with pytest.raises(ValueError, match="three"):
        OnlineGame(ReceiptProblem((world, world), ()))
