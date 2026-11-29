import pytest

from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.shared_slot_contract import SharedSlotCase


def test_world_limit_and_public_capacity_contract():
    tape = SharedSlotCase((1,), ())
    assert len(MultiProblem((tape,) * 8, ()).worlds) == 8
    with pytest.raises(ValueError, match="number"):
        MultiProblem((tape,) * 9, ())
    with pytest.raises(ValueError, match="public"):
        MultiProblem((tape, SharedSlotCase((0,), ())), ())
