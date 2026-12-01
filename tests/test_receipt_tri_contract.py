import pytest

from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.receipt_tri_contract import TripleGame
from noticer_core.shared_slot_contract import SharedSlotCase


def test_size_and_public_contract_are_bounded():
    world = SharedSlotCase((1, 1, 1), ())
    assert TripleGame(MultiProblem((world,) * 3, ())).horizon == 3
    with pytest.raises(ValueError, match="exactly"):
        TripleGame(MultiProblem((world,) * 2, ()))
