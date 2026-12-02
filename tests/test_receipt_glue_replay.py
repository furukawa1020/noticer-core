from fractions import Fraction

import pytest

from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_glue_replay import attained
from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.shared_slot_contract import SharedAction, SharedSlotCase


def test_identical_receipts_do_not_override_inconsistent_first_choices():
    tape = SharedSlotCase((1,), (SharedAction("a", 0, (0,)),))
    case = GlueGame(MultiProblem((tape,) * 2, (("a", "one"),)), Observer(frozenset()))
    with pytest.raises(ValueError, match="prefix"):
        attained(case, ((((), Fraction(1)),), (((("a", 0),), Fraction(1)),)))
