from fractions import Fraction

import pytest

from noticer_core.receipt_limit_fixtures import crossed_recipients
from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_online_contract import OnlineGame
from noticer_core.receipt_online_replay import attained


def test_best_case_on_each_side_is_not_believed_without_equal_distributions():
    game = OnlineGame(crossed_recipients())
    observer = Observer(frozenset({"receiver-a", "receiver-b"}))
    plans = (("a", 0), ("b", 1)), (("a", 1), ("b", 0))
    with pytest.raises(ValueError, match="distributions"):
        attained(game, observer, ((plans, Fraction(1)),), seedwise=False)
