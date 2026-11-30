import pytest

from noticer_core.receipt_limit_enumerate import ReceiptCutoff
from noticer_core.receipt_limit_fixtures import crossed_recipients
from noticer_core.receipt_online_contract import OnlineGame
from noticer_core.receipt_online_pairs import causal_pairs


def test_causal_pairs_keep_partial_and_silent_plans():
    game = OnlineGame(crossed_recipients())
    assert ((), ()) in tuple(causal_pairs(game, limit=1000))
    with pytest.raises(ReceiptCutoff):
        tuple(causal_pairs(game, limit=1))
