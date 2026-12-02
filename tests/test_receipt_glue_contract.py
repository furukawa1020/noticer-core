import pytest

from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_multi_fixture import missing_one


def test_undeclared_receiver_is_not_admitted():
    with pytest.raises(ValueError):
        GlueGame(missing_one(), Observer(frozenset({"unlisted"})))
