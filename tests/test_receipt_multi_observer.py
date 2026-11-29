import pytest

from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.receipt_multi_observer import validate_view
from noticer_core.shared_slot_contract import SharedSlotCase


def test_unknown_observer_and_status_are_invalid():
    tape = SharedSlotCase((1,), ())
    problem = MultiProblem((tape,) * 3, ())
    validate_view(problem, Observer(frozenset()))
    with pytest.raises(ValueError):
        validate_view(problem, Observer(frozenset({"unknown"})))
    with pytest.raises(ValueError):
        validate_view(problem, Observer(frozenset(), 1))
