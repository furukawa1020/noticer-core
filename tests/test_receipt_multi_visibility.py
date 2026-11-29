from fractions import Fraction

import pytest

from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_multi_fixture import JOINT, VISIBLE, missing_one
from noticer_core.receipt_multi_solve import solve_multi


@pytest.mark.parametrize("size", (3, 4, 5))
def test_more_receivers_or_an_observable_failure_cannot_improve_the_optimum(size):
    game = missing_one(size)
    expect = (
        (Observer(frozenset()), Fraction(1)),
        (VISIBLE, Fraction(size - 1, size)),
        (JOINT, Fraction()),
        (Observer(VISIBLE.receivers, True), Fraction()),
    )
    for observer, value in expect:
        result = solve_multi(game, observer)
        assert result.certificate is not None and result.certificate.value == value
