from fractions import Fraction

from noticer_core.receipt_multi_fixture import VISIBLE, missing_one
from noticer_core.receipt_multi_solve import solve_multi


def test_three_histories_retained_when_no_shared_successful_slot_exists():
    result = solve_multi(missing_one(), VISIBLE)
    assert result.certificate is not None and result.certificate.value == Fraction(2, 3)
    assert result.certificate.world_weights == (Fraction(1, 3),) * 3
