from fractions import Fraction

from noticer_core.receipt_tri_fixtures import VISIBLE, ternary_gap
from noticer_core.receipt_tri_solve import solve


def test_common_seed_is_stricter_than_common_distribution():
    result = solve(ternary_gap(), VISIBLE, seedwise=True)
    assert result.proof is not None and result.proof.value == Fraction(1, 2)
