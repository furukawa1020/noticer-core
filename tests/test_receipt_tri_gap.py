from fractions import Fraction

from noticer_core.receipt_tri_fixtures import VISIBLE, ternary_gap
from noticer_core.receipt_tri_solve import solve


def test_three_histories_have_a_strict_nonzero_causal_gap():
    result = solve(ternary_gap(), VISIBLE)
    assert result.proof is not None and result.proof.value == Fraction(3, 4)
