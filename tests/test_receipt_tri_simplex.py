from fractions import Fraction

import pytest

from noticer_core.receipt_limit_enumerate import ReceiptCutoff
from noticer_core.receipt_tri_lp import Program
from noticer_core.receipt_tri_simplex import optimize


def test_degenerate_origin_still_reaches_the_exact_optimum():
    case = Program(((1, -2), (1, 1), (0, 1)), (0, 1, 1), ())
    result = optimize(case, 100)
    assert result.value == Fraction(2, 3) and result.primary[1] == Fraction(1, 3)
    with pytest.raises(ReceiptCutoff):
        optimize(case, 1)
