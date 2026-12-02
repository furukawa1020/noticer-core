from fractions import Fraction

from noticer_core.receipt_glue_lp import program_for
from noticer_core.receipt_glue_primal import local_laws
from noticer_core.receipt_glue_tokens import LocalPlan
from noticer_core.receipt_glue_tree import Link
from noticer_core.receipt_tri_simplex import optimize


def test_zero_optimum_is_represented_by_normalized_silence():
    rows = ((LocalPlan((), (), False),),) * 2
    lp, _ = program_for(rows, (Link(0, 1, 1),))
    assert local_laws(rows, optimize(lp, 100)) == ((((), Fraction(1)),),) * 2
