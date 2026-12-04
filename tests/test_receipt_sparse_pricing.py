from fractions import Fraction

from noticer_core.receipt_glue_dual import GlueProof
from noticer_core.receipt_glue_tokens import LocalPlan
from noticer_core.receipt_sparse_pricing import improving


def test_only_strictly_positive_reduced_costs_are_inserted():
    fail, pass_ = LocalPlan((), (), False), LocalPlan((("a", 0),), (), True)
    result = improving(
        ((fail, pass_), (fail, pass_)),
        GlueProof(Fraction(1, 2), (), (Fraction(1, 2), Fraction(1, 2)), ()),
        1,
    )
    assert result == ((), (pass_,))
