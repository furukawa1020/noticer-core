from fractions import Fraction

from noticer_core.receipt_glue_dual import GlueProof, Price
from noticer_core.receipt_glue_lp import ConstraintLabel
from noticer_core.receipt_glue_tokens import LocalPlan
from noticer_core.receipt_glue_tree import Link
from noticer_core.receipt_sparse_price import index_prices


def test_opposite_signs_cancel_even_when_both_plans_fail():
    pair = Link(0, 1, 1)
    charge = Price(ConstraintLabel(pair, "prefix", ()), Fraction(2, 3))
    proof = GlueProof(Fraction(), (), (Fraction(1), Fraction()), (charge,))
    left, right = index_prices(proof)
    silence = LocalPlan((), (), False)
    assert left.score(silence) == -right.score(silence) == Fraction(2, 3)
