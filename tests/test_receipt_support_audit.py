from collections import Counter
from fractions import Fraction

from noticer_core.receipt_support_audit import audit
from noticer_core.receipt_support_cases import fixture


def test_no_nonempty_subset_is_omitted_and_controls_are_kept():
    for view, expected in (
        ("visible", {Fraction(1): 174, Fraction(3, 4): 81}),
        ("joint", {Fraction(1): 12, Fraction(0): 243}),
    ):
        rows = audit(fixture("eight-3", view))
        assert len(rows) == len({r.indices for r in rows}) == 255
        assert Counter(r.value for r in rows) == expected
