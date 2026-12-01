from fractions import Fraction

from noticer_core.receipt_tri_edges import edges_for
from noticer_core.receipt_tri_fixtures import VISIBLE, ternary_gap
from noticer_core.receipt_tri_solve import solve


def test_simple_analytic_bound_also_explains_three_quarters():
    case = ternary_gap()
    for item in edges_for(case, VISIBLE, 50_000):
        first, second, third = (bool(item.mask & (1 << i)) for i in range(3))
        early = tuple(trace == ((1, "visible", "a"),) for trace in item.traces)
        assert int(first) + int(second) <= 1 + int(early[0]) + int(early[1])
        assert int(third) <= 1 - int(early[2])
    proof = solve(case, VISIBLE).proof
    assert proof is not None and proof.value == Fraction(3, 4)
