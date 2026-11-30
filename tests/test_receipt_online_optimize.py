from fractions import Fraction

from noticer_core.receipt_online_optimize import optimal_cycle_law
from noticer_core.receipt_online_outcome import Edge


def test_interior_upper_weight_balances_opposite_cycle_utilities():
    a = Edge((), (), (True, False), ((), ()))
    b = Edge((), (), (False, True), ((), ()))
    frontier = {(Fraction(1), Fraction()): (a,), (Fraction(), Fraction(1)): (b,)}
    half = Fraction(1, 2)
    assert optimal_cycle_law(frontier) == (half, half, (((a,), half), ((b,), half)))
