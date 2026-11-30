from fractions import Fraction

from noticer_core.receipt_online_cycle_values import cycle_frontier
from noticer_core.receipt_online_outcome import Edge


def test_mix_preserves_exactness_and_discards_dominated_loop():
    a, b = (), ((0, "one", "a"),)
    x = Edge(a, b, (True, False), ((), ()))
    y = Edge(b, a, (False, True), ((), ()))
    z = Edge(a, a, (False, False), ((), ()))
    assert cycle_frontier((x, y, z), 50) == {(Fraction(1, 2), Fraction(1, 2)): (x, y)}
