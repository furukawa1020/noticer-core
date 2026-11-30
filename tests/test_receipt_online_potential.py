from fractions import Fraction

import pytest

from noticer_core.receipt_online_outcome import Edge
from noticer_core.receipt_online_potential import potentials


def test_potential_moves_weight_along_edges_and_rejects_too_small_value():
    a, b = (), ((0, "one", "a"),)
    graph = (Edge(a, b, (True, True), ((), ())), Edge(b, a, (False, False), ((), ())))
    half = Fraction(1, 2)
    assert dict(potentials(graph, half, half)) == {a: 0, b: half}
    with pytest.raises(ValueError, match="positive"):
        potentials(graph, half, Fraction())
