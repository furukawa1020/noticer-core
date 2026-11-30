from noticer_core.receipt_online_cycles import simple_cycles
from noticer_core.receipt_online_outcome import Edge


def test_opposite_edges_form_a_non_self_loop_private_circulation():
    a, b = (), ((0, "one", "a"),)
    x = Edge(a, b, (True, False), ((), ()))
    y = Edge(b, a, (False, True), ((), ()))
    z = Edge(a, a, (False, False), ((), ()))
    assert set(simple_cycles((x, y, z), 20)) == {(x, y), (z,)}
