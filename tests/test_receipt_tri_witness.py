from noticer_core.receipt_tri_edges import Hyperedge
from noticer_core.receipt_tri_lp import make_program
from noticer_core.receipt_tri_simplex import optimize
from noticer_core.receipt_tri_witness import extract


def test_zero_value_can_always_use_common_silence():
    edges = (Hyperedge(((), (), ()), 0, ((), (), ())),)
    program = make_program(edges)
    proof = extract(edges, program, optimize(program, 50))
    assert proof.value == 0
    assert proof.law == ((((), (), ()), 1),)
    assert sum(proof.history_weights) == 1
