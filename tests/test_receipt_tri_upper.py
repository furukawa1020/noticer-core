from dataclasses import replace
from fractions import Fraction

from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.receipt_tri_contract import TripleGame
from noticer_core.receipt_tri_edges import edges_for
from noticer_core.receipt_tri_lp import make_program
from noticer_core.receipt_tri_simplex import optimize
from noticer_core.receipt_tri_upper import verify_upper
from noticer_core.receipt_tri_witness import extract
from noticer_core.shared_slot_contract import SharedAction, SharedSlotCase


def test_upper_rejects_missing_trace_role_and_forged_value():
    world = SharedSlotCase((1,), (SharedAction("a", 0, (0,)),))
    game = TripleGame(MultiProblem((world,) * 3, (("a", "one"),)))
    observer = Observer(frozenset({"one"}))
    edges = edges_for(game, observer, 100)
    program = make_program(edges)
    cert = extract(edges, program, optimize(program, 100))
    assert verify_upper(game, observer, cert, 100, seedwise=False)
    assert not verify_upper(game, observer, replace(cert, value=Fraction()), 100, seedwise=False)
    assert not verify_upper(game, observer, replace(cert, potentials=((), ())), 100, seedwise=False)
