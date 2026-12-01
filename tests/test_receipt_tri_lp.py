from noticer_core.receipt_tri_edges import Hyperedge
from noticer_core.receipt_tri_lp import make_program


def test_each_balance_direction_has_two_constraints():
    late = ((1, "r", "a"),)
    program = make_program((Hyperedge(((), late, ()), 3, ((), (), ())),))
    assert program.rows[:3] == ((1, -1), (1, -1), (1, 0))
    assert program.rows[3:7] == ((0, -1), (0, 1), (0, 1), (0, -1))
    assert program.rows[-1] == (0, 1) and program.rhs[-1] == 1
