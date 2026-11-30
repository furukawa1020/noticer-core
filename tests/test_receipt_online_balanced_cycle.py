from fractions import Fraction

from noticer_core.receipt_online_fixtures import SINGLE, swapped_traces
from noticer_core.receipt_online_outcome import make_edge
from noticer_core.receipt_online_solve import solve_online


def test_two_nonmatching_seeds_balance_with_full_utility_in_both_worlds():
    game = swapped_traces()
    proof = solve_online(game, SINGLE).certificate
    assert proof is not None
    first, second = proof.law
    assert first[1] == second[1] == Fraction(1, 2)
    a, b = (make_edge(game, SINGLE, row[0]) for row in (first, second))
    assert a.left == b.right and b.left == a.right and a.left != a.right
    assert a.successes == b.successes == (True, True)
