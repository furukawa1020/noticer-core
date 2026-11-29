from fractions import Fraction
from itertools import combinations, product

from noticer_core.receipt_multi_fixture import VISIBLE, incidence_game
from noticer_core.receipt_multi_solve import solve_multi


def test_independent_probability_grid_matches_all_three_world_incidence_optima():
    # Six units exactly represent 0, 1/3, 1/2, 2/3 and 1.
    laws = [(a, b, 6 - a - b) for a, b in product(range(7), repeat=2) if a + b <= 6]
    for rows in combinations(range(1, 8), 3):
        integer = max(min(sum(
            mass for i, mass in enumerate(law) if row & (1 << i)
        ) for row in rows) for law in laws)
        solved = solve_multi(incidence_game(3, rows), VISIBLE)
        assert solved.certificate is not None
        assert solved.certificate.value == Fraction(integer, 6)
