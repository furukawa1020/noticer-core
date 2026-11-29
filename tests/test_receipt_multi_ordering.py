from fractions import Fraction

from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.receipt_multi_fixture import VISIBLE, incidence_game
from noticer_core.receipt_multi_solve import solve_multi


def test_reordering_or_repeating_a_history_does_not_change_the_guarantee():
    game = incidence_game(3, (3, 5, 6))
    for order in ((0, 1, 2), (2, 0, 1), (0, 0, 1, 2, 1, 2, 0, 2)):
        problem = MultiProblem(tuple(game.worlds[i] for i in order), game.recipients)
        result = solve_multi(problem, VISIBLE)
        assert result.certificate is not None and result.certificate.value == Fraction(2, 3)
